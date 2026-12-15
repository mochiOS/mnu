//! VM objects and a bounded object page cache.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::interrupt::spinlock::SpinLock;
use crate::task::ProviderObject;
use mnu_abi::status::Error;
#[path = "vm_object/extent.rs"]
mod extent;
pub(crate) use extent::PreparedExtent;
#[path = "vm_object/admission.rs"]
mod admission;
pub(crate) use admission::ProviderAdmission;
#[path = "vm_object/refresh.rs"]
mod refresh;
pub(crate) use refresh::PreparedRefresh;

pub const PAGE_BYTES: usize = 4096;

/// A failed fault-page preparation, distinct from an ordinary read at EOF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmPageError {
    OutsideBacking,
    Operation(crate::result::OperationError),
}

impl From<u64> for VmPageError {
    fn from(error: u64) -> Self {
        Self::Operation(crate::result::OperationError::from_wire(error))
    }
}

const MAX_CACHED_PAGES: usize = 256;
const MAX_READ_BATCH_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy)]
struct LowerReadOutcome {
    bytes_read: usize,
    eof: bool,
    error: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectKey {
    Memory(u64),
    Provider {
        endpoint_thread_id: u64,
        endpoint_slot: u16,
        endpoint_generation: u64,
        identity: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PageKey {
    object: ObjectKey,
    page_index: u64,
}

struct CachedPage {
    key: PageKey,
    // Cache data must not outlive its canonical availability/epoch state.
    io_gate: super::object_io::IoLock,
    bytes: Arc<[u8; PAGE_BYTES]>,
    frame_phys: Option<u64>,
    valid_len: usize,
    dirty_range: Option<(usize, usize)>,
    // Retain the source which accepted these dirty bytes. A read-only alias
    // can request synchronization without becoming a write authority itself.
    writer: Option<Arc<ProviderObject>>,
    version: u64,
    last_used: u64,
}

impl Drop for CachedPage {
    fn drop(&mut self) {
        if let Some(frame_phys) = self.frame_phys {
            crate::mem::paging::release_user_frame(frame_phys);
        }
    }
}

static PAGE_CACHE: SpinLock<Vec<CachedPage>> = SpinLock::new(Vec::new());
static PAGE_CACHE_CLOCK: AtomicU64 = AtomicU64::new(1);
static PROVIDER_IO: SpinLock<super::object_io::Registry<ObjectKey>> =
    SpinLock::new(super::object_io::Registry::new());

#[derive(Clone)]
pub struct VmObject {
    source: VmObjectSource,
}

/// Pins a cache frame while a fault resolves its backing outside task locks.
pub struct PreparedSharedPage {
    frame_phys: u64,
    generation: PreparedGeneration,
}

enum PreparedGeneration {
    Memory(Arc<super::shared_memory::SharedMemory>, u64),
    Provider(super::object_io::IoLock, u64),
}

impl PreparedSharedPage {
    pub fn map_to(
        &self,
        table_phys: u64,
        virt_addr: u64,
        writable: bool,
        executable: bool,
    ) -> Result<(), mnu_abi::status::Error> {
        let install = || {
            crate::mem::paging::map_shared_frame_to_user(
                table_phys,
                virt_addr,
                self.frame_phys,
                writable,
                executable,
            )
            .map_err(|_| mnu_abi::status::Error::ResourceUnavailable)
        };
        match &self.generation {
            PreparedGeneration::Memory(memory, generation) => {
                memory.with_generation_native(*generation, install)
            }
            PreparedGeneration::Provider(gate, generation) => {
                with_cache_generation_native(gate, *generation, install)
            }
        }
    }
}

impl Drop for PreparedSharedPage {
    fn drop(&mut self) {
        crate::mem::paging::release_user_frame(self.frame_phys);
    }
}

#[derive(Clone)]
enum VmObjectSource {
    Memory(Arc<super::shared_memory::SharedMemory>),
    Provider {
        object: Arc<ProviderObject>,
        identity: u64,
        // Keep the canonical backing gate alive across faults and I/O gaps.
        _io_lock: super::object_io::IoLock,
    },
}

impl VmObject {
    pub fn shared_memory(memory: Arc<super::shared_memory::SharedMemory>) -> Self {
        Self {
            source: VmObjectSource::Memory(memory),
        }
    }

    pub fn memory_length(&self) -> Option<u64> {
        self.ram_backing().map(|memory| memory.length())
    }

    pub(crate) fn snapshot_memory(&self, maximum: usize) -> Result<Vec<u8>, u64> {
        self.ram_backing()
            .ok_or(Error::InvalidArgument.into_raw())?
            .snapshot(maximum)
            .map_err(Error::into_raw)
    }

    pub(crate) fn ram_backing(&self) -> Option<&super::shared_memory::SharedMemory> {
        match &self.source {
            VmObjectSource::Memory(memory) => Some(memory),
            _ => None,
        }
    }

    pub(crate) fn resize_memory(&self, length: u64) -> Result<(), mnu_abi::status::Error> {
        match &self.source {
            VmObjectSource::Memory(memory) => {
                crate::task::process::resize_shared_memory(memory, length)
            }
            _ => Err(mnu_abi::status::Error::InvalidArgument),
        }
    }

    pub(crate) fn memory_identity(&self) -> Option<u64> {
        match &self.source {
            VmObjectSource::Memory(memory) => Some(memory.id()),
            _ => None,
        }
    }

    pub(crate) fn memory_generation(&self) -> Option<u64> {
        match &self.source {
            VmObjectSource::Memory(memory) => Some(memory.generation()),
            VmObjectSource::Provider { _io_lock, .. } => Some(_io_lock.generation()),
        }
    }

    /// Typed generation gate for native VM editors. It holds the same backing
    /// exclusion as page installation, without translating through errno.
    pub(crate) fn with_memory_generation_native<T>(
        &self,
        generation: Option<u64>,
        install: impl FnOnce() -> Result<T, mnu_abi::status::Error>,
    ) -> Result<T, mnu_abi::status::Error> {
        match (&self.source, generation) {
            (VmObjectSource::Memory(memory), Some(generation)) => {
                memory.with_generation_native(generation, install)
            }
            (VmObjectSource::Provider { _io_lock, .. }, Some(generation)) => {
                with_cache_generation_native(_io_lock, generation, install)
            }
            _ => Err(mnu_abi::status::Error::InvalidArgument),
        }
    }

    /// Removing an existing mapping needs no usable backing bytes. The caller
    /// holds mapping exclusion through removal; an extent owner still excludes
    /// edits until it has resolved its suspended PTEs and released reservation.
    pub(crate) fn check_mapping_removal(&self) -> Result<(), mnu_abi::status::Error> {
        match &self.source {
            VmObjectSource::Memory(memory) => {
                memory.with_generation_native(memory.generation(), || Ok(()))
            }
            VmObjectSource::Provider { _io_lock, .. } => {
                let _cache = PAGE_CACHE.lock();
                if _io_lock.is_reserved() {
                    Err(mnu_abi::status::Error::NotReady)
                } else {
                    Ok(())
                }
            }
        }
    }

    pub fn provider(object: Arc<ProviderObject>, identity: u64) -> Result<Self, u64> {
        let key = ObjectKey::Provider {
            endpoint_thread_id: object.endpoint_thread_id,
            endpoint_slot: object.endpoint_slot,
            endpoint_generation: object.endpoint_generation,
            identity,
        };
        let io_lock = PROVIDER_IO
            .lock()
            .try_get(
                key,
                crate::mem::object_io_native::new_lock,
                mnu_abi::status::Error::ResourceUnavailable,
            )
            .map_err(mnu_abi::status::Error::into_raw)?;
        Ok(Self {
            source: VmObjectSource::Provider {
                object,
                identity,
                _io_lock: io_lock,
            },
        })
    }

    pub(crate) fn object_key(&self) -> ObjectKey {
        match &self.source {
            VmObjectSource::Memory(memory) => ObjectKey::Memory(memory.id()),
            VmObjectSource::Provider {
                object, identity, ..
            } => ObjectKey::Provider {
                endpoint_thread_id: object.endpoint_thread_id,
                endpoint_slot: object.endpoint_slot,
                endpoint_generation: object.endpoint_generation,
                identity: *identity,
            },
        }
    }

    fn page_key(&self, page_index: u64) -> PageKey {
        PageKey {
            object: self.object_key(),
            page_index,
        }
    }

    /// Observe backing RAM without reads, cache population, allocation or LRU
    /// mutation. File pages already cached may be resident without a user PTE.
    pub(crate) fn page_is_resident(&self, index: u64) -> Result<bool, Error> {
        if let VmObjectSource::Memory(memory) = &self.source {
            return Ok(memory.page_is_resident(index));
        }
        let key = self.page_key(index);
        let cache = PAGE_CACHE.lock();
        ensure_unreserved(key.object)
            .map_err(|raw| Error::from_raw(raw).unwrap_or(Error::BackingFailure))?;
        Ok(cache
            .iter()
            .any(|entry| entry.key == key && entry.valid_len != 0))
    }

    pub fn page(&self, page_index: u64) -> Result<Arc<[u8; PAGE_BYTES]>, VmPageError> {
        self.fault_page_with_len(page_index).map(|(bytes, _)| bytes)
    }

    fn page_error(&self, error: u64) -> VmPageError {
        // RAM population uses invalid-argument only for an index outside its extent.
        // A provider's error with the same value must not be guessed as EOF.
        match (&self.source, error) {
            (VmObjectSource::Memory(_), error)
                if Error::from_raw(error) == Some(Error::InvalidArgument) =>
            {
                VmPageError::OutsideBacking
            }
            _ => VmPageError::Operation(crate::result::OperationError::from_wire(error)),
        }
    }

    fn fault_page_with_len(
        &self,
        page_index: u64,
    ) -> Result<(Arc<[u8; PAGE_BYTES]>, usize), VmPageError> {
        let (bytes, valid_len) = self
            .page_with_len(page_index)
            .map_err(|error| self.page_error(error))?;
        if valid_len == 0 {
            return Err(VmPageError::OutsideBacking);
        }
        // A partial final page remains accessible with its zero-filled tail.
        Ok((bytes, valid_len))
    }

    fn page_with_len(&self, page_index: u64) -> Result<(Arc<[u8; PAGE_BYTES]>, usize), u64> {
        if let VmObjectSource::Memory(memory) = &self.source {
            let offset = page_index
                .checked_mul(PAGE_BYTES as u64)
                .ok_or(Error::InvalidArgument.into_raw())?;
            // Ordinary read_at may return EOF, but a pager must not manufacture
            // an accessible zero-filled private page beyond its RAM extent.
            if offset >= memory.length() {
                return Err(Error::InvalidArgument.into_raw());
            }
            let mut bytes = [0u8; PAGE_BYTES];
            let length = memory
                .read_at(offset, &mut bytes)
                .map_err(mnu_abi::status::Error::into_raw)?;
            return Ok((Arc::new(bytes), length));
        }
        let offset = page_index
            .checked_mul(PAGE_BYTES as u64)
            .ok_or(Error::InvalidArgument.into_raw())?;
        let key = self.page_key(page_index);
        loop {
            if let Some(page) = cached_page(key)? {
                return Ok(page);
            }
            let epoch = cache_mutation_epoch(key.object);
            let mut page = [0u8; PAGE_BYTES];
            let outcome = read_lower_until(&self.source, offset, &mut page);
            if let Some(errno) = outcome.error {
                return Err(errno);
            }
            let valid_len = outcome.bytes_read;
            let bytes = Arc::new(page);
            match cache_or_snapshot_page(key, &bytes[..valid_len], valid_len, Some(epoch)) {
                Ok(Some(existing)) => return Ok(existing),
                // Capacity pressure may bypass caching, but only after the
                // snapshot was validated under the cache lock.
                Ok(None) => return Ok((bytes, valid_len)),
                Err(error) if error == Error::NotReady.into_raw() => continue,
                Err(error) => return Err(error),
            }
        }
    }

    pub fn invalidate(&self) -> Result<(), u64> {
        invalidate_object(self.object_key())
    }

    pub fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize, u64> {
        offset
            .checked_add(output.len() as u64)
            .ok_or(mnu_abi::status::Error::LimitExceeded.into_raw())?;
        if let VmObjectSource::Memory(memory) = &self.source {
            return memory
                .read_at(offset, output)
                .map_err(mnu_abi::status::Error::into_raw);
        }
        let mut copied = 0usize;

        while copied < output.len() {
            let current = offset
                .checked_add(copied as u64)
                .ok_or(mnu_abi::status::Error::LimitExceeded.into_raw())?;

            let page_index = current / PAGE_BYTES as u64;
            let page_offset = (current % PAGE_BYTES as u64) as usize;

            let (page, valid_len) = match self.page_with_len(page_index) {
                Ok(page) => page,
                Err(error) if copied == 0 => return Err(error),
                // An ordinary byte read reports the completed prefix. Do not
                // publish a failed later page or mistake its failure for EOF.
                Err(_) => break,
            };

            if page_offset >= valid_len {
                break;
            }

            let count = core::cmp::min(
                output.len() - copied,
                core::cmp::min(PAGE_BYTES - page_offset, valid_len - page_offset),
            );

            output[copied..copied + count].copy_from_slice(&page[page_offset..page_offset + count]);

            copied += count;

            if valid_len < PAGE_BYTES {
                break;
            }
        }

        Ok(copied)
    }

    pub fn write_at(&self, offset: u64, input: &[u8]) -> Result<usize, u64> {
        let input_len = u64::try_from(input.len())
            .map_err(|_| mnu_abi::status::Error::LimitExceeded.into_raw())?;

        offset
            .checked_add(input_len)
            .ok_or(mnu_abi::status::Error::LimitExceeded.into_raw())?;

        if input.is_empty() {
            return Ok(0);
        }

        let _io_guard = if matches!(&self.source, VmObjectSource::Provider { .. }) {
            Some(lock_provider_key(self.object_key()).map_err(mnu_abi::status::Error::into_raw)?)
        } else {
            None
        };
        let written = write_lower(&self.source, offset, input)?;

        if written > input.len() {
            return Err(mnu_abi::status::Error::BackingFailure.into_raw());
        }

        if let Some(guard) = &_io_guard {
            update_cached_range(guard, offset, &input[..written]);
        }

        Ok(written)
    }

    pub fn prepare_shared_page(&self, page_index: u64) -> Result<PreparedSharedPage, VmPageError> {
        if let VmObjectSource::Memory(memory) = &self.source {
            let (frame_phys, generation) = memory
                .prepare_page(page_index)
                .map_err(|error| self.page_error(error.into_raw()))?;
            return Ok(PreparedSharedPage {
                frame_phys,
                generation: PreparedGeneration::Memory(memory.clone(), generation),
            });
        }
        let VmObjectSource::Provider { _io_lock, .. } = &self.source else {
            return Err(VmPageError::Operation(Error::InvalidArgument.into()));
        };
        loop {
            let epoch = _io_lock.generation();
            let (loaded, loaded_len) = self.fault_page_with_len(page_index)?;
            let key = self.page_key(page_index);

            let mut cache = PAGE_CACHE.lock();
            ensure_unreserved(key.object)?;
            let entry_index = if let Some(index) = cache.iter().position(|entry| entry.key == key) {
                index
            } else {
                // Loading and final frame preparation take separate cache locks.
                // An invalidated snapshot must not repopulate the missing entry.
                if _io_lock.generation() != epoch {
                    continue;
                }
                cache.push(CachedPage {
                    key,
                    io_gate: retain_cache_gate(key.object)?,
                    bytes: loaded,
                    frame_phys: None,
                    valid_len: loaded_len,
                    dirty_range: None,
                    writer: None,
                    version: 0,
                    last_used: next_cache_access(),
                });
                cache.len() - 1
            };
            if cache[entry_index].frame_phys.is_none() {
                // CachedPage owns exactly PAGE_BYTES, including initialized
                // padding after EOF. Publish only after copying all of them.
                let bytes: &[u8; PAGE_BYTES] = &cache[entry_index].bytes;
                let frame = crate::mem::frame::allocate_frame()
                    .map_err(|_| Error::ResourceUnavailable.into_raw())?;
                let frame_phys = frame.start_address().as_u64();
                if let Err(errno) = copy_to_frame(frame_phys, 0, bytes) {
                    let _ = crate::mem::frame::deallocate_frame(frame);
                    return Err(VmPageError::Operation(
                        crate::result::OperationError::from_wire(errno),
                    ));
                }
                cache[entry_index].frame_phys = Some(frame_phys);
            }
            let frame_phys = cache[entry_index]
                .frame_phys
                .ok_or(Error::ResourceUnavailable.into_raw())?;
            crate::mem::paging::retain_shared_user_frame(frame_phys)
                .map_err(|_| Error::ResourceUnavailable.into_raw())?;
            cache[entry_index].last_used = next_cache_access();
            return Ok(PreparedSharedPage {
                frame_phys,
                generation: PreparedGeneration::Provider(_io_lock.clone(), _io_lock.generation()),
            });
        }
    }

    pub fn mark_page_dirty(&self, page_index: u64) -> Result<(), u64> {
        if let VmObjectSource::Memory(memory) = &self.source {
            return if page_index
                .checked_mul(PAGE_BYTES as u64)
                .is_some_and(|offset| offset < memory.length())
            {
                Ok(())
            } else {
                Err(Error::InvalidArgument.into_raw())
            };
        }
        let VmObjectSource::Provider { object: writer, .. } = &self.source else {
            return Err(Error::InvalidArgument.into_raw());
        };
        let key = self.page_key(page_index);

        let mut cache = PAGE_CACHE.lock();
        ensure_unreserved(key.object)?;

        let entry = cache
            .iter_mut()
            .find(|entry| entry.key == key && entry.frame_phys.is_some())
            .ok_or(Error::BackingFailure.into_raw())?;

        let retired = if entry.valid_len != 0 {
            entry.dirty_range = Some((0, entry.valid_len));
            entry.writer.replace(writer.clone())
        } else {
            None
        };

        entry.version = entry.version.wrapping_add(1);
        entry.last_used = next_cache_access();

        bump_cache_mutation_epoch(key.object);
        drop(cache);
        drop(retired);

        Ok(())
    }

    /// Stages a write in the shared page cache without writing it to storage.
    pub fn stage_write_at(&self, offset: u64, input: &[u8]) -> Result<usize, u64> {
        if let VmObjectSource::Memory(memory) = &self.source {
            return memory
                .write_at(offset, input)
                .map_err(mnu_abi::status::Error::into_raw);
        }
        let VmObjectSource::Provider { object: writer, .. } = &self.source else {
            return Err(Error::InvalidArgument.into_raw());
        };
        let input_len = u64::try_from(input.len()).map_err(|_| Error::LimitExceeded.into_raw())?;

        offset
            .checked_add(input_len)
            .ok_or(Error::LimitExceeded.into_raw())?;

        let mut staged = 0usize;

        while staged < input.len() {
            let staged_u64 = u64::try_from(staged).map_err(|_| Error::LimitExceeded.into_raw())?;

            let current = offset
                .checked_add(staged_u64)
                .ok_or(Error::LimitExceeded.into_raw())?;

            let page_index = current / PAGE_BYTES as u64;
            let page_offset = (current % PAGE_BYTES as u64) as usize;

            let count = core::cmp::min(input.len() - staged, PAGE_BYTES - page_offset);

            let epoch = cache_mutation_epoch(self.object_key());
            let (loaded, loaded_len) = self.page_with_len(page_index)?;

            let key = self.page_key(page_index);

            let mut cache = PAGE_CACHE.lock();
            ensure_unreserved(key.object)?;

            let entry_index = if let Some(index) = cache.iter().position(|entry| entry.key == key) {
                index
            } else {
                if cache_mutation_epoch(key.object) != epoch {
                    continue;
                }
                cache.push(CachedPage {
                    key,
                    io_gate: retain_cache_gate(key.object)?,
                    bytes: loaded,
                    frame_phys: None,
                    valid_len: loaded_len,
                    dirty_range: None,
                    writer: None,
                    version: 0,
                    last_used: next_cache_access(),
                });

                cache.len() - 1
            };

            let entry = &mut cache[entry_index];

            let mut bytes = *snapshot_page(entry)?;

            let write_end = page_offset
                .checked_add(count)
                .ok_or(Error::LimitExceeded.into_raw())?;

            bytes[page_offset..write_end].copy_from_slice(&input[staged..staged + count]);

            entry.bytes = Arc::new(bytes);

            if let Some(frame_phys) = entry.frame_phys {
                copy_to_frame(frame_phys, page_offset, &input[staged..staged + count])?;
            }

            entry.valid_len = core::cmp::max(entry.valid_len, write_end);

            entry.dirty_range = Some(match entry.dirty_range {
                Some((start, end)) => (
                    core::cmp::min(start, page_offset),
                    core::cmp::max(end, write_end),
                ),
                None => (page_offset, write_end),
            });
            let retired = entry.writer.replace(writer.clone());

            entry.version = entry.version.wrapping_add(1);
            entry.last_used = next_cache_access();

            bump_cache_mutation_epoch(key.object);

            staged += count;
            drop(cache);
            drop(retired);
        }

        Ok(staged)
    }

    /// Writes dirty cache pages intersecting the range back to their object.
    pub fn flush_range(&self, offset: u64, length: u64) -> Result<(), u64> {
        use mnu_abi::status::Error;

        if let VmObjectSource::Memory(_) = &self.source {
            // RAM stores are already visible to aliases; there is no lower
            // writeback target. Reservations can exceed the live extent, and
            // shrink must not make their eventual unmap/sync fail.
            return if length == u64::MAX && offset == 0 || offset.checked_add(length).is_some() {
                Ok(())
            } else {
                Err(Error::InvalidArgument.into_raw())
            };
        }
        if length == 0 {
            return Ok(());
        }
        let range_end = offset
            .checked_add(length)
            .ok_or_else(|| Error::InvalidArgument.into_raw())?;
        // Retain ordering through the lower write and cache update. The
        // registry lock is released before waiting or calling provider IPC.
        let _io_guard = if matches!(self.source, VmObjectSource::Provider { .. }) {
            Some(lock_provider_key(self.object_key()).map_err(mnu_abi::status::Error::into_raw)?)
        } else {
            None
        };
        self.flush_provider_range(offset, range_end)
    }

    /// The caller owns the canonical I/O gate, either as ordinary I/O or as
    /// a mapping/cache reservation. No VM exclusion may be held during IPC.
    fn flush_provider_range(&self, offset: u64, range_end: u64) -> Result<(), u64> {
        let snapshots = {
            let mut cache = PAGE_CACHE.lock();
            let mut snapshots = Vec::new();
            let object_key = self.object_key();
            for entry in cache
                .iter_mut()
                .filter(|entry| entry.key.object == object_key)
            {
                let page_start = entry
                    .key
                    .page_index
                    .checked_mul(PAGE_BYTES as u64)
                    .ok_or_else(|| Error::BackingFailure.into_raw())?;
                let page_end = page_start
                    .checked_add(PAGE_BYTES as u64)
                    .ok_or_else(|| Error::BackingFailure.into_raw())?;
                if page_start >= range_end || page_end <= offset {
                    continue;
                }
                let Some((dirty_start, dirty_end)) = entry.dirty_range else {
                    continue;
                };
                if dirty_start > dirty_end || dirty_end > PAGE_BYTES {
                    return Err(Error::BackingFailure.into_raw());
                }
                let writer = entry
                    .writer
                    .as_ref()
                    .ok_or(Error::BackingFailure.into_raw())?;
                snapshots
                    .try_reserve(1)
                    .map_err(|_| Error::ResourceUnavailable.into_raw())?;
                entry.last_used = next_cache_access();
                snapshots.push((
                    entry.key,
                    snapshot_page(entry)?,
                    dirty_start,
                    dirty_end,
                    entry.version,
                    writer.clone(),
                ));
            }
            snapshots
        };

        for (key, bytes, dirty_start, dirty_end, _, writer) in &snapshots {
            let page_start = key
                .page_index
                .checked_mul(PAGE_BYTES as u64)
                .ok_or_else(|| Error::BackingFailure.into_raw())?;
            let write_offset = page_start
                .checked_add(*dirty_start as u64)
                .ok_or_else(|| Error::BackingFailure.into_raw())?;
            let written = crate::ipc::provider::write_at(
                writer,
                write_offset,
                &bytes[*dirty_start..*dirty_end],
            )
            .map_err(crate::result::OperationError::into_raw)?;
            if written != dirty_end - dirty_start {
                return Err(Error::BackingFailure.into_raw());
            }
        }
        if snapshots.is_empty() {
            if let VmObjectSource::Provider { object, .. } = &self.source {
                crate::ipc::provider::sync(object)
                    .map_err(crate::result::OperationError::into_raw)?;
            }
        } else {
            for (index, (_, _, _, _, _, writer)) in snapshots.iter().enumerate() {
                if !snapshots[..index]
                    .iter()
                    .any(|(_, _, _, _, _, prior)| Arc::ptr_eq(prior, writer))
                {
                    crate::ipc::provider::sync(writer)
                        .map_err(crate::result::OperationError::into_raw)?;
                }
            }
        }

        // Publish clean state only after all writes and provider sync succeed.
        // Otherwise retain every dirty snapshot for retry, including pages
        // whose individual write completed before a later failure.
        let mut cache = PAGE_CACHE.lock();
        for (key, _, _, _, version, _) in &snapshots {
            if let Some(entry) = cache
                .iter_mut()
                .find(|entry| entry.key == *key && entry.version == *version)
            {
                if !entry
                    .frame_phys
                    .is_some_and(crate::mem::paging::user_frame_has_multiple_owners)
                {
                    entry.dirty_range = None;
                    entry.writer = None;
                }
                entry.last_used = next_cache_access();
            }
        }
        // Snapshot owners keep retired writer references alive until cache
        // exclusion is released, including the last provider reference.
        drop(cache);
        Ok(())
    }

    /// Cleanup after PTEs and mapping metadata have already been removed.
    /// Quarantined data must not be written back, and cannot prevent removal.
    /// Other writeback errors still propagate; ordinary sync remains strict.
    pub(crate) fn flush_unmapped_range(&self, offset: u64, length: u64) -> Result<(), u64> {
        let result = self.flush_range(offset, length);
        let unavailable = match &self.source {
            VmObjectSource::Provider { _io_lock, .. } => _io_lock.is_unavailable(),
            VmObjectSource::Memory(_) => false,
        };
        match result {
            Err(error)
                if unavailable
                    && mnu_abi::status::Error::from_raw(error)
                        == Some(mnu_abi::status::Error::BackingFailure) =>
            {
                Ok(())
            }
            result => result,
        }
    }

    pub fn flush(&self) -> Result<(), u64> {
        self.flush_range(0, u64::MAX)
    }
}

impl core::fmt::Debug for VmObject {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("VmObject")
            .field("source", &self.object_key())
            .finish()
    }
}

fn cached_page(key: PageKey) -> Result<Option<(Arc<[u8; PAGE_BYTES]>, usize)>, u64> {
    let mut cache = PAGE_CACHE.lock();
    ensure_unreserved(key.object)?;
    let Some(entry) = cache.iter_mut().find(|entry| entry.key == key) else {
        return Ok(None);
    };
    entry.last_used = next_cache_access();
    Ok(Some((snapshot_page(entry)?, entry.valid_len)))
}

fn snapshot_page(entry: &CachedPage) -> Result<Arc<[u8; PAGE_BYTES]>, u64> {
    let Some(frame_phys) = entry.frame_phys else {
        return Ok(entry.bytes.clone());
    };
    let physical_offset = crate::mem::paging::physical_memory_offset()
        .ok_or_else(|| mnu_abi::status::Error::BackingFailure.into_raw())?;
    let mut bytes = [0u8; PAGE_BYTES];
    unsafe {
        core::ptr::copy_nonoverlapping(
            (frame_phys + physical_offset) as *const u8,
            bytes.as_mut_ptr(),
            PAGE_BYTES,
        );
    }
    Arc::try_new(bytes).map_err(|_| mnu_abi::status::Error::ResourceUnavailable.into_raw())
}

fn copy_to_frame(frame_phys: u64, offset: usize, input: &[u8]) -> Result<(), u64> {
    let end = offset
        .checked_add(input.len())
        .filter(|end| *end <= PAGE_BYTES)
        .ok_or(Error::InvalidArgument.into_raw())?;
    let base = crate::mem::paging::physical_memory_offset()
        .and_then(|direct| direct.checked_add(frame_phys))
        .filter(|base| base.checked_add(PAGE_BYTES as u64 - 1).is_some())
        .ok_or(Error::BackingFailure.into_raw())?;
    unsafe {
        core::ptr::copy_nonoverlapping(
            input.as_ptr(),
            (base as *mut u8).wrapping_add(offset),
            end - offset,
        );
    }
    Ok(())
}

fn cache_entry_is_evictable(entry: &CachedPage) -> bool {
    !entry.io_gate.is_reserved()
        && entry.dirty_range.is_none()
        && entry
            .frame_phys
            .is_none_or(|phys| !crate::mem::paging::user_frame_has_multiple_owners(phys))
}

fn next_cache_access() -> u64 {
    PAGE_CACHE_CLOCK.fetch_add(1, Ordering::Relaxed)
}

/// The key and held gate are inseparable: a delayed reply cannot publish to
/// an arbitrary backing or outlive the I/O exclusion which admitted it.
pub(crate) struct ProviderIoGuard {
    key: ObjectKey,
    _guard: super::object_io::IoGuard,
}

impl ProviderIoGuard {
    pub(crate) fn key(&self) -> ObjectKey {
        self.key
    }
}

pub(crate) fn update_provider_range(guard: &ProviderIoGuard, offset: u64, input: &[u8]) {
    update_cached_range(guard, offset, input);
}

pub(crate) fn lock_provider_io(
    object: &ProviderObject,
    identity: u64,
) -> Result<crate::task::operation::Scope<ProviderIoGuard>, mnu_abi::status::Error> {
    lock_provider_key(ObjectKey::Provider {
        endpoint_thread_id: object.endpoint_thread_id,
        endpoint_slot: object.endpoint_slot,
        endpoint_generation: object.endpoint_generation,
        identity,
    })
}

/// Overlays resident backing bytes without loading a page or making IPC calls.
pub(crate) fn overlay_provider_range(
    object: &ProviderObject,
    identity: u64,
    offset: u64,
    output: &mut [u8],
) -> Result<(), u64> {
    let end = offset
        .checked_add(output.len() as u64)
        .ok_or(mnu_abi::status::Error::LimitExceeded.into_raw())?;
    let key = ObjectKey::Provider {
        endpoint_thread_id: object.endpoint_thread_id,
        endpoint_slot: object.endpoint_slot,
        endpoint_generation: object.endpoint_generation,
        identity,
    };
    let mut cache = PAGE_CACHE.lock();
    ensure_unreserved(key)?;
    for entry in cache.iter_mut().filter(|entry| entry.key.object == key) {
        let page_start = entry
            .key
            .page_index
            .checked_mul(PAGE_BYTES as u64)
            .ok_or(mnu_abi::status::Error::BackingFailure.into_raw())?;
        let page_end = page_start
            .checked_add(entry.valid_len as u64)
            .ok_or(mnu_abi::status::Error::BackingFailure.into_raw())?;
        if page_start >= end || page_end <= offset {
            continue;
        }
        let bytes = snapshot_page(entry)?;
        super::cache_range::copy_overlap(offset, output, page_start, &bytes[..entry.valid_len])
            .map_err(|_| mnu_abi::status::Error::BackingFailure.into_raw())?;
        entry.last_used = next_cache_access();
    }
    Ok(())
}

fn lock_provider_key(
    key: ObjectKey,
) -> Result<crate::task::operation::Scope<ProviderIoGuard>, mnu_abi::status::Error> {
    use mnu_abi::status::Error;
    let gate = PROVIDER_IO.lock().try_get(
        key,
        crate::mem::object_io_native::new_lock,
        Error::ResourceUnavailable,
    )?;
    let gate = crate::task::operation::Scope::new(gate)?;
    let guard = gate
        .lock(|| {
            let _ = crate::task::yield_now();
        })
        .map_err(|_| Error::BackingFailure)?;
    crate::task::operation::Scope::new(ProviderIoGuard { key, _guard: guard })
}

fn invalidate_object(object: ObjectKey) -> Result<(), u64> {
    let mut cache = PAGE_CACHE.lock();
    if backing_is_reserved(object) {
        return Err(Error::NotReady.into_raw());
    }

    cache.retain(|entry| {
        entry.key.object != object
            || entry
                .frame_phys
                .is_some_and(crate::mem::paging::user_frame_has_multiple_owners)
    });

    bump_cache_mutation_epoch(object);
    Ok(())
}

fn update_cached_range(guard: &ProviderIoGuard, offset: u64, input: &[u8]) {
    let object = guard.key;
    if input.is_empty() {
        return;
    }

    let input_len = match u64::try_from(input.len()) {
        Ok(value) => value,
        Err(_) => return,
    };

    let end = match offset.checked_add(input_len) {
        Some(value) => value,
        None => return,
    };

    let mut cache = PAGE_CACHE.lock();

    for entry in cache.iter_mut().filter(|entry| entry.key.object == object) {
        let page_start = match entry.key.page_index.checked_mul(PAGE_BYTES as u64) {
            Some(value) => value,
            None => continue,
        };

        let page_end = match page_start.checked_add(PAGE_BYTES as u64) {
            Some(value) => value,
            None => continue,
        };

        let copy_start = core::cmp::max(offset, page_start);
        let copy_end = core::cmp::min(end, page_end);

        if copy_start >= copy_end {
            continue;
        }

        let input_start = match usize::try_from(copy_start - offset) {
            Ok(value) => value,
            Err(_) => continue,
        };

        let page_offset = match usize::try_from(copy_start - page_start) {
            Ok(value) => value,
            Err(_) => continue,
        };

        let count = match usize::try_from(copy_end - copy_start) {
            Ok(value) => value,
            Err(_) => continue,
        };

        let mut bytes = match snapshot_page(entry) {
            Ok(bytes) => *bytes,
            Err(_) => continue,
        };

        bytes[page_offset..page_offset + count]
            .copy_from_slice(&input[input_start..input_start + count]);

        entry.bytes = Arc::new(bytes);

        if let Some(frame_phys) = entry.frame_phys {
            if copy_to_frame(
                frame_phys,
                page_offset,
                &input[input_start..input_start + count],
            )
            .is_err()
            {
                continue;
            }
        }

        entry.valid_len = core::cmp::max(entry.valid_len, page_offset + count);

        entry.version = entry.version.wrapping_add(1);
        entry.last_used = next_cache_access();
    }

    bump_cache_mutation_epoch(object);
}

fn read_lower_until(source: &VmObjectSource, offset: u64, output: &mut [u8]) -> LowerReadOutcome {
    let mut bytes_read = 0usize;
    let io_limit = match source {
        VmObjectSource::Memory(_) => PAGE_BYTES,
        VmObjectSource::Provider { .. } => mnu_abi::provider::MAX_DATA_LEN,
    };

    while bytes_read < output.len() {
        let bytes_read_u64 = match u64::try_from(bytes_read) {
            Ok(value) => value,
            Err(_) => {
                return LowerReadOutcome {
                    bytes_read,
                    eof: false,
                    error: Some(mnu_abi::status::Error::LimitExceeded.into_raw()),
                };
            }
        };

        let current = match offset.checked_add(bytes_read_u64) {
            Some(value) => value,
            None => {
                return LowerReadOutcome {
                    bytes_read,
                    eof: false,
                    error: Some(mnu_abi::status::Error::LimitExceeded.into_raw()),
                };
            }
        };

        let request_len = core::cmp::min(output.len() - bytes_read, io_limit);

        let read = match source {
            VmObjectSource::Memory(memory) => memory
                .read_at(current, &mut output[bytes_read..bytes_read + request_len])
                .map_err(mnu_abi::status::Error::into_raw),
            VmObjectSource::Provider { object, .. } => crate::ipc::provider::read_at(
                object,
                current,
                &mut output[bytes_read..bytes_read + request_len],
            )
            .map_err(crate::result::OperationError::into_raw),
        };
        match read {
            Ok(0) => {
                return LowerReadOutcome {
                    bytes_read,
                    eof: true,
                    error: None,
                };
            }

            Ok(read) if read <= request_len => {
                bytes_read += read;
                if read < request_len {
                    return LowerReadOutcome {
                        bytes_read,
                        eof: true,
                        error: None,
                    };
                }
            }

            Ok(_) => {
                return LowerReadOutcome {
                    bytes_read,
                    eof: false,
                    error: Some(mnu_abi::status::Error::BackingFailure.into_raw()),
                };
            }

            Err(errno) => {
                return LowerReadOutcome {
                    bytes_read,
                    eof: false,
                    error: Some(errno),
                };
            }
        }
    }

    LowerReadOutcome {
        bytes_read,
        eof: false,
        error: None,
    }
}

fn write_lower(source: &VmObjectSource, offset: u64, input: &[u8]) -> Result<usize, u64> {
    match source {
        VmObjectSource::Memory(memory) => memory
            .write_at(offset, input)
            .map_err(mnu_abi::status::Error::into_raw),
        VmObjectSource::Provider { object, .. } => {
            crate::ipc::provider::write_at(object, offset, input)
                .map_err(crate::result::OperationError::into_raw)
        }
    }
}

fn cache_or_snapshot_page(
    key: PageKey,
    source: &[u8],
    valid_len: usize,
    expected_epoch: Option<u64>,
) -> Result<Option<(Arc<[u8; PAGE_BYTES]>, usize)>, u64> {
    if valid_len > PAGE_BYTES || source.len() < valid_len {
        return Err(Error::InvalidArgument.into_raw());
    }

    let mut cache = PAGE_CACHE.lock();

    ensure_unreserved(key.object)?;
    if let Some(existing) = cache.iter_mut().find(|entry| entry.key == key) {
        existing.last_used = next_cache_access();

        return Ok(Some((snapshot_page(existing)?, existing.valid_len)));
    }

    let Some(expected_epoch) = expected_epoch else {
        return Ok(None);
    };

    if cache_mutation_epoch(key.object) != expected_epoch {
        // This is not a capacity bypass: the lower bytes may predate a write
        // or invalidation. The loader must retry, not return those bytes.
        return Err(Error::NotReady.into_raw());
    }

    if cache.len() >= MAX_CACHED_PAGES {
        if let Some(lru) = cache
            .iter()
            .enumerate()
            .filter(|(_, entry)| cache_entry_is_evictable(entry))
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(index, _)| index)
        {
            cache.swap_remove(lru);
        } else {
            return Ok(None);
        }
    }

    let mut page = [0u8; PAGE_BYTES];

    if valid_len != 0 {
        page[..valid_len].copy_from_slice(&source[..valid_len]);
    }

    let bytes = Arc::new(page);

    cache.push(CachedPage {
        key,
        io_gate: retain_cache_gate(key.object)?,
        bytes: bytes.clone(),
        frame_phys: None,
        valid_len,
        dirty_range: None,
        writer: None,
        version: 0,
        last_used: next_cache_access(),
    });

    Ok(Some((bytes, valid_len)))
}

fn cache_mutation_epoch(object: ObjectKey) -> u64 {
    PROVIDER_IO
        .lock()
        .existing(&object)
        .map_or(0, |gate| gate.generation())
}

fn backing_is_reserved(object: ObjectKey) -> bool {
    PROVIDER_IO
        .lock()
        .existing(&object)
        .is_some_and(|gate| gate.is_reserved())
}

fn retain_cache_gate(object: ObjectKey) -> Result<super::object_io::IoLock, u64> {
    PROVIDER_IO
        .lock()
        .existing(&object)
        .ok_or(mnu_abi::status::Error::BackingFailure.into_raw())
}

/// Caller serializes admission with extent reservation through PAGE_CACHE.
fn ensure_unreserved(object: ObjectKey) -> Result<(), u64> {
    if let Some(gate) = PROVIDER_IO.lock().existing(&object) {
        if gate.is_unavailable() {
            return Err(Error::BackingFailure.into_raw());
        }
        if gate.is_reserved() {
            return Err(Error::NotReady.into_raw());
        }
    }
    Ok(())
}

fn with_cache_generation_native<T>(
    gate: &super::object_io::IoLock,
    generation: u64,
    install: impl FnOnce() -> Result<T, mnu_abi::status::Error>,
) -> Result<T, mnu_abi::status::Error> {
    // The mapping/process lock is held by the final installer. Taking the
    // cache lock here excludes mutation until its PTE has been published.
    let _cache = PAGE_CACHE.lock();
    if gate.is_unavailable() {
        return Err(mnu_abi::status::Error::BackingFailure);
    }
    if gate.is_reserved() || gate.generation() != generation {
        return Err(mnu_abi::status::Error::NotReady);
    }
    install()
}

fn bump_cache_mutation_epoch(object: ObjectKey) {
    if let Some(gate) = PROVIDER_IO.lock().existing(&object) {
        gate.advance_generation();
    }
}

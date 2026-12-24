//! 仮想メモリオブジェクトと容量制限付きページキャッシュ。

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

/// ページ例外の準備に失敗した理由。通常の読み取りで終端に達した場合と区別する。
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

struct DirtySnapshot {
    key: PageKey,
    bytes: Arc<[u8; PAGE_BYTES]>,
    dirty_start: usize,
    dirty_end: usize,
    version: u64,
    writer: Arc<ProviderObject>,
}

struct CachedPage {
    key: PageKey,
    // キャッシュが残る間は共有元の利用状態と世代も保持する。
    io_gate: super::object_io::IoLock,
    bytes: Arc<[u8; PAGE_BYTES]>,
    frame_phys: Option<u64>,
    valid_len: usize,
    dirty_range: Option<(usize, usize)>,
    // 変更を受け付けた書き込み元を保持する。読み取り専用の別名から同期しても書き込み権限を移さない。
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

/// プロセスのロックを外して共有元を解決する間、キャッシュのフレームを固定する。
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
        // ページ例外や入出力の合間も共有元の排他制御を維持する。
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

    /// ページ配置と同じ排他制御下で世代を検査し、カーネルのエラー型を保つ。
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

    /// マッピングの解除には共有元のデータを必要としない。解除中は呼び出し元が排他を保持する。
    /// サイズ変更中は退避したページ表の処理と予約解除が終わるまで編集を許可しない。
    pub(crate) fn check_mapping_removal(&self) -> Result<(), mnu_abi::status::Error> {
        match &self.source {
            VmObjectSource::Memory(memory) => {
                memory.with_generation_native(memory.generation(), || Ok(()))
            }
            VmObjectSource::Provider { _io_lock, .. } => {
                let _cache = PAGE_CACHE.lock();
                (!_io_lock.is_reserved())
                    .then_some(())
                    .ok_or(mnu_abi::status::Error::NotReady)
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

    /// データの読み込み、領域確保、キャッシュ更新を行わず常駐を調べる。
    /// ユーザーのページ表にないファイルページもキャッシュに常駐しうる。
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
        // RAM の範囲外だけを終端として扱う。同じ数値のプロバイダーエラーは区別する。
        if matches!(&self.source, VmObjectSource::Memory(_))
            && Error::from_raw(error) == Some(Error::InvalidArgument)
        {
            return VmPageError::OutsideBacking;
        }
        VmPageError::Operation(crate::result::OperationError::from_wire(error))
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
        // 最終ページの末尾はゼロで埋めたままアクセスを許可する。
        Ok((bytes, valid_len))
    }

    fn page_with_len(&self, page_index: u64) -> Result<(Arc<[u8; PAGE_BYTES]>, usize), u64> {
        let offset = page_index
            .checked_mul(PAGE_BYTES as u64)
            .ok_or(Error::InvalidArgument.into_raw())?;
        let VmObjectSource::Memory(memory) = &self.source else {
            return self.provider_page(self.page_key(page_index), offset);
        };

        // 通常の読み取りでは終端を返せるが、範囲外のページをゼロで埋めて公開してはいけない。
        if offset >= memory.length() {
            return Err(Error::InvalidArgument.into_raw());
        }
        let mut bytes = [0u8; PAGE_BYTES];
        let length = memory
            .read_at(offset, &mut bytes)
            .map_err(mnu_abi::status::Error::into_raw)?;
        Ok((Arc::new(bytes), length))
    }

    fn provider_page(
        &self,
        key: PageKey,
        offset: u64,
    ) -> Result<(Arc<[u8; PAGE_BYTES]>, usize), u64> {
        loop {
            let Some(page) = self.load_provider_page(key, offset)? else {
                continue;
            };
            return Ok(page);
        }
    }

    fn load_provider_page(
        &self,
        key: PageKey,
        offset: u64,
    ) -> Result<Option<(Arc<[u8; PAGE_BYTES]>, usize)>, u64> {
        if let Some(page) = cached_page(key)? {
            return Ok(Some(page));
        }

        let epoch = cache_mutation_epoch(key.object);
        let mut page = [0u8; PAGE_BYTES];
        let outcome = read_lower_until(&self.source, offset, &mut page);
        if let Some(errno) = outcome.error {
            return Err(errno);
        }

        let valid_len = outcome.bytes_read;
        let bytes = Arc::new(page);
        let stored = cache_or_snapshot_page(key, &bytes[..valid_len], valid_len, Some(epoch));
        if matches!(stored, Err(error) if error == Error::NotReady.into_raw()) {
            return Ok(None);
        }
        // 容量不足で登録できない場合もロック中に検証済みの内容だけを返す。
        Ok(Some(stored?.unwrap_or((bytes, valid_len))))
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
        read_provider(self, offset, output)
    }

    fn read_page_into(&self, offset: u64, output: &mut [u8]) -> Result<(usize, bool), u64> {
        let index = offset / PAGE_BYTES as u64;
        let start = (offset % PAGE_BYTES as u64) as usize;
        let (page, valid) = self.page_with_len(index)?;
        if start >= valid {
            return Ok((0, true));
        }

        let count = output.len().min(PAGE_BYTES.min(valid) - start);
        output[..count].copy_from_slice(&page[start..start + count]);
        Ok((count, valid < PAGE_BYTES))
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
            let Some(entry_index) =
                Self::loaded_entry(&mut cache, key, loaded, loaded_len, || {
                    _io_lock.generation() == epoch
                })?
            else {
                continue;
            };
            let frame_phys = Self::prepare_frame(&mut cache[entry_index])?;
            crate::mem::paging::retain_shared_user_frame(frame_phys)
                .map_err(|_| Error::ResourceUnavailable.into_raw())?;
            cache[entry_index].last_used = next_cache_access();
            return Ok(PreparedSharedPage {
                frame_phys,
                generation: PreparedGeneration::Provider(_io_lock.clone(), _io_lock.generation()),
            });
        }
    }

    fn loaded_entry(
        cache: &mut Vec<CachedPage>,
        key: PageKey,
        bytes: Arc<[u8; PAGE_BYTES]>,
        valid_len: usize,
        current: impl FnOnce() -> bool,
    ) -> Result<Option<usize>, u64> {
        if let Some(index) = cache.iter().position(|entry| entry.key == key) {
            return Ok(Some(index));
        }

        // 読み込み中に無効化された内容は登録せず、呼び出し側で取得し直す。
        if !current() {
            return Ok(None);
        }
        cache.push(CachedPage {
            key,
            io_gate: retain_cache_gate(key.object)?,
            bytes,
            frame_phys: None,
            valid_len,
            dirty_range: None,
            writer: None,
            version: 0,
            last_used: next_cache_access(),
        });
        Ok(Some(cache.len() - 1))
    }

    fn prepare_frame(entry: &mut CachedPage) -> Result<u64, VmPageError> {
        if let Some(frame) = entry.frame_phys {
            return Ok(frame);
        }

        // 終端以降の初期化済み領域を含め、一ページ全体のコピー後に公開する。
        let bytes: &[u8; PAGE_BYTES] = &entry.bytes;
        let frame = crate::mem::frame::allocate_frame()
            .map_err(|_| Error::ResourceUnavailable.into_raw())?;
        let frame_phys = frame.start_address().as_u64();
        if let Err(errno) = copy_to_frame(frame_phys, 0, bytes) {
            let _ = crate::mem::frame::deallocate_frame(frame);
            return Err(VmPageError::Operation(
                crate::result::OperationError::from_wire(errno),
            ));
        }

        entry.frame_phys = Some(frame_phys);
        Ok(frame_phys)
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

    /// 変更内容を共有キャッシュに記録する。永続化は同期時に行う。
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

            let Some(entry_index) =
                Self::loaded_entry(&mut cache, key, loaded, loaded_len, || {
                    cache_mutation_epoch(key.object) == epoch
                })?
            else {
                continue;
            };

            let entry = &mut cache[entry_index];

            let mut bytes = *snapshot_page(entry)?;

            let write_end = page_offset
                .checked_add(count)
                .ok_or(Error::LimitExceeded.into_raw())?;

            bytes[page_offset..write_end].copy_from_slice(&input[staged..staged + count]);

            entry.bytes = Arc::new(bytes);

            entry
                .frame_phys
                .map(|frame| copy_to_frame(frame, page_offset, &input[staged..staged + count]))
                .transpose()?;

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

    /// 指定範囲と重なる変更済みページを共有元に書き戻す。
    pub fn flush_range(&self, offset: u64, length: u64) -> Result<(), u64> {
        use mnu_abi::status::Error;

        if let VmObjectSource::Memory(_) = &self.source {
            // RAM への変更は別名からも参照でき、書き戻し先はない。
            // 縮小後に予約範囲が実体を超えても解除や同期を妨げない。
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
        // 書き戻しとキャッシュ更新の順序を保つ。待機と IPC の前に登録表のロックを外す。
        let _io_guard = if matches!(self.source, VmObjectSource::Provider { .. }) {
            Some(lock_provider_key(self.object_key()).map_err(mnu_abi::status::Error::into_raw)?)
        } else {
            None
        };
        self.flush_provider_range(offset, range_end)
    }

    /// 呼び出し元は入出力またはマッピングの予約によって共有元の排他を保持する。
    /// プロバイダーとの通信中は仮想メモリのロックを保持しない。
    fn flush_provider_range(&self, offset: u64, range_end: u64) -> Result<(), u64> {
        let snapshots = self.dirty_snapshots(offset, range_end)?;
        Self::write_snapshots(&snapshots)?;
        self.sync_writers(&snapshots)?;

        // 全ての同期が成功するまで変更記録を残し、失敗時は同じ範囲を再試行する。
        let mut cache = PAGE_CACHE.lock();
        for snapshot in &snapshots {
            Self::complete_write(&mut cache, snapshot);
        }
        // 書き込み元への最後の参照を手放す前にキャッシュのロックを外す。
        drop(cache);
        Ok(())
    }

    fn dirty_snapshots(&self, offset: u64, range_end: u64) -> Result<Vec<DirtySnapshot>, u64> {
        let mut cache = PAGE_CACHE.lock();
        let mut snapshots = Vec::new();
        let object_key = self.object_key();
        for entry in cache
            .iter_mut()
            .filter(|entry| entry.key.object == object_key)
        {
            Self::capture_dirty(entry, offset, range_end, &mut snapshots)?;
        }
        Ok(snapshots)
    }

    fn capture_dirty(
        entry: &mut CachedPage,
        offset: u64,
        range_end: u64,
        snapshots: &mut Vec<DirtySnapshot>,
    ) -> Result<(), u64> {
        let page_start = entry
            .key
            .page_index
            .checked_mul(PAGE_BYTES as u64)
            .ok_or_else(|| Error::BackingFailure.into_raw())?;
        let page_end = page_start
            .checked_add(PAGE_BYTES as u64)
            .ok_or_else(|| Error::BackingFailure.into_raw())?;
        if page_start >= range_end || page_end <= offset {
            return Ok(());
        }
        let Some((dirty_start, dirty_end)) = entry.dirty_range else {
            return Ok(());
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
        snapshots.push(DirtySnapshot {
            key: entry.key,
            bytes: snapshot_page(entry)?,
            dirty_start,
            dirty_end,
            version: entry.version,
            writer: writer.clone(),
        });
        Ok(())
    }

    fn write_snapshots(snapshots: &[DirtySnapshot]) -> Result<(), u64> {
        snapshots.iter().try_for_each(Self::write_snapshot)
    }

    fn write_snapshot(snapshot: &DirtySnapshot) -> Result<(), u64> {
        let DirtySnapshot {
            key,
            bytes,
            dirty_start,
            dirty_end,
            writer,
            ..
        } = snapshot;
        let page_start = key
            .page_index
            .checked_mul(PAGE_BYTES as u64)
            .ok_or_else(|| Error::BackingFailure.into_raw())?;
        let write_offset = page_start
            .checked_add(*dirty_start as u64)
            .ok_or_else(|| Error::BackingFailure.into_raw())?;
        let written =
            crate::ipc::provider::write_at(writer, write_offset, &bytes[*dirty_start..*dirty_end])
                .map_err(crate::result::OperationError::into_raw)?;
        if written != dirty_end - dirty_start {
            return Err(Error::BackingFailure.into_raw());
        }
        Ok(())
    }

    fn sync_writers(&self, snapshots: &[DirtySnapshot]) -> Result<(), u64> {
        let sync = |writer: &Arc<ProviderObject>| {
            crate::ipc::provider::sync(writer).map_err(crate::result::OperationError::into_raw)
        };
        if let ([], VmObjectSource::Provider { object, .. }) = (snapshots, &self.source) {
            return sync(object);
        }

        // 読み取り専用の別名から同期された場合も、変更を受け付けた書き込み元を使う。
        let writers = snapshots.iter().enumerate().filter(|(index, snapshot)| {
            !snapshots[..*index]
                .iter()
                .any(|prior| Arc::ptr_eq(&prior.writer, &snapshot.writer))
        });
        for (_, snapshot) in writers {
            sync(&snapshot.writer)?;
        }
        Ok(())
    }

    fn complete_write(cache: &mut [CachedPage], snapshot: &DirtySnapshot) {
        let Some(entry) = cache
            .iter_mut()
            .find(|entry| entry.key == snapshot.key && entry.version == snapshot.version)
        else {
            return;
        };

        if !entry
            .frame_phys
            .is_some_and(crate::mem::paging::user_frame_has_multiple_owners)
        {
            entry.dirty_range = None;
            entry.writer = None;
        }
        entry.last_used = next_cache_access();
    }

    /// マッピング解除後の後処理。隔離したデータは書き戻さず、解除も妨げない。
    /// その他の書き戻しエラーは呼び出し元に返し、通常の同期では検査を省かない。
    pub(crate) fn flush_unmapped_range(&self, offset: u64, length: u64) -> Result<(), u64> {
        let result = self.flush_range(offset, length);
        let unavailable = match &self.source {
            VmObjectSource::Provider { _io_lock, .. } => _io_lock.is_unavailable(),
            VmObjectSource::Memory(_) => false,
        };
        if unavailable
            && result
                .as_ref()
                .is_err_and(|error| Error::from_raw(*error) == Some(Error::BackingFailure))
        {
            return Ok(());
        }
        result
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

/// 識別子と排他を一緒に保持し、遅れた応答が別の共有元や排他解除後の状態を変更するのを防ぐ。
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

/// ページの読み込みや IPC を行わず、常駐中のデータを重ねる。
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

        if entry.frame_phys.is_some_and(|frame| {
            copy_to_frame(frame, page_offset, &input[input_start..input_start + count]).is_err()
        }) {
            continue;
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

            Ok(read) if read < request_len => {
                return LowerReadOutcome {
                    bytes_read: bytes_read + read,
                    eof: true,
                    error: None,
                };
            }
            Ok(read) if read == request_len => bytes_read += read,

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
        // 読み込んだ内容が変更や無効化より古い可能性がある。容量不足と区別し、読み込みから再試行する。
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

/// 呼び出し元はキャッシュのロックでサイズ変更の予約と受け入れ検査を直列化する。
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
    // 配置側はマッピングのロックを保持している。ここではページ表への反映までキャッシュの変更を防ぐ。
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

fn read_provider(object: &VmObject, offset: u64, output: &mut [u8]) -> Result<usize, u64> {
    let mut copied = 0usize;

    while copied < output.len() {
        let current = offset
            .checked_add(copied as u64)
            .ok_or(Error::LimitExceeded.into_raw())?;

        // 後続ページの取得に失敗しても読み取り済みの長さを返す。
        let result = object.read_page_into(current, &mut output[copied..]);
        if copied != 0 && result.is_err() {
            break;
        }
        let (count, last) = result?;
        copied += count;
        if last {
            break;
        }
    }

    Ok(copied)
}

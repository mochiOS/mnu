use crate::interrupt::spinlock::SpinLock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::capability::{CapabilitySet, KernelAuthority, KernelAuthoritySet, KernelCapability};

use super::handle_table::ObjectHandleTable;
use super::ids::{PrivilegeLevel, ProcessId, ProcessState};
use super::launch_context::LaunchContext;

/// プロセス単位の resource limit
#[derive(Clone, Copy, Debug)]
pub struct ResourceLimits {
    pub max_threads: usize,
    pub max_ipc_queue: usize,
    pub max_ipc_bytes: usize,
    /// Maximum extent of each native RAM object created by this process.
    /// Mapping admission and resident accounting are independent mechanisms.
    pub max_memory_object_pages: usize,
    pub max_mmio_ranges: usize,
    pub max_irq_binds: usize,
    pub max_cext_instances: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_threads: 64,
            max_ipc_queue: crate::config::kernel().ipc.mailbox_cap,
            max_ipc_bytes: crate::config::kernel().ipc.max_msg_size,
            max_memory_object_pages: crate::config::kernel().memory.max_object_pages,
            max_mmio_ranges: 16,
            max_irq_binds: 8,
            max_cext_instances: 8,
        }
    }
}

#[derive(Clone, Debug)]
pub enum MemoryBacking {
    Anonymous {
        data: alloc::vec::Vec<u8>,
    },
    File {
        object: Arc<crate::mem::vm_object::VmObject>,
        offset: u64,
    },
}

#[derive(Clone, Debug)]
pub struct MemoryRegion {
    start: u64,
    len: u64,
    access: u64,
    max_access: u64,
    access_ranges: alloc::vec::Vec<MemoryAccessRange>,
    options: u64,
    backing: MemoryBacking,
    // Sorted and unique, including after clone, slice and range removal.
    dirty_pages: alloc::vec::Vec<u64>,
}

#[derive(Clone, Copy, Debug)]
struct MemoryAccessRange {
    start: u64,
    end: u64,
    access: u64,
}

/// Prepared under the same VM exclusion as its eventual publication.
pub(crate) struct PreparedAccess(Vec<MemoryAccessRange>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Generic VM metadata planning failures; syscall status conversion is separate.
pub enum MemoryRangeError {
    InvalidRange,
    Allocation,
}

#[derive(Clone, Debug)]
pub struct DmaBuffer {
    handle: u64,
    virt_start: u64,
    len: u64,
    phys_start: u64,
    page_count: usize,
}

#[derive(Clone, Debug)]
pub struct MmioMapping {
    virt_start: u64,
    len: u64,
    phys_start: u64,
    writable: bool,
}

impl DmaBuffer {
    pub fn new(handle: u64, virt_start: u64, len: u64, phys_start: u64, page_count: usize) -> Self {
        Self {
            handle,
            virt_start,
            len,
            phys_start,
            page_count,
        }
    }

    pub fn handle(&self) -> u64 {
        self.handle
    }

    pub fn virt_start(&self) -> u64 {
        self.virt_start
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn phys_start(&self) -> u64 {
        self.phys_start
    }

    pub fn page_count(&self) -> usize {
        self.page_count
    }

    pub fn end(&self) -> Option<u64> {
        self.virt_start.checked_add(self.len)
    }
}

impl MmioMapping {
    pub fn new(virt_start: u64, len: u64, phys_start: u64, writable: bool) -> Self {
        Self {
            virt_start,
            len,
            phys_start,
            writable,
        }
    }

    pub fn virt_start(&self) -> u64 {
        self.virt_start
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn phys_start(&self) -> u64 {
        self.phys_start
    }

    pub fn writable(&self) -> bool {
        self.writable
    }

    pub fn end(&self) -> Option<u64> {
        self.virt_start.checked_add(self.len)
    }
}

impl MemoryRegion {
    /// Copy exact VM metadata without changing backing authority or offsets.
    pub(crate) fn try_clone(&self) -> core::result::Result<Self, mnu_abi::status::Error> {
        fn copied<T: Copy>(source: &[T]) -> core::result::Result<Vec<T>, mnu_abi::status::Error> {
            let mut result = Vec::new();
            result
                .try_reserve_exact(source.len())
                .map_err(|_| mnu_abi::status::Error::ResourceUnavailable)?;
            result.extend_from_slice(source);
            Ok(result)
        }
        let backing = match &self.backing {
            MemoryBacking::Anonymous { data } => MemoryBacking::Anonymous {
                data: copied(data)?,
            },
            MemoryBacking::File { object, offset } => MemoryBacking::File {
                object: Arc::clone(object),
                offset: *offset,
            },
        };
        Ok(Self {
            start: self.start,
            len: self.len,
            access: self.access,
            max_access: self.max_access,
            access_ranges: copied(&self.access_ranges)?,
            options: self.options,
            backing,
            dirty_pages: copied(&self.dirty_pages)?,
        })
    }

    pub fn file_backed(
        start: u64,
        len: u64,
        access: u64,
        options: u64,
        object: Arc<crate::mem::vm_object::VmObject>,
        offset: u64,
        max_access: u64,
    ) -> Self {
        Self {
            start,
            len,
            access,
            max_access,
            access_ranges: alloc::vec::Vec::new(),
            options,
            backing: MemoryBacking::File { object, offset },
            dirty_pages: alloc::vec::Vec::new(),
        }
    }

    pub fn anonymous(start: u64, len: u64, access: u64, options: u64) -> Self {
        Self {
            start,
            len,
            access,
            max_access: mnu_abi::MEMORY_ACCESS_ALL,
            access_ranges: alloc::vec::Vec::new(),
            options,
            backing: MemoryBacking::Anonymous {
                data: alloc::vec::Vec::new(),
            },
            dirty_pages: alloc::vec::Vec::new(),
        }
    }

    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn end(&self) -> Option<u64> {
        self.start.checked_add(self.len)
    }

    pub fn contains(&self, addr: u64) -> bool {
        self.end()
            .map(|end| addr >= self.start && addr < end)
            .unwrap_or(false)
    }

    pub fn backing(&self) -> &MemoryBacking {
        &self.backing
    }

    /// Read-only RAM backing observation for an address in this retained
    /// region. Caller holds VM exclusion; no fault or provider I/O occurs.
    pub(crate) fn backing_page_is_resident(
        &self,
        address: u64,
    ) -> Result<bool, mnu_abi::status::Error> {
        let relative = address
            .checked_sub(self.start)
            .filter(|offset| *offset < self.len)
            .ok_or(mnu_abi::status::Error::InvalidAddress)?;
        match &self.backing {
            MemoryBacking::Anonymous { data, .. } => Ok(relative < data.len() as u64),
            MemoryBacking::File { object, offset, .. } => {
                let page = offset
                    .checked_add(relative)
                    .ok_or(mnu_abi::status::Error::InvalidAddress)?
                    / 4096;
                object.page_is_resident(page)
            }
        }
    }

    pub fn backing_mut(&mut self) -> &mut MemoryBacking {
        &mut self.backing
    }

    /// Retains an aligned subrange without losing its backing authority,
    /// object offset, dirty-page indices, or access overrides.
    fn slice(&self, start: u64, end: u64) -> core::result::Result<Self, MemoryRangeError> {
        use MemoryRangeError::{Allocation, InvalidRange};
        if start < self.start || end > self.end().ok_or(InvalidRange)? || start >= end {
            return Err(InvalidRange);
        }
        let delta = start.checked_sub(self.start).ok_or(InvalidRange)?;
        let len = end - start;
        // This is a preflight operation for VM edits. Never invoke infallible
        // Vec cloning here: memory pressure must leave the original mapping live.
        let backing = match &self.backing {
            MemoryBacking::File { object, offset } => MemoryBacking::File {
                object: Arc::clone(object),
                offset: offset.checked_add(delta).ok_or(InvalidRange)?,
            },
            MemoryBacking::Anonymous { data } => {
                let source = if data.is_empty() {
                    &[][..]
                } else {
                    let first = usize::try_from(delta).map_err(|_| InvalidRange)?;
                    let last = usize::try_from(delta.checked_add(len).ok_or(InvalidRange)?)
                        .map_err(|_| InvalidRange)?;
                    data.get(first..last).ok_or(InvalidRange)?
                };
                let mut copy = Vec::new();
                copy.try_reserve_exact(source.len())
                    .map_err(|_| Allocation)?;
                copy.extend_from_slice(source);
                MemoryBacking::Anonymous { data: copy }
            }
        };
        let mut access_ranges = Vec::new();
        for range in &self.access_ranges {
            let low = range.start.max(start);
            let high = range.end.min(end);
            if low < high {
                access_ranges.try_reserve(1).map_err(|_| Allocation)?;
                access_ranges.push(MemoryAccessRange {
                    start: low,
                    end: high,
                    access: range.access,
                });
            }
        }
        let first_page = delta / 4096;
        let last_page = first_page.checked_add(len / 4096).ok_or(InvalidRange)?;
        let mut dirty_pages = Vec::new();
        for &page in &self.dirty_pages {
            if first_page <= page && page < last_page {
                dirty_pages.try_reserve(1).map_err(|_| Allocation)?;
                dirty_pages.push(page - first_page);
            }
        }
        Ok(Self {
            start,
            len,
            access: self.access,
            max_access: self.max_access,
            access_ranges,
            options: self.options,
            backing,
            dirty_pages,
        })
    }

    pub fn mark_dirty_page(&mut self, page_index: u64) {
        // Sequential first writes must not rescan every preceding dirty page.
        if self
            .dirty_pages
            .last()
            .is_none_or(|last| *last < page_index)
        {
            self.dirty_pages.push(page_index);
        } else if let Err(index) = self.dirty_pages.binary_search(&page_index) {
            self.dirty_pages.insert(index, page_index);
        }
    }

    pub fn take_dirty_pages(&mut self) -> alloc::vec::Vec<u64> {
        core::mem::take(&mut self.dirty_pages)
    }

    pub fn clear_dirty_pages(&mut self, first_page: u64, page_count: u64) {
        let end_page = first_page.saturating_add(page_count);
        self.dirty_pages
            .retain(|page| *page < first_page || *page >= end_page);
    }

    pub fn dirty_pages(&self) -> &[u64] {
        &self.dirty_pages
    }

    /// Bound anonymous read-ahead to a single permission span and leaf table.
    /// Writable regions still need a write fault to record the first store.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn private_read_window(&self, page: u64) -> u64 {
        let Some((access, end)) = self.access_span(page) else {
            return 0;
        };
        if self.is_shared()
            || self.backing().file_object().is_some()
            || access == 0
            || access & mnu_abi::MEMORY_ACCESS_EXECUTE != 0
        {
            return 0;
        }
        let window = if page - self.start < 8192 { 1 } else { 32 };
        ((end - page) / 4096).min(512 - (page / 4096) % 512).min(window)
    }

    /// Keep isolated writes sparse. After two adjacent writable pages, allow
    /// a bounded run within this exact protection interval and L1 table.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn private_write_window(&mut self, page: u64) -> u64 {
        let Some((access, end)) = self.access_span(page) else {
            return 0;
        };
        if self.is_shared()
            || self.backing().file_object().is_some()
            || access & mnu_abi::MEMORY_ACCESS_WRITE == 0
            || access & mnu_abi::MEMORY_ACCESS_EXECUTE != 0
        {
            return 0;
        }
        self.write_window(page, end, 128)
    }

    /// Only prepopulate shared RAM on a sustained write stream. Isolated
    /// stores and changes in protection stay on the ordinary fault path.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn shared_write_window(&mut self, page: u64) -> u64 {
        let Some((access, end)) = self.access_span(page) else {
            return 0;
        };
        if !self.is_shared()
            || access & mnu_abi::MEMORY_ACCESS_WRITE == 0
            || access & mnu_abi::MEMORY_ACCESS_EXECUTE != 0
        {
            return 0;
        }
        match self.write_window(page, end, 32) {
            0 | 1 => 0,
            n => n,
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn write_window(&mut self, page: u64, end: u64, limit: u64) -> u64 {
        const PAGE: u64 = 4096;
        let available = ((end - page) / PAGE).min(512 - (page / PAGE) % 512).min(limit);
        let index = (page - self.start) / PAGE;
        if available <= 1 || index < 2 {
            return available.min(1);
        }
        // Sorted, unique page indices let us check a run by its endpoints.
        // Ramp up only for sustained streams. Never depend on extra storage
        // for a speculative run in order to satisfy the faulting write.
        let preceding = self.dirty_pages.partition_point(|&p| p < index);
        for (prior, window) in [(64, 128), (16, 64), (4, 16), (2, 4)] {
            if preceding >= prior && self.dirty_pages[preceding - prior] == index - prior as u64 {
                let count = available.min(window);
                if self.dirty_pages.try_reserve(count as usize).is_ok() {
                    return count;
                }
                break;
            }
        }
        1
    }

    pub fn is_writable(&self) -> bool {
        self.access & mnu_abi::MEMORY_ACCESS_WRITE != 0
    }

    pub fn allows_read_at(&self, address: u64) -> bool {
        self.access_at(address).is_some_and(|access| access != 0)
    }

    pub fn allows_write_at(&self, address: u64) -> bool {
        self.access_at(address)
            .is_some_and(|access| access & mnu_abi::MEMORY_ACCESS_WRITE != 0)
    }

    pub fn allows_execute_at(&self, address: u64) -> bool {
        self.access_at(address)
            .is_some_and(|access| access & mnu_abi::MEMORY_ACCESS_EXECUTE != 0)
    }

    #[inline(never)]
    pub fn allows_write_range(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        let mut address = start;
        while address < end {
            let Some((access, limit)) = self.access_span(address) else {
                return false;
            };
            if access & mnu_abi::MEMORY_ACCESS_WRITE == 0 {
                return false;
            }
            address = limit.min(end);
        }
        true
    }

    /// Exclusive end of the current readable protection interval. A lazy
    /// reservation requires no resident PTE, but PROT_NONE remains a hole.
    pub(crate) fn readable_until(&self, address: u64) -> Option<u64> {
        let (access, end) = self.access_span(address)?;
        (access != 0).then_some(end)
    }

    /// Prepare every allocation before a PTE edit. Failure leaves metadata intact.
    pub(crate) fn prepare_access(
        &self,
        start: u64,
        len: u64,
        access: u64,
    ) -> core::result::Result<PreparedAccess, mnu_abi::status::Error> {
        use mnu_abi::status::Error;
        if !self.permits_access(access) {
            return Err(Error::AccessDenied);
        }
        let end = start.checked_add(len).ok_or(Error::InvalidArgument)?;
        if start < self.start || end > self.end().unwrap_or(0) || start >= end {
            return Err(Error::InvalidArgument);
        }
        let capacity = self
            .access_ranges
            .len()
            .checked_add(3)
            .ok_or(Error::ResourceUnavailable)?;
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(capacity)
            .map_err(|_| Error::ResourceUnavailable)?;
        for &range in &self.access_ranges {
            if range.end <= start || range.start >= end {
                ranges.push(range);
                continue;
            }
            if range.start < start {
                ranges.push(MemoryAccessRange {
                    end: start,
                    ..range
                });
            }
            if range.end > end {
                ranges.push(MemoryAccessRange {
                    start: end,
                    ..range
                });
            }
        }
        if access != self.access {
            ranges.push(MemoryAccessRange { start, end, access });
        }
        ranges.sort_unstable_by_key(|range| range.start);
        // Compact in place: publication must never allocate after PTE mutation.
        let mut used = 0;
        for index in 0..ranges.len() {
            let range = ranges[index];
            if used != 0
                && ranges[used - 1].end == range.start
                && ranges[used - 1].access == range.access
            {
                ranges[used - 1].end = range.end;
            } else {
                ranges[used] = range;
                used += 1;
            }
        }
        ranges.truncate(used);
        Ok(PreparedAccess(ranges))
    }

    pub(crate) fn publish_access(&mut self, prepared: PreparedAccess) {
        self.access_ranges = prepared.0;
    }

    fn access_at(&self, address: u64) -> Option<u64> {
        self.access_span(address).map(|(access, _)| access)
    }

    fn access_span(&self, address: u64) -> Option<(u64, u64)> {
        if !self.contains(address) {
            return None;
        }
        // prepare_access/slice keep non-overlapping overrides sorted. Binary
        // search bounds lookup work even for a heavily fragmented region.
        let index = self
            .access_ranges
            .partition_point(|range| range.end <= address);
        match self.access_ranges.get(index) {
            Some(range) if range.start <= address => Some((range.access, range.end)),
            Some(range) => Some((self.access, range.start.min(self.end()?))),
            None => Some((self.access, self.end()?)),
        }
    }

    pub fn permits_access(&self, access: u64) -> bool {
        access & !self.max_access == 0
    }

    pub fn is_shared(&self) -> bool {
        self.options & mnu_abi::MEMORY_MAP_SHARED != 0
    }
}

impl MemoryBacking {
    pub fn file_object(&self) -> Option<&Arc<crate::mem::vm_object::VmObject>> {
        match self {
            MemoryBacking::Anonymous { .. } => None,
            MemoryBacking::File { object, .. } => Some(object),
        }
    }

    pub fn file_offset(&self) -> u64 {
        match self {
            MemoryBacking::Anonymous { .. } => 0,
            MemoryBacking::File { offset, .. } => *offset,
        }
    }
}

/// Stable native process lifecycle object retained by `ProcessHandle`s after
/// execution resources leave the process table.
#[derive(Debug)]
pub struct ProcessObject {
    id: ProcessId,
    state: AtomicU8,
    exit_code: AtomicU64,
    image_revision: AtomicU64,
    authority_activity: super::authority_transition::Activity,
    user_cpu_ticks: AtomicU64,
    kernel_cpu_ticks: AtomicU64,
    memory: crate::mem::residency_native::ProcessStats,
}

impl ProcessObject {
    // Internal admission barrier, not a published lifecycle state. Waiters
    // continue to observe RUNNING until every execution context is stopped.
    const STOPPING: u8 = 3;

    fn new(id: ProcessId) -> Self {
        Self {
            id,
            state: AtomicU8::new(mnu_abi::PROCESS_STATE_RUNNING as u8),
            exit_code: AtomicU64::new(0),
            image_revision: AtomicU64::new(0),
            authority_activity: super::authority_transition::Activity::new(),
            user_cpu_ticks: AtomicU64::new(0),
            kernel_cpu_ticks: AtomicU64::new(0),
            memory: crate::mem::residency_native::ProcessStats::new(),
        }
    }

    pub(crate) fn memory_usage(&self) -> Option<crate::mem::residency::Snapshot> {
        self.memory.snapshot()
    }

    pub const fn id(&self) -> ProcessId {
        self.id
    }

    /// Cumulative execution ticks, including threads which have been reclaimed.
    pub fn cpu_ticks(&self) -> u64 {
        self.user_cpu_ticks()
            .saturating_add(self.kernel_cpu_ticks())
    }

    pub fn user_cpu_ticks(&self) -> u64 {
        self.user_cpu_ticks.load(Ordering::Relaxed)
    }

    pub fn kernel_cpu_ticks(&self) -> u64 {
        self.kernel_cpu_ticks.load(Ordering::Relaxed)
    }

    pub(super) fn note_cpu_tick(&self, user_mode: bool) {
        let counter = if user_mode {
            &self.user_cpu_ticks
        } else {
            &self.kernel_cpu_ticks
        };
        let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |ticks| {
            Some(ticks.saturating_add(1))
        });
    }

    pub fn is_exited(&self) -> bool {
        self.state.load(Ordering::Acquire) == mnu_abi::PROCESS_STATE_EXITED as u8
    }

    pub(crate) fn accepts_threads(&self) -> bool {
        self.state.load(Ordering::Acquire) == mnu_abi::PROCESS_STATE_RUNNING as u8
    }

    /// Elect one termination owner without allocating or publishing exit early.
    /// Thread admission checks the same state under the thread queue lock.
    pub(crate) fn begin_termination(&self) -> bool {
        self.state
            .compare_exchange(
                mnu_abi::PROCESS_STATE_RUNNING as u8,
                Self::STOPPING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn exit_code(&self) -> u64 {
        self.exit_code.load(Ordering::Acquire)
    }

    pub fn image_revision(&self) -> u64 {
        self.image_revision.load(Ordering::Acquire)
    }

    pub(crate) fn authority_activity(&self) -> &super::authority_transition::Activity {
        &self.authority_activity
    }

    /// Image transitions serialize preparation and commit for this process.
    /// Reserve no value on failure: exhaustion must be detected before any
    /// irreversible change to the live image, never wrapped or saturated.
    pub(crate) fn next_image_revision(&self) -> Option<u64> {
        self.image_revision().checked_add(1)
    }

    /// Called only after a new image and its opaque context are committed,
    /// while the process's image-transition guard still excludes replacement.
    pub(crate) fn commit_image_revision(&self, revision: u64) {
        self.image_revision.store(revision, Ordering::Release);
    }

    fn mark_exited(&self, exit_code: u64) {
        self.exit_code.store(exit_code, Ordering::Relaxed);
        self.state
            .store(mnu_abi::PROCESS_STATE_EXITED as u8, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationProvenance {
    BuiltIn,
    VerifiedPackage,
    Development,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationIdentity {
    package_id: String,
    developer_id: String,
    subject_key_id: [u8; 32],
    provenance: ApplicationProvenance,
}

#[derive(Clone, Debug)]
pub struct PendingExecSecurity {
    pub path: String,
    pub authorized_thread: crate::task::ThreadId,
    pub executable_digest: [u8; 32],
    pub capabilities: CapabilitySet,
    pub kernel_authorities: KernelAuthoritySet,
    pub identity: ApplicationIdentity,
    pub kind: PendingExecKind,
    pub execution_class: mnu_abi::exec::ExecutionClass,
    /// Native process authority generation captured at publication.
    pub authority_revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingExecKind {
    ImageReplace,
    ImageInstall { image_revision: u64 },
    Spawn,
    SpawnImage,
    SpawnInherit,
}

impl ApplicationIdentity {
    pub fn try_clone(&self) -> core::result::Result<Self, mnu_abi::status::Error> {
        fn owned(value: &str) -> core::result::Result<String, mnu_abi::status::Error> {
            let mut result = String::new();
            result
                .try_reserve_exact(value.len())
                .map_err(|_| mnu_abi::status::Error::ResourceUnavailable)?;
            result.push_str(value);
            Ok(result)
        }
        Ok(Self {
            package_id: owned(&self.package_id)?,
            developer_id: owned(&self.developer_id)?,
            subject_key_id: self.subject_key_id,
            provenance: self.provenance,
        })
    }

    pub fn new(
        package_id: String,
        developer_id: String,
        subject_key_id: [u8; 32],
        provenance: ApplicationProvenance,
    ) -> Self {
        Self {
            package_id,
            developer_id,
            subject_key_id,
            provenance,
        }
    }

    pub fn package_id(&self) -> &str {
        &self.package_id
    }

    pub fn developer_id(&self) -> &str {
        &self.developer_id
    }

    pub const fn subject_key_id(&self) -> &[u8; 32] {
        &self.subject_key_id
    }

    pub const fn provenance(&self) -> ApplicationProvenance {
        self.provenance
    }
}

/// プロセス構造体
///
/// メモリ空間とリソースを管理する実行単位。
/// 1つ以上のスレッドを持つ。
pub struct Process {
    /// プロセスID
    id: ProcessId,
    object: Arc<ProcessObject>,
    /// 検証済みinstall metadataから導出されたapplication identity。
    application_identity: Option<ApplicationIdentity>,
    /// Measurement of the original loaded bytes, not of mutable runtime pages.
    image_digest: Option<[u8; 32]>,
    pending_exec_security: Option<PendingExecSecurity>,
    exec_authority_revision: u64,
    /// プロセス名 (固定長バッファ)
    name: [u8; 32],
    /// 有効な名前の長さ
    name_len: usize,
    /// プロセスの状態
    state: ProcessState,
    /// 権限レベル
    privilege: PrivilegeLevel,
    /// プロセスに付与された capability（カーネルが保持）
    ///
    /// ユーザープロセスが自分で capability を増やせると sandbox を回避できるため、
    /// 変更は信頼済みの起動経路からのみ行う。
    capabilities: CapabilitySet,
    /// object-scoped kernel authority
    kernel_authorities: KernelAuthoritySet,
    /// ページテーブルのアドレス（メモリ空間）。Noneの場合はカーネル空間を共有。
    page_table: Option<u64>,
    /// page_table をこの Process が所有しているかどうか
    page_table_owned: bool,
    pending_image_root: Option<Arc<crate::mem::detached_roots::Root>>,
    /// Next native VM placement hint; neither a reservation nor memory usage.
    mapping_cursor: u64,
    /// DMA 専用仮想アドレス領域の開始
    dma_start: u64,
    /// DMA 専用仮想アドレス領域の現在位置
    dma_end: u64,
    /// IPCで受信した共有ページ用仮想アドレス領域の現在位置
    ipc_mapping_end: u64,
    /// ユーザースタックの現在の最低マップアドレス（下向きに伸びる）
    stack_bottom: u64,
    /// ユーザースタックのトップアドレス（初期 RSP 付近）
    stack_top: u64,
    /// 実行ファイルのパス
    exe_path: String,
    /// 優先度（0が最高、値が大きいほど低い）
    priority: u8,
    /// 前景プロセスとして待ち時間を優先する
    foreground: bool,
    /// 終了コード（生存中はNone）
    exit_code: Option<u64>,
    /// Process-local references to kernel mechanism objects.
    object_handles: alloc::boxed::Box<ObjectHandleTable>,
    /// Opaque inherited-handle names supplied by the trusted launch path.
    launch_context: alloc::boxed::Box<LaunchContext>,
    /// Native anonymous and object-backed virtual-memory regions.
    memory_regions: alloc::vec::Vec<MemoryRegion>,
    /// 借用 MMIO マッピング
    mmio_mappings: Vec<MmioMapping>,
    /// カーネル管理 DMA バッファ
    dma_buffers: Vec<DmaBuffer>,
    /// プロセスごとの resource limit
    resource_limits: ResourceLimits,
}

impl Process {
    /// 新しいプロセスを作成
    ///
    /// # Arguments
    /// * `name` - プロセス名
    /// * `privilege` - 権限レベル
    /// * `priority` - プロセスの優先度
    pub fn try_new(
        name: &str,
        privilege: PrivilegeLevel,
        priority: u8,
    ) -> core::result::Result<Self, mnu_abi::status::Error> {
        use alloc::boxed::Box;
        use mnu_abi::status::Error;

        let mut name_buf = [0u8; 32];
        let bytes = name.as_bytes();
        let len = core::cmp::min(bytes.len(), 32);
        name_buf[..len].copy_from_slice(&bytes[..len]);

        let id = ProcessId::new();
        let object =
            Arc::try_new(ProcessObject::new(id)).map_err(|_| Error::ResourceUnavailable)?;
        let object_handles =
            Box::try_new(ObjectHandleTable::new()).map_err(|_| Error::ResourceUnavailable)?;
        let launch_context =
            Box::try_new(LaunchContext::new()).map_err(|_| Error::ResourceUnavailable)?;
        Ok(Self {
            id,
            object,
            application_identity: None,
            image_digest: None,
            pending_exec_security: None,
            exec_authority_revision: 1,
            name: name_buf,
            name_len: len,
            state: ProcessState::Running,
            privilege,
            capabilities: CapabilitySet::empty(),
            kernel_authorities: KernelAuthoritySet::empty(),
            page_table: None, // TODO: ページテーブル実装後に設定
            page_table_owned: true,
            pending_image_root: None,
            mapping_cursor: 0,
            dma_start: 0,
            dma_end: 0,
            ipc_mapping_end: 0,
            stack_bottom: 0,
            stack_top: 0,
            exe_path: String::new(),
            priority,
            foreground: false,
            exit_code: None,
            object_handles,
            launch_context,
            memory_regions: alloc::vec::Vec::new(),
            mmio_mappings: Vec::new(),
            dma_buffers: Vec::new(),
            resource_limits: ResourceLimits::default(),
        })
    }

    /// プロセスIDを取得
    pub fn id(&self) -> ProcessId {
        self.id
    }

    pub fn process_object(&self) -> Arc<ProcessObject> {
        Arc::clone(&self.object)
    }

    /// セキュリティIDを取得
    pub fn security_identity(&self) -> Option<&str> {
        self.application_identity
            .as_ref()
            .map(ApplicationIdentity::package_id)
    }

    pub fn application_identity(&self) -> Option<&ApplicationIdentity> {
        self.application_identity.as_ref()
    }

    /// application identityを設定する（信頼済み起動経路専用）。
    pub(crate) fn set_application_identity(&mut self, identity: ApplicationIdentity) {
        self.application_identity = Some(identity);
    }

    pub(crate) fn image_digest(&self) -> Option<[u8; 32]> {
        self.image_digest
    }

    pub(crate) fn set_image_digest(&mut self, digest: [u8; 32]) {
        self.image_digest = Some(digest);
    }

    pub(crate) fn authorize_next_exec(
        &mut self,
        mut authorization: PendingExecSecurity,
    ) -> core::result::Result<(), mnu_abi::status::Error> {
        // Exhaustion never wraps back to a previously approved generation.
        if self.exec_authority_revision == u64::MAX {
            return Err(mnu_abi::status::Error::LimitExceeded);
        }
        authorization.authority_revision = self.exec_authority_revision;
        self.pending_exec_security = Some(authorization);
        Ok(())
    }

    /// A replacement may attenuate current authority, never restore a grant
    /// revoked since its authorization. Caller holds the process-table borrow.
    /// Explicit installation additionally requires the same measured image
    /// revision and can install ordinary grants only at the image commit.
    pub(crate) fn permits_image_authorization(&self, authorization: &PendingExecSecurity) -> bool {
        authorization.authority_revision == self.exec_authority_revision
            && self.exec_authority_revision != u64::MAX
            && match authorization.kind {
                PendingExecKind::ImageReplace => {
                    authorization.capabilities.is_subset_of(&self.capabilities)
                        && authorization
                            .kernel_authorities
                            .is_subset_of(&self.kernel_authorities)
                }
                PendingExecKind::ImageInstall { image_revision } => {
                    self.image_digest.is_some()
                        && image_revision == self.process_object().image_revision()
                        && authorization.kernel_authorities.is_empty()
                }
                _ => false,
            }
    }

    /// Current-domain creation cannot restore authority revoked after capture
    /// or authorization. Its identity and measurement come from this process.
    pub(crate) fn permits_inherited_spawn_authorization(
        &self,
        authorization: &PendingExecSecurity,
    ) -> bool {
        authorization.kind == PendingExecKind::SpawnInherit
            && authorization.authority_revision == self.exec_authority_revision
            && self.exec_authority_revision != u64::MAX
            && self.application_identity.as_ref() == Some(&authorization.identity)
            && self.image_digest == Some(authorization.executable_digest)
            && authorization.capabilities.is_subset_of(&self.capabilities)
            && authorization
                .kernel_authorities
                .is_subset_of(&self.kernel_authorities)
    }

    pub(crate) fn take_exec_authorization(
        &mut self,
        path: &str,
        thread: crate::task::ThreadId,
    ) -> Option<PendingExecSecurity> {
        if !self
            .pending_exec_security
            .as_ref()
            .is_some_and(|authorization| {
                authorization.path == path && authorization.authorized_thread == thread
            })
        {
            return None;
        }
        // Consume a matching one-shot even when it has become invalid. A
        // later capability grant must not resurrect an already rejected permit.
        let authorization = self.pending_exec_security.take()?;
        if authorization.authority_revision != self.exec_authority_revision
            || self.exec_authority_revision == u64::MAX
            || (matches!(
                authorization.kind,
                PendingExecKind::ImageReplace | PendingExecKind::ImageInstall { .. }
            ) && !self.permits_image_authorization(&authorization))
            || (authorization.kind == PendingExecKind::SpawnInherit
                && !self.permits_inherited_spawn_authorization(&authorization))
        {
            return None;
        }
        Some(authorization)
    }

    /// サービスIDを取得
    /// capability 集合を取得（読み取り専用）
    pub fn capabilities(&self) -> &CapabilitySet {
        &self.capabilities
    }

    pub fn kernel_authorities(&self) -> &KernelAuthoritySet {
        &self.kernel_authorities
    }

    /// capability 集合を可変取得（kernel 内部用）
    pub(crate) fn capabilities_mut(&mut self) -> &mut CapabilitySet {
        self.advance_exec_authority_revision();
        &mut self.capabilities
    }

    pub(crate) fn kernel_authorities_mut(&mut self) -> &mut KernelAuthoritySet {
        self.advance_exec_authority_revision();
        &mut self.kernel_authorities
    }

    /// exec 経路でプロセス生成時に capability を設定する（カーネル内部用）
    ///
    /// # 注意
    /// capability は sandbox の根幹なので、ユーザー空間へ公開しないこと。
    pub(crate) fn set_capabilities_for_exec(&mut self, caps: CapabilitySet) {
        self.advance_exec_authority_revision();
        self.capabilities = caps;
    }

    pub(crate) fn set_kernel_authorities_for_exec(&mut self, authorities: KernelAuthoritySet) {
        self.advance_exec_authority_revision();
        self.kernel_authorities = authorities;
    }

    /// Every mutable authority access invalidates outstanding permits, even
    /// when the operation later restores the same set or fails without change.
    fn advance_exec_authority_revision(&mut self) {
        self.exec_authority_revision = self.exec_authority_revision.saturating_add(1);
        self.pending_exec_security = None;
    }

    /// プロセス名を取得
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("???")
    }

    /// プロセスの状態を取得
    pub fn state(&self) -> ProcessState {
        self.state
    }

    /// プロセスの状態を設定
    pub fn set_state(&mut self, state: ProcessState) {
        self.state = state;
    }

    /// 権限レベルを取得
    pub fn privilege(&self) -> PrivilegeLevel {
        self.privilege
    }

    /// 優先度を取得
    pub fn priority(&self) -> u8 {
        self.priority
    }

    pub fn is_foreground(&self) -> bool {
        self.foreground
    }

    pub fn set_foreground(&mut self, foreground: bool) {
        self.foreground = foreground;
    }

    /// 終了コードを取得
    pub fn exit_code(&self) -> Option<u64> {
        self.exit_code
    }

    /// Publish the terminal state once, while holding the process table lock.
    /// Retained lifecycle handles must never observe a replacement exit code.
    pub fn mark_exited(&mut self, exit_code: u64) -> bool {
        if self.exit_code.is_some() {
            return false;
        }
        self.state = ProcessState::Zombie;
        self.exit_code = Some(exit_code);
        self.object.mark_exited(exit_code);
        true
    }

    /// ページテーブルアドレスを取得
    pub fn page_table(&self) -> Option<u64> {
        self.page_table
    }

    /// ページテーブルアドレスを設定
    pub fn set_page_table(&mut self, page_table: u64) {
        self.object.memory.bind_root(page_table);
        self.page_table = Some(page_table);
        self.page_table_owned = true;
    }

    /// 既存のページテーブルを共有する
    pub fn set_shared_page_table(&mut self, page_table: u64) {
        self.object.memory.bind_root(page_table);
        self.page_table = Some(page_table);
        self.page_table_owned = false;
    }

    pub fn page_table_owned(&self) -> bool {
        self.page_table_owned
    }

    pub(crate) fn set_pending_image_root(&mut self, root: Arc<crate::mem::detached_roots::Root>) {
        self.pending_image_root = Some(root);
    }

    pub(crate) fn pending_image_root(&self) -> Option<&Arc<crate::mem::detached_roots::Root>> {
        self.pending_image_root.as_ref()
    }

    pub fn mapping_cursor(&self) -> u64 {
        self.mapping_cursor
    }

    pub fn set_mapping_cursor(&mut self, addr: u64) {
        self.mapping_cursor = addr;
    }

    pub fn dma_end(&self) -> u64 {
        self.dma_end
    }

    pub fn set_dma_start(&mut self, addr: u64) {
        self.dma_start = addr;
    }

    pub fn set_dma_end(&mut self, addr: u64) {
        self.dma_end = addr;
    }

    pub fn reset_dma_arena(&mut self) {
        self.dma_start = 0;
        self.dma_end = 0;
    }

    pub fn ipc_mapping_end(&self) -> u64 {
        self.ipc_mapping_end
    }

    pub fn set_ipc_mapping_end(&mut self, addr: u64) {
        self.ipc_mapping_end = addr;
    }

    pub fn stack_bottom(&self) -> u64 {
        self.stack_bottom
    }
    pub fn stack_top(&self) -> u64 {
        self.stack_top
    }

    /// Tracked virtual extents for native process inspection, not physical RSS.
    /// A placement hint never reserves or accounts its intervening address gap.
    pub fn mapped_memory_bytes(&self) -> u64 {
        let stack = self.stack_top.saturating_sub(self.stack_bottom);
        let mapped_memory = self
            .memory_regions
            .iter()
            .fold(0u64, |total, region| total.saturating_add(region.len()));
        let dma = self
            .dma_buffers
            .iter()
            .fold(0u64, |total, buffer| total.saturating_add(buffer.len()));
        stack.saturating_add(mapped_memory).saturating_add(dma)
    }
    pub fn set_stack_bottom(&mut self, addr: u64) {
        self.stack_bottom = addr;
    }
    pub fn set_stack_top(&mut self, addr: u64) {
        self.stack_top = addr;
    }

    pub fn exe_path(&self) -> &str {
        &self.exe_path
    }

    /// Publish an already owned image identity without allocating during commit.
    pub fn set_exe_path(&mut self, path: String) {
        self.exe_path = path;
    }

    pub fn resource_limits(&self) -> ResourceLimits {
        self.resource_limits
    }

    pub fn set_resource_limits(&mut self, limits: ResourceLimits) {
        self.resource_limits = limits;
    }

    pub fn memory_regions(&self) -> &[MemoryRegion] {
        &self.memory_regions
    }

    pub fn memory_regions_mut(&mut self) -> &mut alloc::vec::Vec<MemoryRegion> {
        &mut self.memory_regions
    }

    pub fn set_memory_regions(&mut self, regions: alloc::vec::Vec<MemoryRegion>) {
        self.memory_regions = regions;
    }

    pub fn add_memory_region(&mut self, region: MemoryRegion) -> bool {
        let overlaps = self
            .memory_regions
            .iter()
            .any(|existing| regions_overlap(existing, &region));
        if overlaps {
            return false;
        }
        let mmio_overlap = self.mmio_mappings.iter().any(|existing| {
            let Some(existing_end) = existing.end() else {
                return true;
            };
            let Some(region_end) = region.end() else {
                return true;
            };
            region.start() < existing_end && existing.virt_start() < region_end
        });
        if mmio_overlap {
            return false;
        }
        self.memory_regions.push(region);
        true
    }

    pub fn find_memory_region(&self, addr: u64) -> Option<&MemoryRegion> {
        self.memory_regions
            .iter()
            .find(|region| region.contains(addr))
    }

    pub fn find_memory_region_mut(&mut self, addr: u64) -> Option<&mut MemoryRegion> {
        self.memory_regions
            .iter_mut()
            .find(|region| region.contains(addr))
    }

    pub fn remove_memory_region(&mut self, start: u64, len: u64) -> Option<MemoryRegion> {
        let end = start.checked_add(len)?;
        let idx = self
            .memory_regions
            .iter()
            .position(|region| region.start == start && region.end() == Some(end))?;
        Some(self.memory_regions.remove(idx))
    }

    /// Removes every intersection and keeps the surviving pieces. Build the
    /// replacement before changing state so an invalid slice changes nothing.
    pub fn remove_memory_range(
        &mut self,
        start: u64,
        len: u64,
    ) -> core::result::Result<Vec<MemoryRegion>, MemoryRangeError> {
        let (retained, removed) = self.prepare_remove_memory_range(start, len)?;
        self.memory_regions = retained;
        Ok(removed)
    }

    /// Prepare both surviving metadata and writeback references before editing
    /// PTEs. The caller commits retained metadata only after VM revocation.
    pub(crate) fn prepare_remove_memory_range(
        &self,
        start: u64,
        len: u64,
    ) -> core::result::Result<(Vec<MemoryRegion>, Vec<MemoryRegion>), MemoryRangeError> {
        use MemoryRangeError::{Allocation, InvalidRange};
        let end = start
            .checked_add(len)
            .filter(|&end| end > start)
            .ok_or(InvalidRange)?;
        let mut retained = Vec::new();
        let mut removed = Vec::new();
        let capacity = self.memory_regions.len().checked_mul(2).ok_or(Allocation)?;
        retained.try_reserve(capacity).map_err(|_| Allocation)?;
        removed
            .try_reserve(self.memory_regions.len())
            .map_err(|_| Allocation)?;
        for region in &self.memory_regions {
            use super::memory_range::{cut, Range};
            let pieces = cut(
                Range {
                    start: region.start,
                    end: region.end().ok_or(InvalidRange)?,
                },
                Range { start, end },
            )
            .ok_or(InvalidRange)?;
            if let Some(range) = pieces.removed {
                removed.push(region.slice(range.start, range.end)?);
            }
            for range in [pieces.before, pieces.after].into_iter().flatten() {
                retained.push(region.slice(range.start, range.end)?);
            }
        }
        Ok((retained, removed))
    }

    pub fn has_kernel_authority(&self, authority: &KernelAuthority) -> bool {
        self.kernel_authorities.implies(authority)
    }

    pub fn has_kernel_capability_authority(&self, capability: KernelCapability) -> bool {
        self.kernel_authorities.contains_capability(capability)
    }

    pub fn mmio_mappings(&self) -> &[MmioMapping] {
        &self.mmio_mappings
    }

    pub fn mmio_mapping_count(&self) -> usize {
        self.mmio_mappings.len()
    }

    pub fn has_mmio_mappings(&self) -> bool {
        !self.mmio_mappings.is_empty()
    }

    pub fn add_mmio_mapping(
        &mut self,
        mapping: MmioMapping,
    ) -> core::result::Result<(), mnu_abi::status::Error> {
        use mnu_abi::status::Error;
        let Some(mapping_end) = mapping.end() else {
            return Err(Error::InvalidAddress);
        };
        let mmio_overlap = self.mmio_mappings.iter().any(|existing| {
            let Some(existing_end) = existing.end() else {
                return true;
            };
            mapping.virt_start() < existing_end && existing.virt_start() < mapping_end
        });
        if mmio_overlap {
            return Err(Error::AlreadyExists);
        }
        let memory_overlap = self.memory_regions.iter().any(|region| {
            let Some(region_end) = region.end() else {
                return true;
            };
            mapping.virt_start() < region_end && region.start() < mapping_end
        });
        if memory_overlap {
            return Err(Error::AlreadyExists);
        }
        let dma_overlap = self.dma_buffers.iter().any(|existing| {
            let Some(existing_end) = existing.end() else {
                return true;
            };
            mapping.virt_start() < existing_end && existing.virt_start() < mapping_end
        });
        if dma_overlap {
            return Err(Error::AlreadyExists);
        }
        if self.stack_bottom != 0
            && self.stack_top != 0
            && mapping.virt_start() < self.stack_top
            && self.stack_bottom < mapping_end
        {
            return Err(Error::AlreadyExists);
        }
        self.mmio_mappings
            .try_reserve(1)
            .map_err(|_| Error::ResourceUnavailable)?;
        self.mmio_mappings.push(mapping);
        Ok(())
    }

    pub fn remove_mmio_mapping(&mut self, start: u64, len: u64) -> Option<MmioMapping> {
        let end = start.checked_add(len)?;
        let idx = self
            .mmio_mappings
            .iter()
            .position(|mapping| mapping.virt_start() == start && mapping.end() == Some(end))?;
        Some(self.mmio_mappings.remove(idx))
    }

    pub fn find_mmio_mapping_by_addr(&self, addr: u64, len: u64) -> Option<&MmioMapping> {
        let end = addr.checked_add(len)?;
        self.mmio_mappings.iter().find(|mapping| {
            let Some(mapping_end) = mapping.end() else {
                return false;
            };
            addr < mapping_end && mapping.virt_start() < end
        })
    }

    pub fn take_mmio_mappings(&mut self) -> Vec<MmioMapping> {
        core::mem::take(&mut self.mmio_mappings)
    }

    pub fn dma_buffers(&self) -> &[DmaBuffer] {
        &self.dma_buffers
    }

    pub fn add_dma_buffer(&mut self, buffer: DmaBuffer) -> bool {
        let Some(buffer_end) = buffer.end() else {
            return false;
        };
        let dma_overlap = self.dma_buffers.iter().any(|existing| {
            let Some(existing_end) = existing.end() else {
                return true;
            };
            buffer.virt_start < existing_end && existing.virt_start < buffer_end
        });
        if dma_overlap {
            return false;
        }
        let memory_overlap = self.memory_regions.iter().any(|region| {
            let Some(region_end) = region.end() else {
                return true;
            };
            buffer.virt_start < region_end && region.start() < buffer_end
        });
        if memory_overlap {
            return false;
        }
        if self.stack_bottom != 0
            && self.stack_top != 0
            && buffer.virt_start < self.stack_top
            && self.stack_bottom < buffer_end
        {
            return false;
        }
        self.dma_buffers.push(buffer);
        true
    }

    pub fn remove_dma_buffer(&mut self, handle: u64) -> Option<DmaBuffer> {
        let idx = self
            .dma_buffers
            .iter()
            .position(|buf| buf.handle == handle)?;
        Some(self.dma_buffers.remove(idx))
    }

    pub fn take_dma_buffers(&mut self) -> Vec<DmaBuffer> {
        core::mem::take(&mut self.dma_buffers)
    }

    pub fn find_dma_buffer_by_addr(&self, addr: u64, len: u64) -> Option<&DmaBuffer> {
        let end = addr.checked_add(len)?;
        self.dma_buffers.iter().find(|buf| {
            let Some(buf_end) = buf.end() else {
                return false;
            };
            addr < buf_end && buf.virt_start < end
        })
    }

    pub fn object_handles(&self) -> &ObjectHandleTable {
        &self.object_handles
    }

    pub fn object_handles_mut(&mut self) -> &mut ObjectHandleTable {
        &mut self.object_handles
    }

    pub fn launch_context(&self) -> &LaunchContext {
        &self.launch_context
    }

    pub fn launch_context_mut(&mut self) -> &mut LaunchContext {
        &mut self.launch_context
    }

    /// Drops object handles which were not explicitly selected for the next
    /// process image. Launch-context keys remain opaque to the kernel.
    pub fn retain_launch_context_handles_for_exec(&mut self) {
        let launch_context = &self.launch_context;
        self.object_handles
            .retain(|handle| launch_context.references_handle(handle));
    }
}

fn regions_overlap(a: &MemoryRegion, b: &MemoryRegion) -> bool {
    let (Some(a_end), Some(b_end)) = (a.end(), b.end()) else {
        return true;
    };
    a.start < b_end && b.start < a_end
}

impl core::fmt::Debug for Process {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug_struct = f.debug_struct("Process");
        debug_struct
            .field("id", &self.id)
            .field("application_identity", &self.application_identity)
            .field("name", &self.name())
            .field("state", &self.state)
            .field("privilege", &self.privilege)
            .field("capabilities", &self.capabilities)
            .field("priority", &self.priority)
            .field("exit_code", &self.exit_code);

        if let Some(pt) = self.page_table {
            debug_struct.field("page_table", &format_args!("{:#x}", pt));
        } else {
            debug_struct.field("page_table", &None::<u64>);
        }

        debug_struct.finish()
    }
}

/// プロセステーブル
///
/// システム内のすべてのプロセスを管理する
pub struct ProcessTable {
    /// プロセスの配列（最大容量）
    processes: [Option<Process>; Self::MAX_PROCESSES],
    /// 現在のプロセス数
    count: usize,
}

impl ProcessTable {
    /// プロセステーブルの最大容量
    pub const MAX_PROCESSES: usize = 64;

    /// 新しいプロセステーブルを作成
    pub const fn new() -> Self {
        const INIT: Option<Process> = None;
        Self {
            processes: [INIT; Self::MAX_PROCESSES],
            count: 0,
        }
    }

    /// プロセスを追加
    ///
    /// # Returns
    /// 成功時はプロセスIDを返す。テーブルが満杯の場合はNone
    pub fn add(&mut self, mut process: Process) -> Option<ProcessId> {
        if self.count >= Self::MAX_PROCESSES {
            return None;
        }

        let id = process.id();

        // 空きスロットを探す
        for slot in &mut self.processes {
            if slot.is_none() {
                if let Some(root) = process.pending_image_root.take() {
                    root.publish();
                }
                *slot = Some(process);
                self.count += 1;
                return Some(id);
            }
        }

        None
    }

    /// プロセスIDでプロセスを取得
    pub fn get(&self, id: ProcessId) -> Option<&Process> {
        self.processes
            .iter()
            .find_map(|slot| slot.as_ref().filter(|p| p.id() == id))
    }

    /// プロセスIDでプロセスの可変参照を取得
    pub fn get_mut(&mut self, id: ProcessId) -> Option<&mut Process> {
        self.processes
            .iter_mut()
            .find_map(|slot| slot.as_mut().filter(|p| p.id() == id))
    }

    /// プロセスを削除
    ///
    /// # Returns
    /// 削除されたプロセスを返す。存在しない場合はNone
    pub fn remove(&mut self, id: ProcessId) -> Option<Process> {
        for slot in &mut self.processes {
            if let Some(ref process) = slot {
                if process.id() == id {
                    self.count -= 1;
                    return slot.take();
                }
            }
        }
        None
    }

    /// すべてのプロセスを反復処理
    pub fn iter(&self) -> impl Iterator<Item = &Process> {
        self.processes.iter().filter_map(|slot| slot.as_ref())
    }

    /// すべてのプロセスを可変反復処理
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Process> {
        self.processes.iter_mut().filter_map(|slot| slot.as_mut())
    }

    /// 名前でプロセスを検索
    pub fn find_by_name(&self, name: &str) -> Option<&Process> {
        // Labels are opaque caller-supplied metadata, not executable paths,
        // file extensions, aliases, or a userspace service naming convention.
        self.processes
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|p| p.name() == name)
    }

    fn take_exited(&mut self, id: ProcessId) -> Option<Process> {
        for slot in &mut self.processes {
            let should_reclaim = slot.as_ref().is_some_and(|process| {
                process.id() == id && process.state() == ProcessState::Zombie
            });
            if should_reclaim {
                self.count = self.count.saturating_sub(1);
                return slot.take();
            }
        }
        None
    }

    /// 現在のプロセス数を取得
    pub fn count(&self) -> usize {
        self.count
    }
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

/// グローバルプロセステーブル
static PROCESS_TABLE: SpinLock<ProcessTable> = SpinLock::new(ProcessTable::new());
const MAX_PROCESS_EXIT_WAITERS: usize = super::ThreadQueue::MAX_THREADS;

struct ProcessExitWaiter {
    thread: super::ThreadId,
    processes: Vec<ProcessId>,
}

static PROCESS_EXIT_WAITERS: SpinLock<[Option<ProcessExitWaiter>; MAX_PROCESS_EXIT_WAITERS]> =
    SpinLock::new([const { None }; MAX_PROCESS_EXIT_WAITERS]);
static DEFERRED_PROCESS_RECLAIMS: SpinLock<[Option<ProcessId>; ProcessTable::MAX_PROCESSES]> =
    SpinLock::new([None; ProcessTable::MAX_PROCESSES]);

// Update the empty-queue hint only while holding DEFERRED_PROCESS_RECLAIMS.
static RECLAIM_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn defer_process_reclaim(process: ProcessId) {
    let mut deferred = DEFERRED_PROCESS_RECLAIMS.lock();
    if deferred
        .iter()
        .flatten()
        .any(|candidate| *candidate == process)
    {
        return;
    }
    if let Some(slot) = deferred.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(process);
        RECLAIM_PENDING.store(true, Ordering::Release);
    } else {
        crate::audit::log(
            crate::audit::AuditEventKind::Fault,
            "deferred process reclaim queue is full",
        );
    }
}

pub fn register_process_exit_waiter(thread: super::ThreadId, process: ProcessId) -> bool {
    let mut waiters = PROCESS_EXIT_WAITERS.lock();
    if let Some(waiter) = waiters
        .iter_mut()
        .flatten()
        .find(|waiter| waiter.thread == thread)
    {
        if !waiter.processes.contains(&process) {
            if waiter.processes.try_reserve(1).is_err() {
                return false;
            }
            waiter.processes.push(process);
        }
        return true;
    }
    let Some(slot) = waiters.iter_mut().find(|slot| slot.is_none()) else {
        return false;
    };
    let mut processes = Vec::new();
    if processes.try_reserve_exact(1).is_err() {
        return false;
    }
    processes.push(process);
    *slot = Some(ProcessExitWaiter { thread, processes });
    true
}

// A wait-many operation owns one subscription per thread. Build the entire
// list before publication so allocation failure never leaves a partial wait.
pub(crate) fn register_process_exit_waiters(
    thread: super::ThreadId,
    count: usize,
    targets: impl Iterator<Item = ProcessId>,
) -> bool {
    let mut processes = Vec::new();
    if processes.try_reserve_exact(count).is_err() {
        return false;
    }
    for process in targets {
        if !processes.contains(&process) {
            if processes.len() == count {
                return false;
            }
            processes.push(process);
        }
    }
    if processes.is_empty() {
        return false;
    }

    let mut waiters = PROCESS_EXIT_WAITERS.lock();
    if waiters.iter().flatten().any(|waiter| waiter.thread == thread) {
        return false;
    }
    let Some(slot) = waiters.iter_mut().find(|slot| slot.is_none()) else {
        return false;
    };
    *slot = Some(ProcessExitWaiter { thread, processes });
    true
}

pub fn remove_process_exit_waiters(thread: super::ThreadId) {
    let mut waiters = PROCESS_EXIT_WAITERS.lock();
    for slot in waiters.iter_mut() {
        if slot.as_ref().is_some_and(|waiter| waiter.thread == thread) {
            *slot = None;
        }
    }
}

pub fn remove_process_exit_waiter(thread: super::ThreadId, process: ProcessId) {
    let mut waiters = PROCESS_EXIT_WAITERS.lock();
    for slot in waiters.iter_mut() {
        if let Some(waiter) = slot {
            if waiter.thread != thread {
                continue;
            }
            waiter.processes.retain(|candidate| *candidate != process);
            if waiter.processes.is_empty() {
                *slot = None;
            }
        }
    }
}

fn wake_process_exit_waiters(process: ProcessId) {
    let mut wake = [None; MAX_PROCESS_EXIT_WAITERS];
    let mut count = 0usize;
    {
        let mut waiters = PROCESS_EXIT_WAITERS.lock();
        for slot in waiters.iter_mut() {
            if slot
                .as_ref()
                .is_some_and(|waiter| waiter.processes.contains(&process))
            {
                if count < wake.len() {
                    if let Some(waiter) = slot.as_ref() {
                        wake[count] = Some(waiter.thread);
                        count += 1;
                    }
                }
                *slot = None;
            }
        }
    }
    for thread in wake.into_iter().take(count).flatten() {
        crate::task::wake_registered_waiter(thread);
    }
}

/// プロセステーブルにプロセスを追加
pub fn add_process(process: Process) -> Option<ProcessId> {
    PROCESS_TABLE.lock().add(process)
}

/// プロセスを削除
pub fn remove_process(id: ProcessId) -> Option<Process> {
    release_process_borrowed_mappings(id).ok()?;
    PROCESS_TABLE.lock().remove(id)
}

/// プロセスIDでプロセス情報を取得（読み取り専用操作）
pub fn with_process<F, R>(id: ProcessId, f: F) -> Option<R>
where
    F: FnOnce(&Process) -> R,
{
    let table = PROCESS_TABLE.lock();
    table.get(id).map(f)
}

/// プロセスIDでプロセス情報を可変操作
pub fn with_process_mut<F, R>(id: ProcessId, f: F) -> Option<R>
where
    F: FnOnce(&mut Process) -> R,
{
    let mut table = PROCESS_TABLE.lock();
    table.get_mut(id).map(f)
}

/// Keep a root alive and exclude all VM writers while lending page-edit
/// authority. The callback cannot retain that authority after releasing PROC.
pub(crate) fn with_process_vm<R>(
    id: ProcessId,
    operation: impl for<'vm> FnOnce(&'vm mut Process, &mut crate::mem::paging::TableEdit<'vm>) -> R,
) -> Option<R> {
    let mut table = PROCESS_TABLE.lock();
    let process = table.get_mut(id)?;
    let root = process.page_table()?;
    let mut exclusion = ();
    // SAFETY: PROCESS_TABLE is held for this entire callback and owns all
    // published process roots. The local borrow cannot escape the callback.
    let mut edit = unsafe { crate::mem::paging::TableEdit::new(root, &mut exclusion) }.ok()?;
    Some(operation(process, &mut edit))
}

/// Borrow two distinct live processes under one table lock, without exposing
/// partially committed authority changes to removal or another transfer.
pub(crate) fn with_process_pair_mut<R>(
    source: ProcessId,
    destination: ProcessId,
    f: impl FnOnce(&mut Process, &mut Process) -> R,
) -> Option<R> {
    if source == destination {
        return None;
    }
    let mut table = PROCESS_TABLE.lock();
    let mut processes = table.processes.iter_mut().filter_map(Option::as_mut);
    let first = processes.find(|process| process.id() == source || process.id() == destination)?;
    let second = processes.find(|process| process.id() == source || process.id() == destination)?;
    Some(if first.id() == source {
        f(first, second)
    } else {
        f(second, first)
    })
}

pub(crate) fn with_mapping_table<R>(f: impl FnOnce(&ProcessTable) -> R) -> R {
    f(&PROCESS_TABLE.lock())
}

pub(crate) fn try_with_mapping_table<R>(f: impl FnOnce(&ProcessTable) -> R) -> Option<R> {
    PROCESS_TABLE.try_lock().map(|table| f(&table))
}

/// 名前からプロセスIDを検索
pub fn find_process_id_by_name(name: &str) -> Option<ProcessId> {
    let table = PROCESS_TABLE.lock();
    table.find_by_name(name).map(|p| p.id())
}

/// すべてのプロセスに対して処理を実行
pub fn for_each_process<F>(mut f: F)
where
    F: FnMut(&Process),
{
    let table = PROCESS_TABLE.lock();
    for process in table.iter() {
        f(process);
    }
}

/// Resizes owned RAM backing while excluding user mapping writers and readers.
/// No names, POSIX descriptors or caller process identities select mappings.
/// Mapping admission, faults, COW, protection, unmap, usercopy, address waits
/// and detached-image context validation serialize through PROCESS_TABLE.
/// Owned target pins retain published and unpublished roots through revocation.
pub(crate) fn resize_shared_memory(
    memory: &crate::mem::shared_memory::SharedMemory,
    length: u64,
) -> core::result::Result<(), mnu_abi::status::Error> {
    use crate::mem::{
        mapping_preservation_native::Preserving, mapping_revocation as transaction,
        mapping_revocation_native::Native, mapping_targets::Targets,
    };
    use mnu_abi::status::Error;
    let table = PROCESS_TABLE.lock();
    let boundary = memory.length().min(length);
    memory.resize_transaction(length, |start, end, commit| {
        let targets = Targets::capture(
            &table,
            crate::mem::vm_object::ObjectKey::Memory(memory.id()),
            start,
            end,
            boundary,
        )?;
        // SAFETY: user mapping exclusion plus the retained table guard
        // keeps every selected PTE and page-table hierarchy stable.
        let native = unsafe { Native::for_targets(&table, &targets) };
        let mut backend = Preserving::new(native, targets.preserved())?;
        transaction::revoke_with(targets.ranges(), &mut backend, || Ok(commit.commit())).map_err(
            |error| match error {
                transaction::Error::InvalidRange => Error::InvalidArgument,
                transaction::Error::Allocation => Error::ResourceUnavailable,
                transaction::Error::Backend(error) => error,
            },
        )
    })
}

/// プロセスを終了状態（Zombie）へ遷移させる
pub fn mark_process_exited(id: ProcessId, exit_code: u64) -> bool {
    let current = crate::task::current_thread_id().and_then(|tid| {
        crate::task::with_thread_mut(tid, |thread| {
            (thread.process_id() == id).then(|| (tid.as_u64(), thread.take_exception()))
        })
        .flatten()
    });
    let exception = current.and_then(|(_, exception)| exception);
    let record = {
        let mut table = PROCESS_TABLE.lock();
        let Some(proc) = table.get_mut(id) else {
            return false;
        };
        if !proc.mark_exited(exit_code) {
            return false;
        }
        (exit_code != 0 || exception.is_some()).then(|| {
            use mnu_abi::diagnostic::*;
            let mut record = ExitRecord {
                timestamp_ns: crate::syscall::time::monotonic_nanoseconds(),
                process_id: id.as_u64(),
                thread_id: current.map(|(tid, _)| tid).unwrap_or(0),
                image_revision: proc.object.image_revision(),
                exit_code,
                kind: EXIT_KIND_STATUS,
                image_digest: proc.image_digest().unwrap_or([0; 32]),
                digest_kind: if proc.image_digest().is_some() {
                    mnu_abi::PROCESS_IMAGE_DIGEST_SHA256
                } else {
                    0
                },
                architecture: 62,
                ..Default::default()
            };
            if let Some(fault) = exception {
                record.timestamp_ns = fault.timestamp_ns;
                record.kind = EXIT_KIND_EXCEPTION;
                record.vector = fault.vector;
                record.cause = fault.cause;
                record.error_code = fault.error_code;
                record.instruction = fault.instruction;
                record.stack_pointer = fault.stack_pointer;
                record.address = fault.address;
            }
            record
        })
    };
    if let Some(record) = record {
        crate::util::process_diagnostics::publish(record);
    }
    wake_process_exit_waiters(id);
    defer_process_reclaim(id);
    true
}

fn destroy_exited_process(process: Process) -> (ProcessId, u64) {
    let pid = process.id();
    let exit_code = process.exit_code().unwrap_or(0);
    let page_table = if process.page_table_owned() {
        process.page_table()
    } else {
        None
    };
    if let Some(table_phys) = page_table {
        if let Err(e) = crate::mem::paging::destroy_user_page_table(table_phys) {
            crate::warn!(
                "Failed to destroy child page table while reaping pid={:?}: {:?}",
                pid,
                e
            );
            return (pid, exit_code);
        }
    }
    process.object.memory.detach();
    (pid, exit_code)
}

/// Reclaims exited execution records from a context which is
/// not running on the reclaimed process's address space. ProcessHandle state
/// remains available through its shared `ProcessObject`.
pub fn flush_deferred_process_reclaims() {
    if !RECLAIM_PENDING.load(Ordering::Acquire) {
        return;
    }
    drain_process_reclaims();
}

// Keep the batch off the common syscall stack when the queue is empty.
#[inline(never)]
fn drain_process_reclaims() {
    let current = crate::syscall::security::current_process_id();
    let mut pending = [None; ProcessTable::MAX_PROCESSES];
    {
        let mut deferred = DEFERRED_PROCESS_RECLAIMS.lock();
        core::mem::swap(&mut *deferred, &mut pending);
        RECLAIM_PENDING.store(false, Ordering::Release);
    }
    for process_id in pending.into_iter().flatten() {
        if current == Some(process_id) {
            defer_process_reclaim(process_id);
            continue;
        }
        let mut has_threads = false;
        crate::task::for_each_thread(|thread| {
            if thread.process_id() == process_id {
                has_threads = true;
            }
        });
        if has_threads {
            defer_process_reclaim(process_id);
            continue;
        }
        // A departing thread leaves the queue before its kernel stack is
        // detached from this root. Do not lose the destruction obligation in
        // that window: the paging destructor must reject an attached stack.
        let stack_attached = with_process(process_id, |process| {
            process.page_table_owned()
                && process
                    .page_table()
                    .is_some_and(crate::task::kernel_stack_table_in_use)
        })
        .unwrap_or(false);
        if stack_attached {
            defer_process_reclaim(process_id);
            continue;
        }
        // Keep failed revocations discoverable in PROCESS_TABLE and retry from
        // a later reclaim pass. Never destroy a root with live borrowed PTEs.
        if release_process_borrowed_mappings(process_id).is_err() {
            if with_process(process_id, |_| ()).is_some() {
                defer_process_reclaim(process_id);
            }
            continue;
        }
        let process = PROCESS_TABLE.lock().take_exited(process_id);
        if let Some(process) = process {
            let _ = destroy_exited_process(process);
        }
    }
}

/// Atomically revoke borrowed PTEs before changing ownership records. Failure
/// leaves every record and frame owned, allowing exec to fail or exit reclaim
/// to retry without recycling storage still accessible through remote TLBs.
pub fn release_process_borrowed_mappings(pid: ProcessId) -> core::result::Result<(), u64> {
    use mnu_abi::status::Error;
    let dma_buffers = with_process_mut(pid, |proc| {
        use crate::mem::{mapping_revocation as transaction, mapping_revocation_native::Native};
        if proc.mmio_mappings().is_empty() && proc.dma_buffers().is_empty() {
            proc.reset_dma_arena();
            return Ok(Vec::new());
        }
        let page_table = proc.page_table().ok_or(Error::InvalidArgument.into_raw())?;
        let count = proc
            .mmio_mappings()
            .len()
            .checked_add(proc.dma_buffers().len())
            .ok_or(Error::ResourceUnavailable.into_raw())?;
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(count)
            .map_err(|_| Error::ResourceUnavailable.into_raw())?;
        for mmio in proc.mmio_mappings() {
            ranges.push((
                page_table,
                mmio.virt_start(),
                mmio.end().ok_or(Error::InvalidArgument.into_raw())?,
            ));
        }
        for dma in proc.dma_buffers() {
            ranges.push((
                page_table,
                dma.virt_start(),
                dma.end().ok_or(Error::InvalidArgument.into_raw())?,
            ));
        }
        // SAFETY: PROCESS_TABLE excludes hierarchy edits and pins this root.
        // Borrowed PTEs must be detached, not returned to the RAM frame ledger.
        let mut backend = unsafe { Native::for_process(proc, false) };
        transaction::revoke(ranges, &mut backend).map_err(|error| match error {
            transaction::Error::InvalidRange => Error::InvalidArgument.into_raw(),
            transaction::Error::Allocation => Error::ResourceUnavailable.into_raw(),
            transaction::Error::Backend(error) => error.into_raw(),
        })?;
        proc.take_mmio_mappings();
        let dma_buffers = proc.take_dma_buffers();
        proc.reset_dma_arena();
        Ok(dma_buffers)
    })
    .unwrap_or(Err(Error::NotFound.into_raw()))?;

    for dma in dma_buffers {
        for page_index in 0..dma.page_count() {
            let phys = dma.phys_start() + (page_index as u64) * 4096;
            let frame = crate::arch::memory::paging::PhysFrame::containing_address(
                crate::arch::memory::PhysAddr::new(phys),
            );
            let _ = crate::mem::frame::deallocate_frame(frame);
        }
    }
    Ok(())
}

/// 現在のプロセス数を取得
pub fn process_count() -> usize {
    PROCESS_TABLE.lock().count()
}

/// プロセスが指定 capability を持つか（階層継承を含む）
pub fn process_has_capability(pid: ProcessId, cap: crate::capability::Capability) -> bool {
    with_process(pid, |proc| proc.capabilities.contains(cap)).unwrap_or(false)
}

pub fn process_has_kernel_authority(
    pid: ProcessId,
    authority: &crate::capability::KernelAuthority,
) -> bool {
    with_process(pid, |proc| proc.has_kernel_authority(authority)).unwrap_or(false)
}

pub fn process_has_kernel_capability_authority(
    pid: ProcessId,
    capability: crate::capability::KernelCapability,
) -> bool {
    with_process(pid, |proc| proc.has_kernel_capability_authority(capability)).unwrap_or(false)
}

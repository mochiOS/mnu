//! 物理フレームアロケータ
//!
//! 4KBページ単位で物理メモリを管理

use crate::arch::memory::{
    paging::{FrameAllocator, PhysFrame, Size4KiB},
    PhysAddr,
};
use crate::{
    result::{Kernel, Memory, Result},
    MemoryRegion, MemoryType,
};
use spin::{Mutex, MutexGuard};

use crate::performance::{self, CounterMetric, GaugeMetric};

#[cfg(feature = "frame-allocation-failure-injection")]
use core::sync::atomic::{AtomicUsize, Ordering};

/// グローバルフレームアロケータ
static FRAME_ALLOCATOR: Mutex<Option<MnuFrameAllocator>> = Mutex::new(None);

/// 未使用領域のカーソルと、解放済みフレームのリストを使うアロケータ
///
/// 解放済みフレームはフレーム自身の先頭8バイトにリンクリストのnextポインタを
/// 埋め込むことで上限なしに再利用できる。
pub(crate) struct MnuFrameAllocator {
    /// メモリマップ
    memory_map: &'static [MemoryRegion],
    // 起動時のメモリマップは不変。新規割り当てが次の領域に移っても、
    // 再利用するフレームは同じ領域に集中することが多い。
    recent_usable: core::ops::Range<u64>,
    /// バンプアロケータの次フレームインデックス
    next_frame: usize,
    /// `next_frame` を含む、またはその次にあるメモリマップ領域
    next_region: usize,
    /// 解放済みフレームのフリーリスト先頭（物理アドレス、0 = 空）
    free_list_head: u64,
    reusable: u64,
    exhausted: u64,
    contiguous_failed: u64,
    /// 解放済みフレームの短期退避領域
    quarantine: [u64; FRAME_QUARANTINE_CAP],
    quarantine_head: usize,
    quarantine_len: usize,
    free_cookie_seed: u64,
    /// HHDM オフセット（phys → virt 変換用）
    phys_offset: u64,
    /// `phys_offset == 0` もidentity mappingとして有効なので、初期化状態は分けて持つ。
    phys_mapping_ready: bool,
    last_report: Option<(u64, u64, u64)>,
}

const FRAME_QUARANTINE_CAP: usize = 32;
const FRAME_FREE_COOKIE_CONST: u64 = 0x8f1d_3b79_2c4a_6e15;

#[cfg(feature = "frame-allocation-failure-injection")]
const FAILURE_INJECTION_DISABLED: usize = usize::MAX;
#[cfg(feature = "frame-allocation-failure-injection")]
static ALLOCATION_FAILURE_COUNTDOWN: AtomicUsize = AtomicUsize::new(FAILURE_INJECTION_DISABLED);

#[cfg(feature = "frame-allocation-failure-injection")]
fn take_injected_allocation_failure() -> bool {
    let mut remaining = ALLOCATION_FAILURE_COUNTDOWN.load(Ordering::Acquire);
    loop {
        if remaining == FAILURE_INJECTION_DISABLED {
            return false;
        }
        let next = if remaining == 0 {
            FAILURE_INJECTION_DISABLED
        } else {
            remaining - 1
        };
        match ALLOCATION_FAILURE_COUNTDOWN.compare_exchange_weak(
            remaining,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return remaining == 0,
            Err(current) => remaining = current,
        }
    }
}

#[cfg(feature = "frame-allocation-failure-injection")]
pub(crate) fn inject_allocation_failure_after(allowed_calls: usize) {
    ALLOCATION_FAILURE_COUNTDOWN.store(allowed_calls, Ordering::Release);
}

#[cfg(feature = "frame-allocation-failure-injection")]
pub(crate) fn disable_allocation_failure_injection() {
    ALLOCATION_FAILURE_COUNTDOWN.store(FAILURE_INJECTION_DISABLED, Ordering::Release);
}

#[cfg(feature = "frame-allocation-failure-injection")]
pub(crate) fn injected_allocation_failure_was_consumed() -> bool {
    ALLOCATION_FAILURE_COUNTDOWN.load(Ordering::Acquire) == FAILURE_INJECTION_DISABLED
}

impl MnuFrameAllocator {
    /// 新しいフレームアロケータを作成
    pub fn new(memory_map: &'static [MemoryRegion], phys_offset: u64) -> Self {
        let seed = crate::cpu::boot_entropy_u64()
            ^ (memory_map.as_ptr() as u64).rotate_left(17)
            ^ (memory_map.len() as u64).rotate_left(41)
            ^ FRAME_FREE_COOKIE_CONST;
        Self {
            memory_map,
            recent_usable: 0..0,
            next_frame: 0x100000 / 4096, // 1MB から開始（低位メモリ予約領域をスキップ）
            next_region: 0,
            free_list_head: 0,
            reusable: 0,
            exhausted: 0,
            contiguous_failed: 0,
            quarantine: [0; FRAME_QUARANTINE_CAP],
            quarantine_head: 0,
            quarantine_len: 0,
            free_cookie_seed: seed,
            phys_offset,
            phys_mapping_ready: false,
            last_report: None,
        }
    }

    fn free_cookie(&self, phys_addr: u64) -> u64 {
        let mut value = self.free_cookie_seed ^ phys_addr ^ FRAME_FREE_COOKIE_CONST;
        value ^= value >> 33;
        value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
        value ^= value >> 33;
        value = value.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        value ^ (value >> 33)
    }

    fn frame_meta_ptr(&self, phys_addr: u64) -> Option<*mut u64> {
        if !self.phys_mapping_ready {
            return None;
        }
        Some((phys_addr + self.phys_offset) as *mut u64)
    }

    fn read_frame_meta(&self, phys_addr: u64) -> Option<(u64, u64)> {
        let ptr = self.frame_meta_ptr(phys_addr)?;
        unsafe { Some((*ptr, *ptr.add(1))) }
    }

    fn write_frame_meta(&self, phys_addr: u64, next: u64, cookie: u64) -> bool {
        let Some(ptr) = self.frame_meta_ptr(phys_addr) else {
            return false;
        };
        unsafe {
            *ptr = next;
            *ptr.add(1) = cookie;
        }
        true
    }

    fn clear_frame_meta(&self, phys_addr: u64) {
        if let Some(ptr) = self.frame_meta_ptr(phys_addr) {
            unsafe {
                *ptr = 0;
                *ptr.add(1) = 0;
            }
        }
    }

    fn push_free_list(&mut self, phys_addr: u64) -> bool {
        let cookie = self.free_cookie(phys_addr);
        self.write_frame_meta(phys_addr, self.free_list_head, cookie);
        self.free_list_head = phys_addr;
        self.reusable += 1;
        true
    }

    fn quarantine_full(&self) -> bool {
        self.quarantine_len >= FRAME_QUARANTINE_CAP
    }

    fn quarantine_push(&mut self, phys_addr: u64) {
        if FRAME_QUARANTINE_CAP == 0 {
            self.push_free_list(phys_addr);
            return;
        }

        if self.quarantine_full() {
            self.release_quarantine_oldest();
        }

        let insert_at = (self.quarantine_head + self.quarantine_len) % FRAME_QUARANTINE_CAP;
        self.quarantine[insert_at] = phys_addr;
        self.quarantine_len += 1;
        let cookie = self.free_cookie(phys_addr);
        let _ = self.write_frame_meta(phys_addr, 0, cookie);
    }

    fn release_quarantine_oldest(&mut self) {
        if self.quarantine_len == 0 {
            return;
        }

        let phys_addr = self.quarantine[self.quarantine_head];
        self.quarantine[self.quarantine_head] = 0;
        self.quarantine_head = (self.quarantine_head + 1) % FRAME_QUARANTINE_CAP;
        self.quarantine_len -= 1;
        self.push_free_list(phys_addr);
        performance::gauge_subtract(GaugeMetric::FramesQuarantined, 1);
    }

    fn is_usable_frame_addr(&mut self, phys_addr: u64) -> bool {
        if self.recent_usable.contains(&phys_addr) {
            return true;
        }
        let span = self
            .memory_map
            .iter()
            .filter(|region| region.region_type == MemoryType::Usable && phys_addr >= region.start)
            .filter_map(|region| Some(region.start..region.start.checked_add(region.len)?))
            .find(|span| span.contains(&phys_addr));
        if let Some(span) = span {
            self.recent_usable = span;
            return true;
        }
        false
    }

    pub fn deallocate_frame(&mut self, frame: PhysFrame) -> bool {
        let phys_addr = frame.start_address().as_u64();
        if phys_addr & 0xfff != 0 {
            crate::audit::log(
                crate::audit::AuditEventKind::Memory,
                "frame deallocation rejected",
            );
            return false;
        }
        if !self.is_usable_frame_addr(phys_addr) {
            crate::audit::log(
                crate::audit::AuditEventKind::Memory,
                "frame deallocation rejected",
            );
            return false;
        }
        if !self.phys_mapping_ready {
            return false;
        }
        let expected_cookie = self.free_cookie(phys_addr);
        if self
            .read_frame_meta(phys_addr)
            .is_some_and(|(_, cookie)| cookie == expected_cookie)
        {
            crate::audit::log(
                crate::audit::AuditEventKind::Quarantine,
                "frame double free detected",
            );
            return false;
        }

        self.quarantine_push(phys_addr);
        true
    }

    /// 使用可能な物理メモリの総量を計算（バイト）
    pub fn usable_memory(&self) -> u64 {
        self.memory_map
            .iter()
            .filter(|r| r.region_type == MemoryType::Usable)
            .map(|r| r.len)
            .sum()
    }

    /// 使用可能なフレーム数を計算
    pub fn usable_frames(&self) -> usize {
        (self.usable_memory() / 4096) as usize
    }

    fn align_up(value: u64, align: u64) -> u64 {
        if align == 0 {
            return value;
        }
        let mask = align - 1;
        value.saturating_add(mask) & !mask
    }

    fn reserve_contiguous_region(&mut self, page_count: usize) -> Option<PhysFrame> {
        performance::record_frame_request(true);
        if page_count == 0 {
            performance::record_frame_failure(
                performance::FrameAllocationFailure::InvalidContiguousRequest,
            );
            return None;
        }
        let min_phys = (self.next_frame as u64).saturating_mul(4096);
        let bytes = (page_count as u64).saturating_mul(4096);
        let mut available = self.bump_regions(bytes).map(|(index, start, limit)| {
            let address = start.max(min_phys);
            (index, address, address.checked_add(bytes), limit)
        });

        // 加算があふれた場合はその時点で中止し、次の領域へ進まない。
        let candidate = available.find(|(_, _, end, limit)| end.is_none_or(|end| end <= *limit));
        let Some((index, phys_addr, end, _)) = candidate else {
            self.contiguous_failed = self.contiguous_failed.saturating_add(1);
            performance::record_frame_failure(
                performance::FrameAllocationFailure::ContiguousUnavailable,
            );
            return None;
        };
        let end = end?;

        self.next_region = index;
        self.next_frame = (end / 4096) as usize;
        self.record_allocation(page_count);
        performance::record_frame_bump_hit();
        Some(PhysFrame::containing_address(PhysAddr::new(phys_addr)))
    }

    fn bump_regions(&self, bytes: u64) -> impl Iterator<Item = (usize, u64, u64)> + 'static {
        self.memory_map
            .iter()
            .enumerate()
            .skip(self.next_region)
            .inspect(|_| performance::record_frame_region_examined())
            .filter(move |(_, region)| {
                region.region_type == MemoryType::Usable && region.len >= bytes
            })
            .map(|(index, region)| {
                let start = Self::align_up(region.start, 4096);
                let end = region.start.saturating_add(region.len) & !0xfff;
                (index, start, end)
            })
            .filter(|(_, start, end)| start < end)
    }

    fn discard_free_list(&mut self) {
        self.free_list_head = 0;
        self.reusable = 0;
    }

    fn take_recycled(&mut self) -> Option<PhysFrame> {
        let phys = self.free_list_head;
        if phys == 0 {
            return None;
        }
        if phys & 0xfff != 0 || !self.is_usable_frame_addr(phys) {
            crate::warn!("frame allocator free list corruption at {:#x}", phys);
            crate::audit::log(
                crate::audit::AuditEventKind::Fault,
                "frame free list corruption",
            );
            self.discard_free_list();
            return None;
        }

        let Some((next, cookie)) = self.read_frame_meta(phys) else {
            self.discard_free_list();
            return None;
        };
        if cookie != self.free_cookie(phys) {
            crate::warn!("frame allocator cookie mismatch at {:#x}", phys);
            crate::audit::log(
                crate::audit::AuditEventKind::Memory,
                "frame cookie mismatch",
            );
            self.discard_free_list();
            return None;
        }

        // 先頭が正当なら、後続の参照が壊れていてもこの一枚は再利用できる。
        if next == 0 || (next & 0xfff == 0 && self.is_usable_frame_addr(next)) {
            self.free_list_head = next;
            self.reusable = self.reusable.saturating_sub(1);
        } else {
            self.discard_free_list();
        }
        self.clear_frame_meta(phys);
        self.record_allocation(1);
        performance::record_frame_free_list_hit();
        Some(PhysFrame::containing_address(PhysAddr::new(phys)))
    }

    fn record_allocation(&self, page_count: usize) {
        performance::record_frame_allocation(page_count);
    }

    fn fragmentation_snapshot(&self) -> mnu_abi::performance::FrameFragmentationSnapshot {
        let min_phys = (self.next_frame as u64).saturating_mul(4096);
        let mut bump_free_pages = 0u64;
        let mut largest_contiguous_pages = 0u64;

        let usable = self
            .memory_map
            .iter()
            .skip(self.next_region)
            .filter(|region| region.region_type == MemoryType::Usable);
        for region in usable {
            let start = Self::align_up(region.start, 4096).max(min_phys);
            let end = region.start.saturating_add(region.len) & !0xfff;
            let pages = end.saturating_sub(start) / 4096;
            bump_free_pages = bump_free_pages.saturating_add(pages);
            largest_contiguous_pages = largest_contiguous_pages.max(pages);
        }

        mnu_abi::performance::FrameFragmentationSnapshot {
            bump_free_pages,
            recycled_pages: self.reusable
                .saturating_add(self.quarantine_len as u64),
            largest_contiguous_pages,
        }
    }
}

pub(crate) fn lock_allocator() -> MutexGuard<'static, Option<MnuFrameAllocator>> {
    let started = performance::frame_allocator_lock_start();
    let allocator = FRAME_ALLOCATOR.lock();
    performance::record_frame_allocator_lock_wait(started);
    allocator
}

/// 割り当て済みフレームをHHDM経由でゼロクリアします。
///
/// ユーザープロセスへ公開するページと、ページテーブルとして使うページは、
/// 利用前に必ずここを通します。ゼロクリアの安全規則と計測経路を分散させません。
#[inline(never)]
pub(crate) fn zero_frame(frame: PhysFrame) -> Result<()> {
    let offset =
        crate::mem::paging::physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    let address = frame
        .start_address()
        .as_u64()
        .checked_add(offset)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let started = performance::frame_zero_start();
    unsafe {
        core::ptr::write_bytes(address as *mut u8, 0, 4096);
    }
    performance::record_frame_zero(started, 4096);
    Ok(())
}

fn next_region(
    regions: impl Iterator<Item = (usize, u64, u64)>,
    minimum: u64,
    cursor: &mut usize,
) -> Option<(usize, u64, u64)> {
    for (index, start, end) in regions {
        if start.max(minimum) < end {
            return Some((index, start, end));
        }
        *cursor = index.saturating_add(1);
    }
    None
}

unsafe impl FrameAllocator<Size4KiB> for MnuFrameAllocator {
    #[cfg(target_arch = "aarch64")]
    unsafe fn deallocate_frame(&mut self, frame: PhysFrame) -> bool {
        MnuFrameAllocator::deallocate_frame(self, frame)
    }
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        performance::record_frame_request(false);
        if self.free_list_head == 0 && self.quarantine_len != 0 {
            self.release_quarantine_oldest();
        }

        if let Some(frame) = self.take_recycled() {
            return Some(frame);
        }

        let min_phys = (self.next_frame as u64).saturating_mul(4096);
        let selected = next_region(self.bump_regions(4096), min_phys, &mut self.next_region);
        if let Some((index, start, _)) = selected {
            let phys_addr = start.max(min_phys);
            self.next_region = index;
            self.next_frame = (phys_addr / 4096 + 1) as usize;
            self.record_allocation(1);
            performance::record_frame_bump_hit();
            return Some(PhysFrame::containing_address(PhysAddr::new(phys_addr)));
        }
        self.exhausted = self.exhausted.saturating_add(1);
        performance::record_frame_failure(performance::FrameAllocationFailure::Exhausted);
        None
    }
}

/// フレームアロケータを初期化
pub fn init(memory_map: &'static [MemoryRegion]) {
    let allocator = MnuFrameAllocator::new(memory_map, 0);
    *lock_allocator() = Some(allocator);
}

/// ページングが初期化された後に HHDM オフセットをセット
pub fn set_phys_offset(offset: u64) {
    if let Some(alloc) = lock_allocator().as_mut() {
        alloc.phys_offset = offset;
        alloc.phys_mapping_ready = true;
    }
}

/// フレームを割り当て
pub fn allocate_frame() -> Result<PhysFrame> {
    #[cfg(feature = "frame-allocation-failure-injection")]
    if take_injected_allocation_failure() {
        return Err(Kernel::Memory(Memory::OutOfMemory));
    }

    let mut guard = lock_allocator();
    let Some(allocator) = guard.as_mut() else {
        performance::record_frame_failure(
            performance::FrameAllocationFailure::AllocatorUnavailable,
        );
        return Err(Kernel::Memory(Memory::OutOfMemory));
    };
    allocator
        .allocate_frame()
        .ok_or(Kernel::Memory(Memory::OutOfMemory))
}

/// 一回のロックで空き枠だけにフレームを割り当てる。
/// 途中で失敗しても割り当て済みの枠は呼び出し元が所有する。既存の枠は失敗注入の回数に含めない。
pub(super) fn allocate_missing(frames: &mut [Option<u64>]) -> Result<()> {
    let mut guard = lock_allocator();
    let Some(allocator) = guard.as_mut() else {
        performance::record_frame_failure(
            performance::FrameAllocationFailure::AllocatorUnavailable,
        );
        return Err(Kernel::Memory(Memory::OutOfMemory));
    };
    for slot in frames.iter_mut().filter(|slot| slot.is_none()) {
        #[cfg(feature = "frame-allocation-failure-injection")]
        if take_injected_allocation_failure() {
            return Err(Kernel::Memory(Memory::OutOfMemory));
        }
        let frame = allocator
            .allocate_frame()
            .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
        *slot = Some(frame.start_address().as_u64());
    }
    Ok(())
}

/// 新規割り当て位置以降の連続した未使用領域を探す。再利用が続くと割り当て位置は
/// 領域の境界に長く留まる。再利用中や隔離中のフレームは空き容量に含めない。
#[cfg(target_arch = "x86_64")]
pub(crate) fn has_fault_headroom() -> bool {
    let guard = lock_allocator();
    let Some(allocator) = guard.as_ref() else {
        return false;
    };
    let next = (allocator.next_frame as u64).saturating_mul(4096);
    allocator
        .memory_map
        .iter()
        .skip(allocator.next_region)
        .filter(|region| region.region_type == MemoryType::Usable)
        .any(|region| {
            // 通常の割り当てと同じ境界と領域の選択条件を使う。
            let start = MnuFrameAllocator::align_up(region.start, 4096).max(next);
            let end = region.start.saturating_add(region.len) & !0xfff;
            end.saturating_sub(start) >= 16 * 1024 * 1024
        })
}

pub fn allocate_zeroed_frame() -> Result<PhysFrame> {
    let frame = allocate_frame()?;
    if let Err(error) = zero_frame(frame) {
        let _ = deallocate_frame(frame);
        return Err(error);
    }
    Ok(frame)
}

pub fn allocate_contiguous_frames(page_count: usize) -> Result<PhysFrame> {
    #[cfg(feature = "frame-allocation-failure-injection")]
    if take_injected_allocation_failure() {
        return Err(Kernel::Memory(Memory::OutOfMemory));
    }

    let mut guard = lock_allocator();
    let Some(allocator) = guard.as_mut() else {
        performance::record_frame_failure(
            performance::FrameAllocationFailure::AllocatorUnavailable,
        );
        return Err(Kernel::Memory(Memory::OutOfMemory));
    };
    allocator
        .reserve_contiguous_region(page_count)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))
}

/// フレームを解放
pub fn deallocate_frame(frame: PhysFrame) -> Result<()> {
    let mut guard = lock_allocator();
    let allocator = guard.as_mut().ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    if allocator.deallocate_frame(frame) {
        performance::increment(CounterMetric::FrameFrees, 1);
        performance::gauge_subtract(GaugeMetric::FramesInUse, 1);
        performance::gauge_add(GaugeMetric::FramesQuarantined, 1);
        Ok(())
    } else {
        Err(Kernel::Memory(Memory::InvalidAddress))
    }
}

/// Idle CPUs share one sampling window. Do not block an allocator or print
/// while holding its lock. Report 32 MiB bands and allocation failures only.
pub(crate) fn report_pressure() {
    use core::sync::atomic::{AtomicU64, Ordering};
    use crate::interrupt::timer;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let now = timer::get_ticks();
    let due = NEXT.load(Ordering::Relaxed);
    if now < due || NEXT.compare_exchange(due, now.saturating_add(timer::ticks_per_second()),
        Ordering::Relaxed, Ordering::Relaxed).is_err() {
        return;
    }
    crate::arch::interrupts::without_interrupts(sample_pressure);
}

static AVAILABLE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub(crate) fn availability() -> u64 {
    // Launch admission cannot rely on a sample taken before the previous spawn.
    crate::arch::interrupts::without_interrupts(|| {
        if let Some(guard) = FRAME_ALLOCATOR.try_lock() {
            if let Some(allocator) = guard.as_ref() {
                let f = allocator.fragmentation_snapshot();
                return 1 + f.bump_free_pages.saturating_add(f.recycled_pages) / 256;
            }
        }
        AVAILABLE.load(core::sync::atomic::Ordering::Relaxed)
    })
}

fn sample_pressure() {
    let now = crate::interrupt::timer::get_ticks();
    let Some(mut guard) = FRAME_ALLOCATOR.try_lock() else { return };
    let Some(a) = guard.as_mut() else { return };
    let f = a.fragmentation_snapshot();
    let free = f.bump_free_pages.saturating_add(f.recycled_pages);
    AVAILABLE.store(1 + free / 256, core::sync::atomic::Ordering::Relaxed);
    let band = if free < 8192 { free / 1024 } else { 7 + free / 8192 };
    let key = (band, a.exhausted, a.contiguous_failed);
    if a.last_report == Some(key) { return; }
    a.last_report = Some(key);
    let total = a.usable_frames();
    drop(guard);
    crate::util::console::print(format_args!(
        "[memory] tick={} usable_pages={} free_pages={} heap_bytes={} recycled={} largest_run={} exhausted={} contiguous_failed={}\n",
        now, total, free, crate::mem::allocator::heap_committed_bytes(), f.recycled_pages, f.largest_contiguous_pages, key.1, key.2
    ));
}

/// 使用可能なメモリ情報を取得
pub fn get_memory_info() -> Option<(u64, usize)> {
    lock_allocator()
        .as_ref()
        .map(|a| (a.usable_memory(), a.usable_frames()))
}

#[cfg(feature = "performance-instrumentation")]
pub fn performance_snapshot() -> (u64, mnu_abi::performance::FrameFragmentationSnapshot) {
    let guard = lock_allocator();
    let Some(allocator) = guard.as_ref() else {
        return (
            0,
            mnu_abi::performance::FrameFragmentationSnapshot::default(),
        );
    };
    (
        allocator.usable_frames() as u64,
        allocator.fragmentation_snapshot(),
    )
}

/// 指定した物理アドレスがアロケータ管理対象の Usable フレームか判定
pub fn is_usable_physical_address(phys_addr: u64) -> bool {
    let mut guard = lock_allocator();
    let Some(alloc) = guard.as_mut() else {
        return false;
    };
    alloc.is_usable_frame_addr(phys_addr)
}

// ACPI reclaimable / bootloader reclaimable は将来通常RAMとして回収されうるため、
// 既定では MMIO 許可対象から除外する（必要なら明示設定で有効化する）。
const ALLOW_RECLAIMABLE_MMIO: bool = false;

fn mmio_region_type_allowed(region_type: MemoryType) -> bool {
    match region_type {
        MemoryType::BadMemory => {
            // 不良メモリへの MMIO マップは常に拒否する。
            false
        }
        MemoryType::Reserved | MemoryType::AcpiNvs | MemoryType::Framebuffer => true,
        MemoryType::AcpiReclaimable | MemoryType::BootloaderReclaimable => ALLOW_RECLAIMABLE_MMIO,
        _ => false,
    }
}

/// MMIO として扱ってよい物理アドレス範囲か判定
///
/// 許可条件:
/// - 範囲が非Usable領域 (Reserved/AcpiNvs/Framebuffer) に完全に含まれる、または
/// - 範囲が UEFI メモリマップのどの領域とも重ならない (= 高位 PCI MMIO ホール)
///
/// 拒否条件:
/// - Usable RAM やカーネル所有領域と少しでも重なる
pub fn is_allowed_mmio_range(start_phys: u64, size: u64) -> bool {
    if size == 0 {
        return false;
    }
    let end_phys = match start_phys.checked_add(size - 1) {
        Some(v) => v,
        None => return false,
    };

    // The firmware waking vector lives in NVS. Keep its entire page out
    // of device mappings, including requests spanning the page boundary.
    if let Some(resume) = crate::boot_memory::resume_descriptor() {
        let page = resume.facs & !0xfff;
        if start_phys <= page + 0xfff && end_phys >= page {
            return false;
        }
    }

    let guard = lock_allocator();
    let Some(alloc) = guard.as_ref() else {
        return false;
    };

    let mut overlaps_any = false;
    let mut fully_contained_in_allowed = false;
    for r in alloc.memory_map.iter() {
        if r.len == 0 {
            continue;
        }
        let region_end = match r.start.checked_add(r.len - 1) {
            Some(v) => v,
            None => continue,
        };
        let overlaps = start_phys <= region_end && end_phys >= r.start;
        if !overlaps {
            continue;
        }
        overlaps_any = true;
        if !mmio_region_type_allowed(r.region_type) {
            return false;
        }
        if start_phys >= r.start && end_phys <= region_end {
            fully_contained_in_allowed = true;
        }
    }

    if fully_contained_in_allowed {
        return true;
    }
    // メモリマップに記述のない領域 = PCI MMIO ホール (高位 BAR など) は許可
    !overlaps_any
}

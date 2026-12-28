use crate::arch::interrupts::without_interrupts;
use crate::arch::memory::{
    paging::{mapper::MapToError, FrameAllocator, Mapper, Page, PageTableFlags, Size4KiB},
    VirtAddr,
};
use core::{
    alloc::{GlobalAlloc, Layout},
    mem::{align_of, size_of},
    ptr::{self, NonNull},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};
use linked_list_allocator::LockedHeap;
use spin::Mutex;

mod reuse;

const SLAB_LAYOUT: Layout = match Layout::from_size_align(reuse::BYTES, reuse::BYTES) {
    Ok(layout) => layout,
    Err(_) => panic!("invalid kernel slab layout"),
};
const _: () = assert!(HEAP_START % reuse::BYTES == 0);

use crate::performance::{self, CounterMetric, GaugeMetric};

/// 仮想アドレス空間のどこからヒープを開始するか
pub const HEAP_START: usize = crate::arch::memory::KERNEL_HEAP_START;
/// 仮想ヒープの拡張上限。物理メモリは必要時に確保する。
/// 大きなスナップショットとカーネルの管理情報、保護領域を同時に収容できるようにする。
pub const HEAP_SIZE: usize = 512 * 1024 * 1024;
const HEAP_INITIAL_SIZE: usize = 256 * 1024;
const HEAP_GROWTH_SIZE: usize = 256 * 1024;
const HEAP_QUARANTINE_CAP: usize = 64;
const HEAP_HEADER_MAGIC: u64 = 0x9d7d_5f1b_1b7d_2b41;
const HEAP_TAIL_MAGIC: u64 = 0xc6c4_19b8_4d7f_53a9;
const HEAP_HEADER_ALIGNMENT: usize = 16;
static KERNEL_HEAP_PTR: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
struct QuarantinedBlock {
    user_ptr: *mut u8,
    raw_ptr: *mut u8,
    raw_layout: Layout,
}

unsafe impl Send for QuarantinedBlock {}

#[repr(C, align(16))]
struct HeapHeader {
    magic: u64,
    cookie: u64,
    checksum: u64,
    raw_offset: u32,
    raw_size: u32,
    user_size: u32,
    user_align: u32,
}

impl HeapHeader {
    fn checksum(&self, cookie: u64) -> u64 {
        self.magic
            ^ cookie
            ^ HEAP_HEADER_MAGIC
            ^ u64::from(self.raw_offset)
            ^ u64::from(self.raw_size).rotate_left(11)
            ^ u64::from(self.user_size).rotate_left(23)
            ^ u64::from(self.user_align).rotate_left(37)
    }

    fn is_valid(&self) -> bool {
        self.magic == HEAP_HEADER_MAGIC && self.checksum(self.cookie) == self.checksum
    }
}

const _: () = {
    assert!(size_of::<HeapHeader>() % HEAP_HEADER_ALIGNMENT == 0);
    assert!(align_of::<HeapHeader>() == HEAP_HEADER_ALIGNMENT);
};

struct HeapQuarantine {
    blocks: [Option<QuarantinedBlock>; HEAP_QUARANTINE_CAP],
    head: usize,
    len: usize,
}

unsafe impl Send for HeapQuarantine {}

impl HeapQuarantine {
    const fn new() -> Self {
        Self {
            blocks: [None; HEAP_QUARANTINE_CAP],
            head: 0,
            len: 0,
        }
    }

    fn contains(&self, ptr: *mut u8) -> bool {
        self.blocks
            .iter()
            .flatten()
            .any(|block| block.user_ptr == ptr)
    }

    fn push(&mut self, block: QuarantinedBlock) -> Option<QuarantinedBlock> {
        if self.len < HEAP_QUARANTINE_CAP {
            let index = (self.head + self.len) % HEAP_QUARANTINE_CAP;
            self.blocks[index] = Some(block);
            self.len += 1;
            None
        } else {
            let evicted = self.blocks[self.head].take();
            self.blocks[self.head] = Some(block);
            self.head = (self.head + 1) % HEAP_QUARANTINE_CAP;
            evicted
        }
    }

    fn pop_oldest(&mut self) -> Option<QuarantinedBlock> {
        if self.len == 0 {
            return None;
        }
        let block = self.blocks[self.head].take();
        self.head = (self.head + 1) % HEAP_QUARANTINE_CAP;
        self.len -= 1;
        block
    }
}

/// カーネルヒープのラッパー
///
/// 小さな割り当ては同じサイズごとにまとめ、空になった領域を first-fit に返す。
/// 解放済みブロックは固定長 quarantine に一時退避させる。
pub struct HardenedKernelHeap {
    inner: LockedHeap,
    quarantine: Mutex<HeapQuarantine>,
    // 管理情報は静的に 96 KiB 使用し、ヒープには常設領域を置かない。
    slabs: Mutex<reuse::Slabs<2048>>,
    growth: Mutex<()>,
    committed_bytes: AtomicUsize,
    cookie_seed: AtomicU64,
}

unsafe impl Sync for HardenedKernelHeap {}

impl HardenedKernelHeap {
    pub const fn empty() -> Self {
        Self {
            inner: LockedHeap::empty(),
            quarantine: Mutex::new(HeapQuarantine::new()),
            slabs: Mutex::new(reuse::Slabs::new()),
            growth: Mutex::new(()),
            committed_bytes: AtomicUsize::new(0),
            cookie_seed: AtomicU64::new(0),
        }
    }

    pub unsafe fn init(&mut self, heap_bottom: *mut u8, heap_size: usize) {
        self.inner = LockedHeap::new(heap_bottom, heap_size);
        self.committed_bytes.store(heap_size, Ordering::Release);
        KERNEL_HEAP_PTR.store(self as *const Self as usize, Ordering::Release);
    }

    // 割り込み処理でもヒープを使う。ロックを待つ前からガードの破棄まで、
    // 同じ CPU で割り込みによる再入を許さない。
    // ヒープからスラブ全体を確保する。二つのロックは同時に持たず、
    // 断片化でスラブを作れない場合は通常の割り当てに戻す。
    unsafe fn allocate_raw(&self, layout: Layout) -> *mut u8 {
        let slot = self.allocate_slot(layout);
        if !slot.is_null() {
            return slot;
        }

        let raw = without_interrupts(|| GlobalAlloc::alloc(&self.inner, layout));
        if !raw.is_null() {
            performance::gauge_add(GaugeMetric::HeapReservedBytes, layout.size() as u64);
        }
        raw
    }

    unsafe fn allocate_with_growth(&self, raw_layout: Layout) -> *mut u8 {
        loop {
            let raw = self.allocate_raw(raw_layout);
            if !raw.is_null() {
                return raw;
            }
            if !self.reclaim_or_grow() {
                // 拡張ロックを待つ間に別 CPU が最後の領域を追加した場合も確認する。
                return self.allocate_raw(raw_layout);
            }
        }
    }

    unsafe fn reclaim_or_grow(&self) -> bool {
        if let Some(block) = self.release_one_quarantine_block() {
            self.release_block(block);
            return true;
        }
        self.grow()
    }

    unsafe fn allocate_slot(&self, layout: Layout) -> *mut u8 {
        if !reuse::eligible(layout) {
            return ptr::null_mut();
        }

        if let Some(offset) = without_interrupts(|| self.slabs.lock().take(layout)) {
            return (HEAP_START + offset) as *mut u8;
        }

        let base = without_interrupts(|| GlobalAlloc::alloc(&self.inner, SLAB_LAYOUT));
        if base.is_null() {
            return base;
        }
        let registered = without_interrupts(|| {
            self.slabs.lock().register(base as usize - HEAP_START, layout)
        });
        if !registered {
            without_interrupts(|| GlobalAlloc::dealloc(&self.inner, base, SLAB_LAYOUT));
            return ptr::null_mut();
        }

        performance::gauge_add(GaugeMetric::HeapReservedBytes, reuse::BYTES as u64);
        base
    }

    unsafe fn release_raw(&self, mut raw: *mut u8, mut layout: Layout) {
        let release = if reuse::eligible(layout) {
            without_interrupts(|| self.slabs.lock().release(raw as usize - HEAP_START, layout))
        } else {
            reuse::Release::Direct
        };
        match release {
            reuse::Release::Direct => {}
            reuse::Release::Occupied => return,
            reuse::Release::Empty(offset) => {
                raw = (HEAP_START + offset) as *mut u8;
                layout = SLAB_LAYOUT;
            }
        }

        performance::gauge_subtract(GaugeMetric::HeapReservedBytes, layout.size() as u64);
        without_interrupts(|| GlobalAlloc::dealloc(&self.inner, raw, layout));
    }

    fn release_block(&self, block: QuarantinedBlock) {
        // 隔離が終わって別の CPU が再利用する前にヘッダーを無効にする。
        // 空きビットマップとスラブのリンクはヒープの外に置く。
        unsafe {
            block
                .user_ptr
                .sub(size_of::<HeapHeader>())
                .write_bytes(0, size_of::<HeapHeader>());
            self.release_raw(block.raw_ptr, block.raw_layout);
        }
    }

    fn release_one_quarantine_block(&self) -> Option<QuarantinedBlock> {
        let block = without_interrupts(|| self.quarantine.lock().pop_oldest());
        if let Some(block) = block {
            performance::gauge_subtract(
                GaugeMetric::HeapQuarantinedBytes,
                block.raw_layout.size() as u64,
            );
        }
        block
    }

    fn grow(&self) -> bool {
        // スケジューラーはスレッドキューのロック中にスタックのマッピングを検査する。
        // 別の CPU がキューを保持してページ表を待つ場合があるため、拡張中はタイマーからキューを待たない。
        crate::arch::interrupts::without_interrupts(|| self.grow_uninterruptible())
    }

    fn map_heap_page(
        mapper: &mut crate::arch::memory::paging::OffsetPageTable<'_>,
        frames: &mut crate::mem::frame::MnuFrameAllocator,
        address: usize,
    ) -> bool {
        let Some(frame) = frames.allocate_frame() else {
            return false;
        };
        if crate::mem::frame::zero_frame(frame).is_err() {
            Self::return_frame(frames, frame);
            return false;
        }

        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address as u64));
        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        let Ok(flush) = (unsafe { mapper.map_to(page, frame, flags, frames) }) else {
            Self::return_frame(frames, frame);
            return false;
        };
        flush.flush();
        true
    }

    fn return_frame(
        frames: &mut crate::mem::frame::MnuFrameAllocator,
        frame: crate::arch::memory::paging::PhysFrame<Size4KiB>,
    ) {
        if frames.deallocate_frame(frame) {
            performance::increment(CounterMetric::FrameFrees, 1);
            performance::gauge_subtract(GaugeMetric::FramesInUse, 1);
            performance::gauge_add(GaugeMetric::FramesQuarantined, 1);
        }
    }

    fn grow_uninterruptible(&self) -> bool {
        let _growth = self.growth.lock();
        let committed = self.committed_bytes.load(Ordering::Acquire);
        if committed >= HEAP_SIZE {
            return false;
        }
        // 末尾の空きと結合できるため、要求全体を一度に追加しない。
        // 各拡張後にロックと割り込み状態を戻し、first-fit を再試行する。
        let grow_by = HEAP_GROWTH_SIZE.min(HEAP_SIZE - committed);
        let mut mapped = 0usize;
        let mut page_table = crate::mem::paging::PAGE_TABLE.lock();
        let Some(mapper) = page_table.as_mut() else {
            return false;
        };
        let mut frame_allocator = crate::mem::frame::lock_allocator();
        let Some(frames) = frame_allocator.as_mut() else {
            return false;
        };
        while mapped < grow_by
            && Self::map_heap_page(mapper, frames, HEAP_START + committed + mapped)
        {
            mapped += 4096;
        }

        drop(frame_allocator);
        drop(page_table);
        if mapped == 0 {
            return false;
        }
        unsafe {
            self.inner.lock().extend(mapped);
        }
        self.committed_bytes
            .store(committed + mapped, Ordering::Release);
        true
    }
}

unsafe impl GlobalAlloc for HardenedKernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return NonNull::<u8>::dangling().as_ptr();
        }

        let user_align = layout.align().max(HEAP_HEADER_ALIGNMENT);
        let header_size = size_of::<HeapHeader>();
        let trailer_size = size_of::<u64>();
        let payload_size = match layout
            .size()
            .checked_add(header_size)
            .and_then(|v| v.checked_add(trailer_size))
            .and_then(|v| v.checked_add(user_align.saturating_sub(1)))
        {
            Some(v) => v,
            None => return ptr::null_mut(),
        };
        // 確保領域の先頭と末尾を揃え、次の保護付き割り当ての前に利用できない隙間が残るのを防ぐ。
        let raw_layout = match Layout::from_size_align(payload_size, user_align) {
            Ok(v) => v.pad_to_align(),
            Err(_) => return ptr::null_mut(),
        };
        let Ok(raw_size) = u32::try_from(raw_layout.size()) else {
            return ptr::null_mut();
        };
        let Ok(user_size) = u32::try_from(layout.size()) else {
            return ptr::null_mut();
        };
        let Ok(user_align_u32) = u32::try_from(layout.align()) else {
            return ptr::null_mut();
        };

        let raw_ptr = self.allocate_with_growth(raw_layout);
        if raw_ptr.is_null() {
            performance::increment(CounterMetric::HeapAllocationFailures, 1);
            return raw_ptr;
        }

        let cookie = self.cookie_seed();
        let user_ptr = align_user_ptr(raw_ptr, header_size, user_align);
        let Ok(raw_offset) = u32::try_from(user_ptr.offset_from(raw_ptr) as usize) else {
            self.release_raw(raw_ptr, raw_layout);
            return ptr::null_mut();
        };
        let header_ptr = user_ptr.sub(header_size) as *mut HeapHeader;
        let header = HeapHeader {
            magic: HEAP_HEADER_MAGIC,
            cookie,
            checksum: 0,
            raw_offset,
            raw_size,
            user_size,
            user_align: user_align_u32,
        };
        let mut header = header;
        header.checksum = header.checksum(cookie);
        ptr::write(header_ptr, header);
        ptr::write_unaligned(
            user_ptr.add(user_size as usize) as *mut u64,
            cookie ^ HEAP_TAIL_MAGIC,
        );
        performance::increment(CounterMetric::HeapAllocations, 1);
        performance::increment(CounterMetric::HeapAllocationBytes, layout.size() as u64);
        performance::gauge_add(GaugeMetric::HeapLiveBytes, layout.size() as u64);
        performance::record_heap_allocation(layout.size(), raw_layout.size());
        user_ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }

        let Some(header) = self.read_header(ptr) else {
            crate::warn!(
                "heap dealloc rejected: missing or corrupted header at {:#x}",
                ptr as u64
            );
            crate::audit::log(
                crate::audit::AuditEventKind::Memory,
                "heap header missing or corrupted",
            );
            return;
        };
        if !header.is_valid() {
            crate::warn!(
                "heap dealloc rejected: header checksum mismatch at {:#x}",
                ptr as u64
            );
            crate::audit::log(
                crate::audit::AuditEventKind::Memory,
                "heap header checksum mismatch",
            );
            return;
        }
        if header.user_size as usize != layout.size()
            || header.user_align as usize != layout.align()
        {
            crate::audit::log(
                crate::audit::AuditEventKind::Memory,
                "heap dealloc layout mismatch",
            );
            return;
        }
        let tail_ptr = ptr.add(header.user_size as usize) as *const u64;
        let expected_tail = header.cookie ^ HEAP_TAIL_MAGIC;
        let tail_ok = unsafe { tail_ptr.read_unaligned() == expected_tail };
        if !tail_ok {
            crate::warn!("heap tail canary mismatch at {:#x}", ptr as u64);
            crate::audit::log(
                crate::audit::AuditEventKind::Memory,
                "heap tail canary mismatch",
            );
        }
        let raw_ptr = ptr.sub(header.raw_offset as usize);
        let raw_layout = match Layout::from_size_align(
            header.raw_size as usize,
            (header.user_align as usize).max(HEAP_HEADER_ALIGNMENT),
        ) {
            Ok(v) => v,
            Err(_) => {
                crate::warn!(
                    "heap dealloc rejected: invalid raw layout at {:#x}",
                    ptr as u64
                );
                return;
            }
        };
        let block = QuarantinedBlock {
            user_ptr: ptr,
            raw_ptr,
            raw_layout,
        };
        let Some(evicted) = without_interrupts(|| {
            let mut quarantine = self.quarantine.lock();
            if quarantine.contains(ptr) {
                return None;
            }
            // 隔離キューから追い出される前に上書きを終える。
            ptr::write_bytes(ptr, 0xDD, header.user_size as usize);
            Some(quarantine.push(block))
        }) else {
            crate::warn!("heap double free detected at {:#x}", ptr as u64);
            crate::audit::log(
                crate::audit::AuditEventKind::Quarantine,
                "heap double free detected",
            );
            return;
        };

        performance::increment(CounterMetric::HeapFrees, 1);
        performance::increment(CounterMetric::HeapFreedBytes, u64::from(header.user_size));
        performance::gauge_subtract(GaugeMetric::HeapLiveBytes, u64::from(header.user_size));
        performance::gauge_add(GaugeMetric::HeapQuarantinedBytes, raw_layout.size() as u64);
        performance::record_heap_deallocation(header.user_size as usize, raw_layout.size());

        if let Some(evicted) = evicted {
            performance::gauge_subtract(
                GaugeMetric::HeapQuarantinedBytes,
                evicted.raw_layout.size() as u64,
            );
            self.release_block(evicted);
        }
    }
}

impl HardenedKernelHeap {
    fn cookie_seed(&self) -> u64 {
        let cached = self.cookie_seed.load(Ordering::Relaxed);
        if cached != 0 {
            return cached;
        }

        let mut seed = crate::cpu::boot_entropy_u64()
            ^ (self as *const Self as u64).rotate_left(17)
            ^ HEAP_TAIL_MAGIC;
        if seed == 0 {
            seed = HEAP_TAIL_MAGIC;
        }
        match self
            .cookie_seed
            .compare_exchange(0, seed, Ordering::SeqCst, Ordering::Relaxed)
        {
            Ok(_) => seed,
            Err(v) => v,
        }
    }

    fn read_header(&self, user_ptr: *mut u8) -> Option<HeapHeader> {
        let header_ptr =
            user_ptr.cast::<u8>().wrapping_sub(size_of::<HeapHeader>()) as *const HeapHeader;
        let header = unsafe { ptr::read(header_ptr) };
        if header.magic != HEAP_HEADER_MAGIC {
            return None;
        }
        Some(header)
    }
}

fn align_user_ptr(raw_ptr: *mut u8, header_size: usize, user_align: usize) -> *mut u8 {
    let base = raw_ptr as usize + header_size;
    let aligned = (base + user_align - 1) & !(user_align - 1);
    aligned as *mut u8
}

pub fn heap_committed_bytes() -> usize {
    let ptr = KERNEL_HEAP_PTR.load(Ordering::Acquire) as *const HardenedKernelHeap;
    if ptr.is_null() {
        return 0;
    }
    unsafe { (*ptr).committed_bytes.load(Ordering::Acquire) }
}

/// ヒープを初期化
///
/// ## 引数
/// - `mapper`: 仮想アドレスと物理アドレスのマッピングを管理するオブジェクト
/// - `frame_allocator`: 物理フレームの割り当てを管理するオブジェクト
/// - `heap_allocator_ptr`: ヒープアロケータのロックされたヒープへのポインタ
///
/// ## 戻り値
/// - `Ok(())` ヒープの初期化に成功した場合
/// - `Err(MapToError<Size4KiB>)` マッピングのエラーが発生した場合
pub fn init_heap(
    mapper: &mut impl Mapper<Size4KiB>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    heap_allocator_ptr: u64,
) -> Result<(), MapToError<Size4KiB>> {
    if crate::mem::paging::physical_memory_offset().is_none() {
        return Err(MapToError::FrameAllocationFailed);
    }
    let page_range = {
        let heap_start = VirtAddr::new(HEAP_START as u64);
        let heap_end = heap_start + HEAP_INITIAL_SIZE as u64 - 1u64;
        let heap_start_page = Page::containing_address(heap_start);
        let heap_end_page = Page::containing_address(heap_end);
        Page::range_inclusive(heap_start_page, heap_end_page)
    };

    // ヒープの仮想アドレス空間を物理フレームにマッピング
    for page in page_range {
        let frame = frame_allocator
            .allocate_frame()
            .ok_or(MapToError::FrameAllocationFailed)?;
        crate::mem::frame::zero_frame(frame).map_err(|_| MapToError::FrameAllocationFailed)?;
        // カーネルヒープは実行不可（W^X: NO_EXECUTE でコード実行を防ぐ）
        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        unsafe {
            mapper.map_to(page, frame, flags, frame_allocator)?.flush();
        }
    }

    // ヒープアロケータを初期化
    unsafe {
        let allocator = &mut *(heap_allocator_ptr as *mut HardenedKernelHeap);
        allocator.init(HEAP_START as *mut u8, HEAP_INITIAL_SIZE);
    }

    Ok(())
}

#[alloc_error_handler]
fn alloc_error_handler(layout: alloc::alloc::Layout) -> ! {
    let (syscall_num, syscall_args) = crate::syscall::last_syscall_snapshot();
    crate::warn!(
        "allocation error: {:?} last_syscall={} args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}]",
        layout,
        syscall_num,
        syscall_args[0],
        syscall_args[1],
        syscall_args[2],
        syscall_args[3],
        syscall_args[4],
        syscall_args[5]
    );
    // スケジューラが動作中でカレントスレッドがあれば、そのプロセスを終了して回復を試みる
    if crate::task::scheduler::is_scheduler_enabled() && crate::task::current_thread_id().is_some()
    {
        crate::warn!("OOM: terminating current process to recover");
        crate::task::scheduler::exit_current_process(u64::MAX);
    }
    // 回復不能: 割り込みを無効化してシステムを停止
    crate::arch::halt()
}

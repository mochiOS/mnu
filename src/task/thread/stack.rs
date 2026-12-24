//! カーネルスタックの割り当て、ガードページの検査と遅延回収。

use super::{Thread, ThreadQueue};
use crate::arch::memory::VirtAddr;
use crate::interrupt::spinlock::SpinLock;
use core::sync::atomic::{AtomicU64, Ordering};

#[path = "stack_image.rs"]
mod stack_image;
pub(crate) use stack_image::prepare_kernel_stack_user_table;
pub use stack_image::PreparedKernelStack;

const KSTACK_SLOT_BYTES: usize = 4096 * 16;
const KSTACK_PAGE_BYTES: usize = 4096;
const KSTACK_GUARD_BYTES: usize = KSTACK_PAGE_BYTES;
const KSTACK_SLOT_STRIDE: usize = KSTACK_GUARD_BYTES + KSTACK_SLOT_BYTES;
const KSTACK_SLOT_COUNT: usize = ThreadQueue::MAX_THREADS;
const KSTACK_POOL_SIZE: usize = KSTACK_SLOT_STRIDE * KSTACK_SLOT_COUNT;
const KSTACK_ARENA_BASE: u64 = 0xffff_9000_0000_0000;
const KSTACK_SLOT_RESERVED: u8 = u8::MAX;

#[derive(Clone, Copy)]
struct KernelStackSlot {
    user_page_table: u64,
    requested_bytes: u32,
    mapped_pages: u8,
    sampled: bool,
}

impl KernelStackSlot {
    const EMPTY: Self = Self {
        user_page_table: 0,
        requested_bytes: 0,
        mapped_pages: 0,
        sampled: false,
    };
}

static KSTACK_SLOTS: SpinLock<[KernelStackSlot; KSTACK_SLOT_COUNT]> =
    SpinLock::new([KernelStackSlot::EMPTY; KSTACK_SLOT_COUNT]);
#[cfg(feature = "performance-instrumentation")]
static KSTACK_HIGH_WATER: AtomicU64 = AtomicU64::new(0);
static RETIRED_KERNEL_STACKS: [AtomicU64; crate::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::percpu::MAX_CPUS];

/// 現在の CPU が使用中のスタックを次のスタックに切り替わるまで保持する。
pub fn retire_current_kernel_stack(base: u64) {
    if base == 0 {
        return;
    }

    // このスレッドはユーザー空間へ戻らない。プロセスのページテーブルが
    // 終了済みプロセスの回収時に先に破棄されても、回収待ちのスタックがそれを参照しないようにする。
    if !detach_kernel_stack_user_table(base) {
        if let Some(slot_index) = stack_slot_index(base) {
            KSTACK_SLOTS.lock()[slot_index].mapped_pages = KSTACK_SLOT_RESERVED;
        }
        crate::audit::log(
            crate::audit::AuditEventKind::Quarantine,
            "kernel stack user mapping detach failed",
        );
        return;
    }
    let retired = &RETIRED_KERNEL_STACKS[crate::percpu::current_cpu_id()];
    let previous = retired.swap(base, Ordering::AcqRel);
    if previous != 0 {
        free_kernel_stack(previous);
    }
}

pub fn kernel_stack_table_in_use(table: u64) -> bool {
    table != 0
        && KSTACK_SLOTS
            .lock()
            .iter()
            .any(|slot| slot.user_page_table == table && slot.mapped_pages != 0)
}

pub fn kernel_stack_high_water_bytes() -> u32 {
    #[cfg(feature = "performance-instrumentation")]
    {
        return KSTACK_HIGH_WATER
            .load(Ordering::Relaxed)
            .min(u64::from(u32::MAX)) as u32;
    }
    #[cfg(not(feature = "performance-instrumentation"))]
    0
}

#[cfg(feature = "performance-instrumentation")]
fn sample_kernel_stack(slot_index: usize, base: u64) {
    const UNUSED: u8 = 0xa5;
    let requested_bytes = {
        let mut slots = KSTACK_SLOTS.lock();
        let slot = &mut slots[slot_index];
        if slot.sampled || slot.requested_bytes == 0 {
            return;
        }
        slot.sampled = true;
        slot.requested_bytes as usize
    };
    let bytes = unsafe { core::slice::from_raw_parts(base as *const u8, requested_bytes) };
    let untouched = bytes.iter().take_while(|byte| **byte == UNUSED).count();
    let used = requested_bytes.saturating_sub(untouched) as u64;
    let previous = KSTACK_HIGH_WATER.fetch_max(used, Ordering::Relaxed);
    if used > previous {
        crate::info!(
            "kernel stack high-water: used={} allocated={}",
            used,
            requested_bytes
        );
    }
}

#[cfg(not(feature = "performance-instrumentation"))]
#[inline]
fn sample_kernel_stack(_slot_index: usize, _base: u64) {}

/// 前回のコンテキスト切り替えより前に使用を終えたスタックを回収する。
pub fn reclaim_current_cpu_kernel_stack() {
    let retired = &RETIRED_KERNEL_STACKS[crate::percpu::current_cpu_id()];
    let base = retired.swap(0, Ordering::AcqRel);
    if base != 0 {
        free_kernel_stack(base);
    }
}

fn stack_base_for_slot(slot_index: usize) -> u64 {
    KSTACK_ARENA_BASE + (slot_index * KSTACK_SLOT_STRIDE + KSTACK_GUARD_BYTES) as u64
}

fn stack_slot_index(base: u64) -> Option<usize> {
    let guard = base.checked_sub(KSTACK_GUARD_BYTES as u64)?;
    let offset = guard.checked_sub(KSTACK_ARENA_BASE)? as usize;
    if offset >= KSTACK_POOL_SIZE || offset % KSTACK_SLOT_STRIDE != 0 {
        return None;
    }
    Some(offset / KSTACK_SLOT_STRIDE)
}

fn unmap_stack_from_table(table: u64, base: u64, page_count: usize) -> bool {
    let mut success = true;
    for page_index in 0..page_count {
        let address = base + (page_index * KSTACK_PAGE_BYTES) as u64;
        let Some(physical) = crate::mem::paging::translate_addr(VirtAddr::new(address)) else {
            return false;
        };
        success &= crate::mem::paging::unmap_private_page_in_table(
            table,
            address,
            physical.as_u64() & !0xfff,
        )
        .unwrap_or(false);
    }
    success
}

fn release_stack_pages(base: u64, page_count: usize, user_page_table: u64) -> bool {
    use crate::arch::memory::paging::{Page, Size4KiB};

    if user_page_table != 0 && !unmap_stack_from_table(user_page_table, base, page_count) {
        return false;
    }
    let mut success = true;
    for page_index in 0..page_count {
        let address = base + (page_index * KSTACK_PAGE_BYTES) as u64;
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address));
        // 失敗しても残りのページの解放は続ける。
        success &= crate::mem::paging::unmap_kernel_page(page)
            .ok()
            .flatten()
            .is_some_and(|frame| crate::mem::frame::deallocate_frame(frame).is_ok());
    }
    success
}

unsafe fn map_stack_page_in_user_table(table: u64, address: u64, physical: u64) -> bool {
    table == 0
        || (crate::mem::paging::translate_addr_in_table(table, VirtAddr::new(address)).is_none()
            && crate::mem::paging::map_page_in_table(table, address, physical, true, false).is_ok())
}

fn detach_kernel_stack_user_table(base: u64) -> bool {
    let slot_index = match stack_slot_index(base) {
        Some(index) => index,
        None => return true,
    };
    sample_kernel_stack(slot_index, base);
    let (user_page_table, requested_bytes, page_count, sampled) = {
        let mut slots = KSTACK_SLOTS.lock();
        let slot = &mut slots[slot_index];
        if slot.mapped_pages == 0 || slot.mapped_pages == KSTACK_SLOT_RESERVED {
            return false;
        }
        if slot.user_page_table == 0 {
            return true;
        }
        let state = (
            slot.user_page_table,
            slot.requested_bytes,
            slot.mapped_pages as usize,
            slot.sampled,
        );
        slot.mapped_pages = KSTACK_SLOT_RESERVED;
        state
    };
    if !unmap_stack_from_table(user_page_table, base, page_count) {
        KSTACK_SLOTS.lock()[slot_index] = KernelStackSlot {
            user_page_table,
            requested_bytes,
            mapped_pages: page_count as u8,
            sampled,
        };
        return false;
    }
    KSTACK_SLOTS.lock()[slot_index] = KernelStackSlot {
        user_page_table: 0,
        requested_bytes,
        mapped_pages: page_count as u8,
        sampled,
    };
    true
}

pub fn allocate_kernel_stack(size: usize) -> Option<u64> {
    // 安全性：ゼロを渡すとユーザー空間のルートに別名マッピングを作らない。
    unsafe { allocate_kernel_stack_in_table(size, 0) }
}

/// # 安全性
/// 復帰まで指定したルートを保持し、ページテーブル階層への書き込みを排他する。
pub(crate) unsafe fn allocate_kernel_stack_in_table(
    size: usize,
    user_page_table: u64,
) -> Option<u64> {
    reclaim_current_cpu_kernel_stack();
    if size == 0 || size > KSTACK_SLOT_BYTES {
        return None;
    }
    let (slot_index, base) = {
        let mut slots = KSTACK_SLOTS.lock();
        let slot_index = slots.iter().position(|slot| slot.mapped_pages == 0)?;
        slots[slot_index] = KernelStackSlot {
            user_page_table,
            requested_bytes: size as u32,
            mapped_pages: KSTACK_SLOT_RESERVED,
            sampled: false,
        };
        (slot_index, stack_base_for_slot(slot_index))
    };

    let page_count = size.div_ceil(KSTACK_PAGE_BYTES);
    let guard = base - KSTACK_GUARD_BYTES as u64;
    let slot_is_unmapped = crate::mem::paging::translate_addr(VirtAddr::new(guard)).is_none()
        && (0..page_count).all(|page_index| {
            let address = base + (page_index * KSTACK_PAGE_BYTES) as u64;
            crate::mem::paging::translate_addr(VirtAddr::new(address)).is_none()
        });
    if !slot_is_unmapped {
        KSTACK_SLOTS.lock()[slot_index] = KernelStackSlot::EMPTY;
        return None;
    }
    let phys_offset = match crate::mem::paging::physical_memory_offset() {
        Some(offset) => offset,
        None => {
            KSTACK_SLOTS.lock()[slot_index] = KernelStackSlot::EMPTY;
            return None;
        }
    };

    let mut mapped_pages = 0usize;
    while mapped_pages < page_count {
        let address = base + (mapped_pages * KSTACK_PAGE_BYTES) as u64;
        if !map_stack_page(user_page_table, address, phys_offset) {
            break;
        }
        mapped_pages += 1;
    }

    if mapped_pages != page_count {
        let _ = release_stack_pages(base, mapped_pages, user_page_table);
        KSTACK_SLOTS.lock()[slot_index] = KernelStackSlot::EMPTY;
        return None;
    }
    KSTACK_SLOTS.lock()[slot_index].mapped_pages = page_count as u8;
    Some(base)
}

/// # 安全性
/// ユーザー空間のルートは呼び出し側が保持し、ページテーブルを排他していること。
unsafe fn map_stack_page(user_page_table: u64, address: u64, phys_offset: u64) -> bool {
    use crate::arch::memory::paging::{Page, PageTableFlags, Size4KiB};

    let Ok(frame) = crate::mem::frame::allocate_frame() else {
        return false;
    };
    let physical = frame.start_address().as_u64();
    let fill = if cfg!(feature = "performance-instrumentation") {
        0xa5
    } else {
        0
    };
    // 安全性：確保したばかりのフレームを公開前に初期化する。
    unsafe { core::ptr::write_bytes((physical + phys_offset) as *mut u8, fill, KSTACK_PAGE_BYTES) };

    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address));
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
    if crate::mem::paging::map_page(page, frame, flags).is_ok()
        && map_stack_page_in_user_table(user_page_table, address, physical)
    {
        return true;
    }

    let _ = crate::mem::paging::unmap_kernel_page(page);
    let _ = crate::mem::frame::deallocate_frame(frame);
    false
}

pub fn free_kernel_stack(base: u64) {
    let slot_index = match stack_slot_index(base) {
        Some(index) => index,
        None => return,
    };
    sample_kernel_stack(slot_index, base);
    let (page_count, user_page_table) = {
        let mut slots = KSTACK_SLOTS.lock();
        let slot = &mut slots[slot_index];
        if slot.mapped_pages == 0 || slot.mapped_pages == KSTACK_SLOT_RESERVED {
            crate::audit::log(
                crate::audit::AuditEventKind::Quarantine,
                "kernel stack double free detected",
            );
            return;
        }
        let state = (slot.mapped_pages as usize, slot.user_page_table);
        slot.mapped_pages = KSTACK_SLOT_RESERVED;
        state
    };
    if release_stack_pages(base, page_count, user_page_table) {
        KSTACK_SLOTS.lock()[slot_index] = KernelStackSlot::EMPTY;
    } else {
        crate::audit::log(
            crate::audit::AuditEventKind::Quarantine,
            "kernel stack page release failed",
        );
    }
}

impl Thread {
    pub fn is_kernel_stack_guard_intact(&self) -> bool {
        use crate::arch::memory::paging::mapper::TranslateError;
        use crate::arch::memory::paging::Mapper;
        use crate::arch::memory::paging::{Page, Size4KiB};

        let pool_start = KSTACK_ARENA_BASE;
        let pool_end = KSTACK_ARENA_BASE + KSTACK_POOL_SIZE as u64;
        let stack_end = match self.kernel_stack.checked_add(self.kernel_stack_size as u64) {
            Some(v) => v,
            None => return false,
        };
        let pooled_stack = self.kernel_stack >= pool_start + KSTACK_GUARD_BYTES as u64
            && stack_end <= pool_end
            && self.kernel_stack >= KSTACK_GUARD_BYTES as u64;
        if !pooled_stack {
            return true;
        }
        let guard_start = self.kernel_stack - KSTACK_GUARD_BYTES as u64;
        let guard_page = Page::<Size4KiB>::containing_address(VirtAddr::new(guard_start));
        let mut page_table_lock = crate::mem::paging::PAGE_TABLE.lock();
        let Some(page_table) = page_table_lock.as_mut() else {
            return true;
        };
        match page_table.translate_page(guard_page) {
            Ok(_) => false,
            Err(TranslateError::PageNotMapped) => true,
            Err(TranslateError::ParentEntryHugePage) => false,
            Err(_) => false,
        }
    }
}

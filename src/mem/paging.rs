//! ページング管理モジュール
//!
//! 仮想メモリとページテーブル管理

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
use x86_64::{is_preinstalled_user_mapping, required_kernel_ranges};

mod destroy;
mod edit;
mod segment;
mod protection;
mod reserved;

pub use destroy::destroy_user_page_table;
pub(crate) use destroy::destroy_user_page_table_unpinned;
pub(crate) use edit::TableEdit;
pub(crate) use protection::PreparedProtection;
pub(crate) use reserved::{check_user_mapping_range, user_mapping_conflict};

use crate::arch::memory as arch64;
use crate::info;
use crate::mem::frame;
use crate::mem::frame_refs::FrameReferenceTable;
use crate::result::{Kernel, Memory, Result};
use spin::Mutex;

use crate::arch::memory::paging::page_table::PageTableEntry;
use crate::arch::memory::{
    paging::{
        FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame,
        Size4KiB,
    },
    VirtAddr,
};

/// アクティブなページテーブルへのグローバル参照と物理メモリオフセット
pub static PAGE_TABLE: Mutex<Option<OffsetPageTable<'static>>> = Mutex::new(None);
/// 起動時に一度だけ設定する物理メモリオフセット。
/// APIC の割り込み処理からも参照するため、読み取りではロックを取得しない。
static PHYS_OFFSET: spin::Once<u64> = spin::Once::new();
/// カーネルの元のL4ページテーブルの物理アドレス（init時に設定）
pub static KERNEL_L4_PHYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// KERNEL_L4_PHYS の初期化状態。仮想マシンでは物理アドレス 0 も有効なため、
/// アドレスの値だけでは未初期化と区別できない。
static KERNEL_L4_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static SHARED_USER_FRAMES: Mutex<FrameReferenceTable> = Mutex::new(FrameReferenceTable::new());
/// x86-64 canonical ユーザー空間上限
const USER_SPACE_END: u64 = 0x0000_7FFF_FFFF_FFFF;
const COPY_ON_WRITE: PageTableFlags =
    PageTableFlags::from_bits_retain(super::cow_access::COPY_ON_WRITE);
const COW_WRITE_DISABLED: PageTableFlags =
    PageTableFlags::from_bits_retain(super::cow_access::WRITE_DISABLED);

const RESIDENT_RAM: PageTableFlags = PageTableFlags::from_bits_retain(super::residency::RAM_LEAF);
/// 明示的に設定した特権マッピングの所有権を、ハードウェアが無視するビットに記録する。
/// 起動時から引き継いだ恒等マッピングと区別し、ユーザーページへの転用を禁止する。
const KERNEL_MAPPING: PageTableFlags = PageTableFlags::BIT_52;

fn record_user_leaf_change(table: u64, before: PageTableFlags, after: PageTableFlags) {
    super::residency_native::transition(table, before.bits(), after.bits());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkPagePolicy {
    Private,
    PrivateWritable,
    PrivateReadOnly,
    Shared,
    Exclude,
}

impl ForkPagePolicy {
    fn private_write_authorized(self, flags: PageTableFlags) -> bool {
        match self {
            Self::PrivateWritable => true,
            Self::Private => {
                flags.contains(PageTableFlags::WRITABLE)
                    || super::cow_access::may_resolve(flags.bits())
            }
            _ => false,
        }
    }
}

#[cfg(target_os = "none")]
unsafe extern "C" {
    static __kernel_start: u8;
    static __kernel_end: u8;
    static __text_start: u8;
    static __text_end: u8;
}

#[cfg(target_os = "none")]
fn kernel_image_range() -> (u64, u64) {
    (
        core::ptr::addr_of!(__kernel_start) as u64,
        core::ptr::addr_of!(__kernel_end) as u64,
    )
}

#[cfg(not(target_os = "none"))]
fn kernel_image_range() -> (u64, u64) {
    (0, 0)
}

// ARM の特権イメージはユーザー範囲外の TTBR1 に保持する。
// TTBR0 に GDT、IDT、移行用のページを設置する必要はない。
#[cfg(target_arch = "aarch64")]
fn required_kernel_ranges() -> [(u64, u64); 1] {
    [kernel_image_range()]
}

#[cfg(target_os = "none")]
fn kernel_text_range() -> (u64, u64) {
    (
        core::ptr::addr_of!(__text_start) as u64,
        core::ptr::addr_of!(__text_end) as u64,
    )
}

#[cfg(not(target_os = "none"))]
fn kernel_text_range() -> (u64, u64) {
    (0, 0)
}

fn protect_kernel_text_pages(page_table: &mut OffsetPageTable<'static>) {
    let (text_start, text_end) = kernel_text_range();
    if text_end <= text_start {
        crate::warn!(
            "Invalid .text range: start={:#x}, end={:#x}",
            text_start,
            text_end
        );
        return;
    }

    let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(text_start));
    let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(text_end - 1));

    for page in Page::<Size4KiB>::range_inclusive(start_page, end_page) {
        unsafe {
            let _ = page_table
                .update_flags(page, PageTableFlags::PRESENT)
                .map(|flush| flush.flush());
        }
    }
}

/// ページングシステムを初期化
///
/// ## 引数
/// - `boot_info`: ブートローダーから提供される情報（メモリマップ、物理メモリオフセットなど）
pub fn init(boot_info: &'static crate::BootInfo) -> Result<()> {
    info!("Initializing paging...");

    let physical_memory_offset = boot_info.physical_memory_offset;

    // 現在のページテーブル情報を記録
    let old_l4_frame = arch64::active_kernel_root();
    let old_l4_phys = old_l4_frame.start_address().as_u64();

    info!("Current L4 table phys: {:#x}", old_l4_phys);

    // グローバル状態を設定
    PHYS_OFFSET.call_once(|| physical_memory_offset);
    KERNEL_L4_PHYS.store(old_l4_phys, core::sync::atomic::Ordering::Relaxed);
    KERNEL_L4_READY.store(true, core::sync::atomic::Ordering::Release);

    // フレームアロケータに HHDM オフセットを伝えてフリーリストを有効化
    frame::set_phys_offset(physical_memory_offset);

    info!("Paging initialized (deferring PAGE_TABLE setup).");

    Ok(())
}

/// ページテーブルを遅延初期化する
pub fn init_page_table() -> Result<()> {
    info!("Initializing PAGE_TABLE...");

    let phys_offset = physical_memory_offset();
    let phys_offset = match phys_offset {
        Some(off) => off,
        None => {
            crate::warn!("PHYS_OFFSET not set");
            return Err(Kernel::Memory(Memory::NotMapped));
        }
    };

    let old_l4_frame = arch64::active_kernel_root();
    let old_l4_phys = old_l4_frame.start_address().as_u64();

    info!("Bootloader L4 table at phys {:#x}", old_l4_phys);

    // 新しい L4 テーブルをメモリに割り当てる
    let new_l4_frame = {
        let mut allocator_guard = frame::lock_allocator();
        if let Some(alloc) = allocator_guard.as_mut() {
            alloc.allocate_frame()
        } else {
            None
        }
    }
    .ok_or(Kernel::Memory(Memory::OutOfMemory))?;

    let new_l4_phys = new_l4_frame.start_address().as_u64();

    info!("Allocated new L4 table at phys {:#x}", new_l4_phys);

    // ブートローダーの L4 テーブルから新しい L4 テーブルにコピー（読み込みは可能）
    unsafe {
        let old_l4_virt = old_l4_phys + phys_offset;
        let new_l4_virt = new_l4_phys + phys_offset;

        crate::debug!(
            "Copying L4 table from virt {:#x} to {:#x}",
            old_l4_virt,
            new_l4_virt
        );

        // ページテーブルのサイズは 4KB (512 entries * 8 bytes)
        core::ptr::copy_nonoverlapping(old_l4_virt as *const u8, new_l4_virt as *mut u8, 4096);

        info!("L4 table copied successfully");
    }

    // 新しい L4 テーブルにアクティブに切り替える
    unsafe {
        arch64::activate_kernel_root(new_l4_frame);
        info!("Kernel root switched to phys {:#x}", new_l4_phys);
    }

    // ブートローダーの L4 テーブルを記録
    KERNEL_L4_PHYS.store(new_l4_phys, core::sync::atomic::Ordering::Release);

    // 新しい L4 テーブルでページテーブルを作成
    let mut page_table = unsafe {
        let new_l4_virt = new_l4_phys + phys_offset;
        let l4_table = &mut *(new_l4_virt as *mut PageTable);
        OffsetPageTable::new(l4_table, VirtAddr::new(phys_offset))
    };

    protect_kernel_text_pages(&mut page_table);

    // PAGE_TABLE を設定
    *PAGE_TABLE.lock() = Some(page_table);

    info!("PAGE_TABLE initialized with new L4 table successfully.");

    Ok(())
}

/// ページをマップ
///
/// ## 引数
/// - `page`: マップする仮想ページ
/// - `frame`: マップ先の物理フレーム
/// - `flags`: ページテーブルエントリのフラグ（例: PRESENT, WRITABLE, USER_ACCESSIBLEなど）
///
/// ## 戻り値
/// 成功した場合は `Ok(())`、失敗した場合はエラーを返す
pub fn map_page(page: Page, frame: PhysFrame, flags: PageTableFlags) -> Result<()> {
    let mut page_table_lock = PAGE_TABLE.lock();
    let page_table = page_table_lock
        .as_mut()
        .ok_or(Kernel::Memory(Memory::NotMapped))?;

    let mut allocator_lock = frame::lock_allocator();
    let allocator = allocator_lock
        .as_mut()
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;

    if page_table.translate_page(page).is_ok() {
        if let Ok((_, flush)) = page_table.unmap(page) {
            flush.flush();
        }
    }

    unsafe {
        page_table
            .map_to(page, frame, flags, allocator)
            .map_err(|_| Kernel::Memory(Memory::InvalidAddress))?
            .flush();
    }

    Ok(())
}

pub fn unmap_kernel_page(page: Page<Size4KiB>) -> Result<Option<PhysFrame<Size4KiB>>> {
    use crate::arch::memory::paging::mapper::TranslateError;

    let mut page_table_lock = PAGE_TABLE.lock();
    let page_table = page_table_lock
        .as_mut()
        .ok_or(Kernel::Memory(Memory::NotMapped))?;
    match page_table.translate_page(page) {
        Err(TranslateError::PageNotMapped) => Ok(None),
        Err(_) => Err(Kernel::Memory(Memory::InvalidAddress)),
        Ok(_) => {
            let (frame, flush) = page_table
                .unmap(page)
                .map_err(|_| Kernel::Memory(Memory::InvalidAddress))?;
            flush.flush();
            Ok(Some(frame))
        }
    }
}

/// 起動処理に検査済みのデバイスページへの一時的な読み取り権限を与える。
///
/// # 安全性
/// 起動 CPU だけが動作し、割り込みを禁止していること。physical は所有する MMIO ページを指し、
/// コールバックによる読み取りが安全であること。コールバックは MMIO の読み取りだけを行い、
/// マッピングの保持や仮想メモリ管理・フレーム割り当て処理への再入を行わない。
#[cfg(target_arch = "aarch64")]
pub unsafe fn with_boot_mmio_page<T>(physical: u64, read: impl FnOnce(u64) -> T) -> Option<T> {
    const APERTURE: u64 = 0xffff_c000_0000_4000;
    if crate::arch::interrupts::are_enabled()
        || physical & 4095 != 0
        || !frame::is_allowed_mmio_range(physical, 4096)
    {
        return None;
    }
    let frame = PhysFrame::containing_address(arch64::PhysAddr::try_new(physical).ok()?);
    let page = Page::containing_address(VirtAddr::new(APERTURE));
    let mut table = PAGE_TABLE.lock();
    let table = table.as_mut()?;
    if !table.page_is_vacant(page) {
        return None;
    }
    let mut allocator = frame::lock_allocator();
    let allocator = allocator.as_mut()?;
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH
        | PageTableFlags::BIT_52;
    // ページは未使用で範囲は検査済み。マッピングの存続中はページテーブルを排他的に借用する。
    unsafe { table.map_to(page, frame, flags, allocator).ok()?.flush() };
    let result = read(APERTURE);
    let Ok((_, flush)) = table.unmap(page) else {
        crate::arch::halt()
    };
    flush.flush();
    Some(result)
}

pub(crate) fn release_kernel_range(addr: u64, len: u64) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    let start = addr & !0xfff;
    let end = addr
        .checked_add(len)
        .and_then(|end| end.checked_add(0xfff))
        .map(|end| end & !0xfff)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let mut first_error = None;
    let mut page_addr = start;
    while page_addr < end {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(page_addr));
        match unmap_kernel_page(page) {
            Ok(Some(frame)) => {
                if let Err(error) = frame::deallocate_frame(frame) {
                    first_error.get_or_insert(error);
                }
            }
            Ok(None) => {}
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
        page_addr += 4096;
    }
    first_error.map_or(Ok(()), Err)
}

/// 仮想アドレスを物理アドレスに変換
///
/// ## 引数
/// - `addr`: 変換する仮想アドレス
///
/// ## 戻り値
/// 変換された物理アドレス、または変換できない場合は `None`
pub fn translate_addr(addr: VirtAddr) -> Option<PhysAddr> {
    use crate::arch::memory::paging::mapper::Translate;

    let page_table = PAGE_TABLE.lock();
    page_table.as_ref()?.translate_addr(addr)
}

/// 指定したページテーブル上で仮想アドレスを物理アドレスへ変換する
pub fn translate_addr_in_table(
    table_phys: u64,
    addr: VirtAddr,
) -> Option<(PhysAddr, PageTableFlags)> {
    // アドレスは添字の算出だけに使い、各テーブルは特権側の別名マッピングから参照する。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();

    let phys_off = physical_memory_offset()?;
    if (table_phys & 0xfff) != 0 {
        return None;
    }

    let l4_vaddr = table_phys.checked_add(phys_off)?;
    let l4 = unsafe { &*(l4_vaddr as *const PageTable) };
    let l4i = addr.p4_index();
    let l4e = &l4[l4i];
    if l4e.is_unused() || !l4e.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }

    let l3_vaddr = l4e.addr().as_u64().checked_add(phys_off)?;
    let l3 = unsafe { &*(l3_vaddr as *const PageTable) };
    let l3i = addr.p3_index();
    let l3e = &l3[l3i];
    let l3f = l3e.flags();
    if l3e.is_unused() || !l3f.contains(PageTableFlags::PRESENT) {
        return None;
    }
    if l3f.contains(PageTableFlags::HUGE_PAGE) {
        let page_off = addr.as_u64() & ((1u64 << 30) - 1);
        return Some((
            PhysAddr::new(l3e.addr().as_u64().checked_add(page_off)?),
            l3f,
        ));
    }

    let l2_vaddr = l3e.addr().as_u64().checked_add(phys_off)?;
    let l2 = unsafe { &*(l2_vaddr as *const PageTable) };
    let l2i = addr.p2_index();
    let l2e = &l2[l2i];
    let l2f = l2e.flags();
    if l2e.is_unused() || !l2f.contains(PageTableFlags::PRESENT) {
        return None;
    }
    if l2f.contains(PageTableFlags::HUGE_PAGE) {
        let page_off = addr.as_u64() & ((1u64 << 21) - 1);
        return Some((
            PhysAddr::new(l2e.addr().as_u64().checked_add(page_off)?),
            l2f,
        ));
    }

    let l1_vaddr = l2e.addr().as_u64().checked_add(phys_off)?;
    let l1 = unsafe { &*(l1_vaddr as *const PageTable) };
    let l1i = addr.p1_index();
    let l1e = &l1[l1i];
    let l1f = l1e.flags();
    if l1e.is_unused() || !l1f.contains(PageTableFlags::PRESENT) {
        return None;
    }

    let page_off = addr.as_u64() & 0xfff;
    Some((
        PhysAddr::new(l1e.addr().as_u64().checked_add(page_off)?),
        l1f,
    ))
}

/// 指定したページテーブル上の仮想アドレスからu64値を読み出す
pub fn read_u64_in_table(table_phys: u64, vaddr: u64) -> Option<u64> {
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();

    let phys_off = physical_memory_offset()?;
    let (phys, _) = translate_addr_in_table(table_phys, VirtAddr::new(vaddr))?;
    let ptr = phys.as_u64().checked_add(phys_off)? as *const u64;
    Some(unsafe { core::ptr::read_unaligned(ptr) })
}

/// 物理メモリオフセットを取得
///
/// ## 戻り値
/// カーネルが使用する物理メモリオフセット（仮想アドレス = 物理アドレス + オフセット）
pub fn physical_memory_offset() -> Option<u64> {
    PHYS_OFFSET.get().copied()
}

fn user_page_flags_in_table(table_phys: u64, page_addr: u64) -> Option<PageTableFlags> {
    translate_user_addr_in_table(table_phys, page_addr).map(|(_, flags)| flags)
}

/// ユーザー空間への経路を検査し、検査した末端エントリーからアドレスを返す。
/// 呼び出し元は探索中とその後の直接マッピング経由のコピー中にテーブルを保持する。
fn translate_user_addr_in_table(
    table_phys: u64,
    addr: u64,
) -> Option<(PhysAddr, PageTableFlags)> {
    if addr > USER_SPACE_END {
        return None;
    }
    let page_addr = addr & !0xfff;
    // x86 の直接マッピングは特権専用。ユーザーアドレスは添字の算出にしか使わないため、
    // 探索中も両方の保護を有効にしておく。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();

    let phys_off = physical_memory_offset()?;
    if (table_phys & 0xfff) != 0 {
        return None;
    }

    let l4_vaddr = table_phys.checked_add(phys_off)?;
    let l4 = unsafe { &*(l4_vaddr as *const PageTable) };
    let l4i = ((page_addr >> 39) & 0x1ff) as usize;
    if l4i >= 256 {
        return None;
    }
    let l4e = &l4[l4i];
    let l4f = l4e.flags();
    if l4e.is_unused()
        || !l4f.contains(PageTableFlags::PRESENT)
        || !l4f.contains(PageTableFlags::USER_ACCESSIBLE)
    {
        return None;
    }

    let l3_vaddr = l4e.addr().as_u64().checked_add(phys_off)?;
    let l3 = unsafe { &*(l3_vaddr as *const PageTable) };
    let l3i = ((page_addr >> 30) & 0x1ff) as usize;
    let l3e = &l3[l3i];
    let l3f = l3e.flags();
    if l3e.is_unused()
        || !l3f.contains(PageTableFlags::PRESENT)
        || !l3f.contains(PageTableFlags::USER_ACCESSIBLE)
    {
        return None;
    }
    if l3f.contains(PageTableFlags::HUGE_PAGE) {
        let offset = addr & ((1u64 << 30) - 1);
        return Some((PhysAddr::new(l3e.addr().as_u64().checked_add(offset)?), l3f));
    }

    let l2_vaddr = l3e.addr().as_u64().checked_add(phys_off)?;
    let l2 = unsafe { &*(l2_vaddr as *const PageTable) };
    let l2i = ((page_addr >> 21) & 0x1ff) as usize;
    let l2e = &l2[l2i];
    let l2f = l2e.flags();
    if l2e.is_unused()
        || !l2f.contains(PageTableFlags::PRESENT)
        || !l2f.contains(PageTableFlags::USER_ACCESSIBLE)
    {
        return None;
    }
    if l2f.contains(PageTableFlags::HUGE_PAGE) {
        let offset = addr & ((1u64 << 21) - 1);
        return Some((PhysAddr::new(l2e.addr().as_u64().checked_add(offset)?), l2f));
    }

    let l1_vaddr = l2e.addr().as_u64().checked_add(phys_off)?;
    let l1 = unsafe { &*(l1_vaddr as *const PageTable) };
    let l1i = ((page_addr >> 12) & 0x1ff) as usize;
    let l1e = &l1[l1i];
    let l1f = l1e.flags();
    if l1e.is_unused()
        || !l1f.contains(PageTableFlags::PRESENT)
        || !l1f.contains(PageTableFlags::USER_ACCESSIBLE)
    {
        return None;
    }
    let phys = l1e.addr().as_u64().checked_add(addr & 0xfff)?;
    Some((PhysAddr::new(phys), l1f))
}

fn page_is_user_mapped_in_table(table_phys: u64, page_addr: u64) -> bool {
    user_page_flags_in_table(table_phys, page_addr).is_some_and(|flags| {
        flags.contains(PageTableFlags::PRESENT) && flags.contains(PageTableFlags::USER_ACCESSIBLE)
    })
}

fn with_user_leaf_entry_mut<R>(
    table_phys: u64,
    page_addr: u64,
    inspect: impl FnOnce(&mut PageTableEntry) -> R,
) -> Option<R> {
    with_user_leaf_table(table_phys, page_addr, LeafLookup::Existing, |table, index| {
        Ok(inspect(&mut table[index]))
    })?
    .ok()
}

enum LeafLookup {
    Existing,
    #[cfg(target_arch = "x86_64")]
    PopulateRam,
}

fn with_user_leaf_table<R>(
    table_phys: u64,
    page_addr: u64,
    lookup: LeafLookup,
    inspect: impl FnOnce(&mut PageTable, usize) -> Result<R>,
) -> Option<Result<R>> {
    let required = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    let required = match lookup {
        LeafLookup::Existing => required,
        #[cfg(target_arch = "x86_64")]
        LeafLookup::PopulateRam => required | PageTableFlags::WRITABLE,
    };
    let phys_off = physical_memory_offset()?;
    let vaddr = VirtAddr::new(page_addr);
    let l4 = unsafe { &mut *((table_phys + phys_off) as *mut PageTable) };
    let l4e = &l4[vaddr.p4_index()];
    if l4e.is_unused() || !l4e.flags().contains(required) {
        return None;
    }
    let l3 = unsafe { &mut *((l4e.addr().as_u64() + phys_off) as *mut PageTable) };
    let l3e = &l3[vaddr.p3_index()];
    if l3e.is_unused()
        || !l3e.flags().contains(required)
        || l3e.flags().contains(PageTableFlags::HUGE_PAGE)
    {
        return None;
    }
    let l2 = unsafe { &mut *((l3e.addr().as_u64() + phys_off) as *mut PageTable) };
    let l2e = &mut l2[vaddr.p2_index()];
    // 2 MiB 境界でも許可済みの RAM 範囲は高速に処理する。
    // ここでは巨大ページの分割や既存の上位エントリーの変更を行わない。
    #[cfg(target_arch = "x86_64")]
    if l2e.is_unused() && matches!(lookup, LeafLookup::PopulateRam) {
        let table = match frame::allocate_zeroed_frame() {
            Ok(table) => table,
            Err(error) => return Some(Err(error)),
        };
        l2e.set_addr(table.start_address(), required);
    }
    if l2e.is_unused()
        || !l2e.flags().contains(required)
        || l2e.flags().contains(PageTableFlags::HUGE_PAGE)
    {
        return None;
    }
    let l1 = unsafe { &mut *((l2e.addr().as_u64() + phys_off) as *mut PageTable) };
    Some(inspect(l1, ((page_addr >> 12) & 511) as usize))
}

/// # 安全性
/// 検出した末端エントリーを使い終えるまでルートを保持し、全書き込みを排除する。
/// 探索中は権限も所有権も変更しない。
pub(crate) unsafe fn next_user_page_entry(table: u64, start: u64, end: u64) -> Result<Option<u64>> {
    unsafe {
        next_user_page_entry_bounded(table, start, end, &mut super::scan_budget::Budget::new())
    }
}

pub(crate) unsafe fn next_user_page_entry_bounded(
    table: u64,
    start: u64,
    end: u64,
    budget: &mut super::scan_budget::Budget,
) -> Result<Option<u64>> {
    use super::sparse_page_walk::{self, Entry};
    let offset = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    // 特権用の直接マッピングだけをたどり、ユーザーマッピングには触れない。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    sparse_page_walk::next(table, start, end, |table, index, level| {
        if !budget.take(1) {
            return Err(Kernel::Memory(Memory::OutOfMemory));
        }
        let pointer = table
            .checked_add(offset)
            .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
        let entries = unsafe { &*(pointer as *const PageTable) };
        let entry = &entries[index];
        let flags = entry.flags();
        if entry.is_unused() || !flags.contains(PageTableFlags::USER_ACCESSIBLE) {
            return Ok(Entry::Absent);
        }
        if level == 1 {
            return Ok(Entry::Leaf);
        }
        if !flags.contains(PageTableFlags::PRESENT) {
            return Ok(Entry::Absent);
        }
        // 失効トークンは 4 KiB の末端エントリーを表す。安全に解放できない
        // 巨大ユーザーページがあれば、見過ごさずに処理を拒否する。
        if flags.contains(PageTableFlags::HUGE_PAGE) {
            return Err(Kernel::Memory(Memory::InvalidAddress));
        }
        Ok(Entry::Branch(entry.addr().as_u64()))
    })
    .map_err(|error| match error {
        sparse_page_walk::Error::Backend(error) => error,
        _ => Kernel::Memory(Memory::InvalidAddress),
    })
}

pub fn has_user_page_entry_in_table(table_phys: u64, page_addr: u64) -> bool {
    with_user_leaf_entry_mut(table_phys, page_addr, |entry| {
        !entry.is_unused() && entry.flags().contains(PageTableFlags::USER_ACCESSIBLE)
    })
    .unwrap_or(false)
}

/// 予約領域を実体化せず、物理フレームのアドレスも公開せずに PROT_NONE を含む
/// 保持中の RAM を調べる。呼び出し元は PROC のロックを保持する。
pub(crate) fn user_page_is_resident(table: u64, page: u64) -> bool {
    with_user_leaf_entry_mut(table, page, |entry| {
        super::residency::is_resident(entry.flags().bits())
    })
    .unwrap_or(false)
}

#[path = "paging/suspension.rs"]
mod suspension;
pub(crate) use suspension::{suspend_user_page, RecordedUserPage, SuspendedUserPage};

pub(crate) fn retain_shared_user_frame(phys: u64) -> Result<()> {
    SHARED_USER_FRAMES.lock().retain(phys)
}

pub(crate) fn release_user_frame(phys: u64) {
    if SHARED_USER_FRAMES.lock().release(phys) {
        deallocate_4k_frame_by_phys(phys);
    }
}

pub(crate) fn user_frame_has_multiple_owners(phys: u64) -> bool {
    SHARED_USER_FRAMES.lock().has_multiple_owners(phys)
}

fn flush_page_if_active(table_phys: u64, page_addr: u64) {
    if arch64::is_root_active(table_phys) {
        arch64::flush_page_local(VirtAddr::new(page_addr));
    }
}

/// 大域変換とタグ付き変換を含め、この CPU の変換キャッシュ全体を無効にする。
/// 割り込みを禁止し、CPU の実行状態を固定したまま呼び出す。
pub(crate) fn flush_all_translations_local() {
    arch64::flush_all_local();
}

pub fn resolve_copy_on_write(table_phys: u64, address: u64) -> Result<bool> {
    let page_addr = address & !0xfff;
    let Some((old_address, old_flags)) =
        translate_addr_in_table(table_phys, VirtAddr::new(page_addr))
    else {
        return Ok(false);
    };
    let old_phys = old_address.as_u64();
    if !super::cow_access::may_resolve(old_flags.bits()) {
        return Ok(false);
    }

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    let replacement = frame::allocate_frame()?;
    let replacement_phys = replacement.start_address().as_u64();
    let mut used_replacement = false;
    let mut updated_entry = false;
    let resolved = {
        let mut references = SHARED_USER_FRAMES.lock();
        with_user_leaf_entry_mut(table_phys, page_addr, |entry| {
            let flags = entry.flags();
            if flags.contains(PageTableFlags::WRITABLE) && !flags.contains(COPY_ON_WRITE) {
                return flags.contains(PageTableFlags::NO_EXECUTE);
            }
            if entry.addr().as_u64() != old_phys || !super::cow_access::may_resolve(flags.bits()) {
                return false;
            }

            let mut writable_flags = flags | PageTableFlags::WRITABLE;
            writable_flags.remove(COPY_ON_WRITE | COW_WRITE_DISABLED);
            if references.release(old_phys) {
                entry.set_addr(PhysAddr::new(old_phys), writable_flags);
            } else {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (old_phys + phys_off) as *const u8,
                        (replacement_phys + phys_off) as *mut u8,
                        4096,
                    );
                }
                entry.set_addr(PhysAddr::new(replacement_phys), writable_flags);
                used_replacement = true;
            }
            updated_entry = true;
            true
        })
        .unwrap_or(false)
    };

    if !used_replacement {
        let _ = frame::deallocate_frame(replacement);
    }
    if resolved {
        flush_page_if_active(table_phys, page_addr);
    }
    if updated_entry {
        crate::performance::record_copy_on_write_fault(used_replacement);
    }
    Ok(resolved)
}

#[inline]
fn nospec_usercopy_barrier() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("lfence", options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb nsh", "isb", options(nostack, preserves_flags));
    }
}

pub fn copy_from_user_in_table(table_phys: u64, src_ptr: u64, dst: &mut [u8]) -> Result<()> {
    // MaybeUninit<u8> は u8 と同じメモリ配置を持つ。途中で変換に失敗しても、
    // コピーで書き込まれる各バイトは初期化済み。
    let out = unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr().cast(), dst.len()) };
    copy_from_user_uninit(table_phys, src_ptr, out)
}

/// 呼び出し元がルートを排他した状態で常駐ページをコピーする。
/// 成功時だけ宛先全体が初期化され、失敗時は先頭の一部だけが書き込まれている場合がある。
pub(crate) fn copy_from_user_uninit(
    table_phys: u64,
    src_ptr: u64,
    dst: &mut [core::mem::MaybeUninit<u8>],
) -> Result<()> {
    use core::sync::atomic::{compiler_fence, Ordering};

    if dst.is_empty() {
        return Ok(());
    }
    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    // x86 ではユーザーポインターを逆参照せず、特権用の直接マッピングからコピーする。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();

    let len = dst.len() as u64;
    let end = src_ptr
        .checked_add(len.saturating_sub(1))
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    if src_ptr == 0 || src_ptr > USER_SPACE_END || end > USER_SPACE_END {
        return Err(Kernel::Memory(Memory::InvalidAddress));
    }

    compiler_fence(Ordering::SeqCst);
    nospec_usercopy_barrier();

    let mut copied = 0usize;
    while copied < dst.len() {
        let cur = src_ptr
            .checked_add(copied as u64)
            .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
        let (phys, _) = translate_user_addr_in_table(table_phys, cur)
            .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
        nospec_usercopy_barrier();
        let page_off = (cur & 0xfff) as usize;
        let chunk = core::cmp::min(4096usize.saturating_sub(page_off), dst.len() - copied);
        let src = phys
            .as_u64()
            .checked_add(phys_off)
            .ok_or(Kernel::Memory(Memory::InvalidAddress))? as *const u8;
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst[copied..].as_mut_ptr().cast(), chunk);
        }
        copied += chunk;
    }

    Ok(())
}

pub fn copy_to_user_in_table(table_phys: u64, dst_ptr: u64, src: &[u8]) -> Result<()> {
    use core::sync::atomic::{compiler_fence, Ordering};

    if src.is_empty() {
        return Ok(());
    }
    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    // x86 ではユーザーポインターを逆参照せず、特権用の直接マッピングからコピーする。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();

    let len = src.len() as u64;
    let end = dst_ptr
        .checked_add(len.saturating_sub(1))
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    if dst_ptr == 0 || dst_ptr > USER_SPACE_END || end > USER_SPACE_END {
        return Err(Kernel::Memory(Memory::InvalidAddress));
    }

    compiler_fence(Ordering::SeqCst);
    nospec_usercopy_barrier();

    let mut copied = 0usize;
    while copied < src.len() {
        let cur = dst_ptr
            .checked_add(copied as u64)
            .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
        let lookup = || {
            translate_user_addr_in_table(table_phys, cur)
                .ok_or(Kernel::Memory(Memory::PermissionDenied))
        };
        let (mut phys, mut flags) = lookup()?;
        if flags.contains(COPY_ON_WRITE) {
            resolve_copy_on_write(table_phys, cur)?;
            // COW でフレームが変わることがあるため、以前の変換結果は使わない。
            (phys, flags) = lookup()?;
        }
        if !flags.contains(PageTableFlags::WRITABLE) {
            return Err(Kernel::Memory(Memory::PermissionDenied));
        }
        nospec_usercopy_barrier();
        let page_off = (cur & 0xfff) as usize;
        let chunk = core::cmp::min(4096usize.saturating_sub(page_off), src.len() - copied);
        let dst = phys
            .as_u64()
            .checked_add(phys_off)
            .ok_or(Kernel::Memory(Memory::InvalidAddress))? as *mut u8;
        unsafe {
            core::ptr::copy_nonoverlapping(src[copied..].as_ptr(), dst, chunk);
        }
        copied += chunk;
    }

    Ok(())
}

#[inline(never)]
fn is_user_range_accessible_in_table(
    table_phys: u64,
    addr: u64,
    len: u64,
    require_writable: bool,
) -> bool {
    if addr > USER_SPACE_END {
        return false;
    }
    if len == 0 {
        return true;
    }

    let end_inclusive = match addr.checked_add(len.saturating_sub(1)) {
        Some(v) if v <= USER_SPACE_END => v,
        _ => return false,
    };

    let mut page_addr = addr & !0xfffu64;
    let end_page = end_inclusive & !0xfffu64;
    loop {
        let accessible = user_page_flags_in_table(table_phys, page_addr).is_some_and(|flags| {
            flags.contains(PageTableFlags::PRESENT)
                && flags.contains(PageTableFlags::USER_ACCESSIBLE)
                && (!require_writable || flags.contains(PageTableFlags::WRITABLE))
        });
        if !accessible {
            return false;
        }
        if page_addr == end_page {
            return true;
        }
        page_addr = match page_addr.checked_add(4096) {
            Some(v) => v,
            None => return false,
        };
    }
}

/// 指定したページテーブルでユーザー範囲がすべて有効にマップされているか確認する
pub fn is_user_range_mapped_in_table(table_phys: u64, addr: u64, len: u64) -> bool {
    is_user_range_accessible_in_table(table_phys, addr, len, false)
}

/// 配置先に常駐ページが一つでもあれば拒否する。上の全ページのアクセス検査はユーザーバッファ用。
pub(crate) fn is_user_range_occupied_in_table(table_phys: u64, addr: u64, len: u64) -> bool {
    if check_user_mapping_range(table_phys, addr, len).is_err() {
        return true;
    }
    if addr > USER_SPACE_END
        || addr
            .checked_add(len.saturating_sub(1))
            .is_none_or(|end| end > USER_SPACE_END)
    {
        return true;
    }
    if len == 0 {
        return false;
    }
    let start = addr & !4095;
    let end = ((addr + len - 1) & !4095) + 4096;
    // 配置中は PROC のロックで対象のルートを保持する。非常駐のユーザーエントリーも
    // 記憶領域を所有するため、新しいマッピングで上書きしない。
    unsafe { next_user_page_entry(table_phys, start, end) }.map_or(true, |page| page.is_some())
}

pub fn is_user_range_writable_in_table(table_phys: u64, addr: u64, len: u64) -> bool {
    is_user_range_accessible_in_table(table_phys, addr, len, true)
}

/// 初期 CPU 状態は移行先のアドレス空間で検査する。
/// COW のスタックページは最初の書き込み例外の前から論理的に書き込み可能。
pub fn is_user_initial_context_in_table(
    table: u64,
    context: &mnu_abi::ThreadCreateContext,
) -> bool {
    if context.entry == 0
        || context.entry > USER_SPACE_END
        || context.stack_pointer < 16
        || context.stack_pointer > USER_SPACE_END
        || context.flags != 0
        || context.reserved != [0; 3]
    {
        return false;
    }
    let executable = user_page_flags_in_table(table, context.entry & !4095).is_some_and(|flags| {
        flags.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE)
            && !flags.contains(PageTableFlags::NO_EXECUTE)
    });
    let stack = crate::task::memory_range::any_page(context.stack_pointer - 16, 16, |page| {
        !user_page_flags_in_table(table, page).is_some_and(|flags| {
            flags.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE)
                && (flags.contains(PageTableFlags::WRITABLE)
                    || super::cow_access::may_resolve(flags.bits()))
        })
    })
    .is_some_and(|invalid| !invalid);
    executable
        && stack
        && (context.thread_local_base == 0
            || is_user_range_mapped_in_table(table, context.thread_local_base, 8))
}

/// 指定した仮想アドレス範囲にセグメントをマップしてコピーする
///
/// データはカーネルの恒等マッピング（phys = virt）経由で物理フレームに直接書き込む。
///
/// ## 引数
/// - `vaddr`: セグメントの開始仮想アドレス
/// - `filesz`: セグメントのファイルサイズ（ELFヘッダのp_filesz）
/// - `memsz`: セグメントのメモリサイズ（ELFヘッダのp_memsz）
/// - `src`: セグメントのデータが格納されたバッファ
/// - `writable`: セグメントをRWXのどれでマップするか
/// - `executable`: セグメントをRWXのどれでマップするか
///
/// ## 戻り値
/// 成功した場合は `Ok(())`、失敗した場合はエラー
pub fn map_and_copy_segment(
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    src: &[u8],
    writable: bool,
    executable: bool,
) -> Result<()> {
    use crate::mem::frame;
    use crate::result::{Kernel, Memory};

    if writable && executable {
        return Err(Kernel::Memory(Memory::PermissionDenied));
    }
    physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    if memsz == 0 {
        return if filesz == 0 {
            Ok(())
        } else {
            Err(Kernel::InvalidParam)
        };
    }
    if memsz < filesz || (filesz as usize) > src.len() {
        return Err(Kernel::InvalidParam);
    }
    let file_end = vaddr
        .checked_add(filesz)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let mem_end = vaddr
        .checked_add(memsz)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let start = vaddr & !0xfffu64;
    let end = mem_end
        .checked_add(0xfff)
        .map(|v| v & !0xfffu64)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;

    let temporary_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
    let mut mapped_end = start;
    let mut page_addr = start;
    while page_addr < end {
        let page = Page::containing_address(VirtAddr::new(page_addr));
        if translate_addr(VirtAddr::new(page_addr)).is_some() {
            let _ = release_kernel_range(start, mapped_end - start);
            return Err(Kernel::Memory(Memory::AlreadyMapped));
        }

        let frame = match frame::allocate_zeroed_frame() {
            Ok(frame) => frame,
            Err(error) => {
                let _ = release_kernel_range(start, mapped_end - start);
                return Err(error);
            }
        };

        crate::debug!(
            "about to map page {:#x} -> frame {:#x}, flags={:?}, writable={}",
            page_addr,
            frame.start_address().as_u64(),
            temporary_flags,
            writable
        );
        if let Err(error) = map_page(page, frame, temporary_flags) {
            let _ = frame::deallocate_frame(frame);
            let _ = release_kernel_range(start, mapped_end - start);
            return Err(error);
        }
        mapped_end = page_addr + 4096;
        let phys_frame_addr = frame.start_address().as_u64();
        crate::debug!(
            "mapped page {:#x} -> phys {:#x}",
            page_addr,
            phys_frame_addr
        );

        let page_start = page_addr;
        let page_end = page_addr + 4096;
        let copy_start = core::cmp::max(page_start, vaddr);
        let copy_end = core::cmp::min(page_end, file_end);
        if copy_start < copy_end {
            let src_off = (copy_start - vaddr) as usize;
            let len = (copy_end - copy_start) as usize;
            let offset_into_page = copy_start - page_start;
            let dst_virt_addr = page_start + offset_into_page;
            let dst_virt = dst_virt_addr as *mut u8;
            crate::debug!(
                "copying {} bytes to virt {:#x} (phys {:#x})",
                len,
                dst_virt_addr,
                phys_frame_addr + offset_into_page
            );
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr().add(src_off), dst_virt, len);
            }
        }
        page_addr += 4096;
    }

    if let Err(error) = protect_current_range(start, end - start, true, writable, executable) {
        let _ = release_kernel_range(start, mapped_end - start);
        return Err(error);
    }
    Ok(())
}

pub use arch64::PhysAddr;

fn allocate_zeroed_page_table() -> Result<PhysFrame<Size4KiB>> {
    frame::allocate_zeroed_frame()
}

struct IncompleteUserPageTable(Option<u64>);

impl Drop for IncompleteUserPageTable {
    fn drop(&mut self) {
        if let Some(table_phys) = self.0.take() {
            let _ = destroy_user_page_table(table_phys);
        }
    }
}

/// プロセス専用のルートを作成する。x86 では KPTI に必要な最小範囲を設置し、
/// ARM ではカーネルの TTBR1 を維持して専用の TTBR0 を作る。
/// 途中で失敗した場合はルートのガードが未公開の全フレームを回収する。
pub fn create_user_page_table() -> Result<u64> {
    let _phys_off = match physical_memory_offset() {
        Some(offset) => offset,
        None => {
            crate::kernel::early_serial("paging: physical offset missing\n");
            return Err(Kernel::Memory(Memory::NotMapped));
        }
    };

    // 新しいL4フレームを確保してゼロ初期化
    let new_l4_frame = allocate_zeroed_page_table()?;
    let new_l4_phys = new_l4_frame.start_address().as_u64();
    let mut incomplete_table = IncompleteUserPageTable(Some(new_l4_phys));

    // x86 の KPTI では各ルートに特権モードへの移行用マッピングが必要。
    // AArch64 の特権コード、スタック、ベクターは TTBR1 側にあり、
    // 空の TTBR0 にプロセス所有のユーザーマッピングだけを追加する。
    #[cfg(target_arch = "x86_64")]
    x86_64::initialize_user_root(new_l4_phys, _phys_off)?;

    super::residency_native::register(new_l4_phys)
        .map_err(|_| Kernel::Memory(Memory::OutOfMemory))?;
    incomplete_table.0 = None;
    Ok(new_l4_phys)
}

/// 既存のユーザーアドレス空間をfork用に複製する。
///
/// - カーネル共有マッピングは `create_user_page_table()` により初期化
/// - privateな4KiBページはCopy-on-Writeで共有
/// - shared mappingは書込み属性を保ったまま共有
/// - huge pageは分割しながらコピー
pub fn clone_user_page_table(
    src_table_phys: u64,
    page_policy: impl Fn(u64) -> ForkPagePolicy,
) -> Result<u64> {
    use crate::arch::memory::paging::PageTableFlags as Flags;

    struct DstTableGuard(Option<u64>);
    impl DstTableGuard {
        fn disarm(&mut self) {
            self.0 = None;
        }
    }
    impl Drop for DstTableGuard {
        fn drop(&mut self) {
            if let Some(phys) = self.0 {
                let _ = destroy_user_page_table(phys);
            }
        }
    }

    let started = crate::performance::process_fork_start();
    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    // 複製時は特権側の別名マッピングからフレームを読み書きする。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();

    let dst_table_phys = create_user_page_table()?;
    let mut dst_guard = DstTableGuard(Some(dst_table_phys));

    let src_l4 = unsafe { &*((src_table_phys + phys_off) as *const PageTable) };
    let dst_l4 = unsafe { &mut *((dst_table_phys + phys_off) as *mut PageTable) };

    fn ensure_leaf_table_for_vaddr(
        dst_l4: &mut PageTable,
        vaddr: u64,
        phys_off: u64,
        user_accessible: bool,
    ) -> Result<*mut PageTable> {
        use crate::arch::memory::paging::PageTableFlags as Flags;

        let vaddr = VirtAddr::new(vaddr);
        let l4e = &mut dst_l4[vaddr.p4_index()];
        let l3_phys = if l4e.is_unused() || !l4e.flags().contains(Flags::PRESENT) {
            let new_l3_frame = frame::allocate_zeroed_frame()?;
            let new_l3_phys = new_l3_frame.start_address().as_u64();
            let mut flags = Flags::PRESENT | Flags::WRITABLE;
            if user_accessible {
                flags |= Flags::USER_ACCESSIBLE;
            }
            l4e.set_addr(PhysAddr::new(new_l3_phys), flags);
            new_l3_phys
        } else {
            if user_accessible && !l4e.flags().contains(Flags::USER_ACCESSIBLE) {
                l4e.set_addr(l4e.addr(), l4e.flags() | Flags::USER_ACCESSIBLE);
            }
            l4e.addr().as_u64()
        };

        let l3 = unsafe { &mut *((l3_phys + phys_off) as *mut PageTable) };
        let l3e = &mut l3[vaddr.p3_index()];
        if l3e.is_unused() || !l3e.flags().contains(Flags::PRESENT) {
            let new_l2_frame = frame::allocate_zeroed_frame()?;
            let new_l2_phys = new_l2_frame.start_address().as_u64();
            let mut flags = Flags::PRESENT | Flags::WRITABLE;
            if user_accessible {
                flags |= Flags::USER_ACCESSIBLE;
            }
            l3e.set_addr(PhysAddr::new(new_l2_phys), flags);
        } else if l3e.flags().contains(Flags::HUGE_PAGE) {
            return Err(Kernel::Memory(Memory::InvalidAddress));
        } else if user_accessible && !l3e.flags().contains(Flags::USER_ACCESSIBLE) {
            l3e.set_addr(l3e.addr(), l3e.flags() | Flags::USER_ACCESSIBLE);
        }

        let l2_phys = l3e.addr().as_u64();
        let l2 = unsafe { &mut *((l2_phys + phys_off) as *mut PageTable) };
        let l2e = &mut l2[vaddr.p2_index()];
        if l2e.is_unused() || !l2e.flags().contains(Flags::PRESENT) {
            let new_l1_frame = frame::allocate_zeroed_frame()?;
            let new_l1_phys = new_l1_frame.start_address().as_u64();
            let mut flags = Flags::PRESENT | Flags::WRITABLE;
            if user_accessible {
                flags |= Flags::USER_ACCESSIBLE;
            }
            l2e.set_addr(PhysAddr::new(new_l1_phys), flags);
        } else if l2e.flags().contains(Flags::HUGE_PAGE) {
            let old_flags = l2e.flags();
            let new_l1_frame = frame::allocate_zeroed_frame()?;
            let new_l1_phys = new_l1_frame.start_address().as_u64();
            let mut flags = old_flags;
            flags.remove(Flags::HUGE_PAGE);
            // 分割後は中間エントリーになる。各ページの権限は複製先の末端エントリーが保持する。
            flags.remove(Flags::NO_EXECUTE);
            flags |= Flags::PRESENT | Flags::WRITABLE;
            if user_accessible {
                flags |= Flags::USER_ACCESSIBLE;
            }
            l2e.set_addr(PhysAddr::new(new_l1_phys), flags);
        } else if user_accessible && !l2e.flags().contains(Flags::USER_ACCESSIBLE) {
            l2e.set_addr(l2e.addr(), l2e.flags() | Flags::USER_ACCESSIBLE);
        }

        let l1_phys = l2e.addr().as_u64();
        Ok((l1_phys + phys_off) as *mut PageTable)
    }

    fn copy_page(
        dst_table_phys: u64,
        dst_l4: &mut PageTable,
        vaddr: u64,
        src_phys: u64,
        src_flags: Flags,
        phys_off: u64,
    ) -> Result<()> {
        let user_accessible = src_flags.contains(Flags::USER_ACCESSIBLE);
        let l1_ptr = ensure_leaf_table_for_vaddr(dst_l4, vaddr, phys_off, user_accessible)?;
        let l1 = unsafe { &mut *l1_ptr };
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr));
        let l1e = &mut l1[page.p1_index()];
        let previous_flags = l1e.flags();
        if !l1e.is_unused() && l1e.flags().contains(Flags::PRESENT) {
            return Err(Kernel::Memory(Memory::AlreadyMapped));
        }

        let new_frame = frame::allocate_frame()?;
        let new_phys = new_frame.start_address().as_u64();
        let mut dst_flags = src_flags | RESIDENT_RAM;
        dst_flags.remove(Flags::HUGE_PAGE);
        l1e.set_addr(PhysAddr::new(new_phys), dst_flags);
        record_user_leaf_change(dst_table_phys, previous_flags, dst_flags);

        let src_ptr = (src_phys + phys_off) as *const u8;
        let dst_ptr = (new_phys + phys_off) as *mut u8;
        unsafe {
            core::ptr::copy_nonoverlapping(src_ptr, dst_ptr, 4096);
        }
        Ok(())
    }

    fn share_page(
        dst_table_phys: u64,
        dst_l4: &mut PageTable,
        vaddr: u64,
        src_phys: u64,
        flags: Flags,
        phys_off: u64,
    ) -> Result<()> {
        let l1_ptr = ensure_leaf_table_for_vaddr(dst_l4, vaddr, phys_off, true)?;
        let l1 = unsafe { &mut *l1_ptr };
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr));
        let l1e = &mut l1[page.p1_index()];
        let previous_flags = l1e.flags();
        if !l1e.is_unused() && l1e.flags().contains(Flags::PRESENT) {
            return Err(Kernel::Memory(Memory::AlreadyMapped));
        }

        retain_shared_user_frame(src_phys)?;
        l1e.set_addr(PhysAddr::new(src_phys), flags);
        record_user_leaf_change(dst_table_phys, previous_flags, flags);
        Ok(())
    }

    let mut copied_pages = 0u64;
    let mut shared_pages = 0u64;
    for l4i in 0usize..256 {
        let l4e = &src_l4[l4i];
        if l4e.is_unused() || !l4e.flags().contains(Flags::PRESENT) {
            continue;
        }
        let src_l3 = unsafe { &*((l4e.addr().as_u64() + phys_off) as *const PageTable) };
        for l3i in 0usize..512 {
            let l3e = &src_l3[l3i];
            if l3e.is_unused() || !l3e.flags().contains(Flags::PRESENT) {
                continue;
            }
            if l3e.flags().contains(Flags::HUGE_PAGE) {
                continue;
            }
            let src_l2 = unsafe { &*((l3e.addr().as_u64() + phys_off) as *const PageTable) };
            for l2i in 0usize..512 {
                let l2e = &src_l2[l2i];
                if l2e.is_unused() || !l2e.flags().contains(Flags::PRESENT) {
                    continue;
                }
                let src_flags = l2e.flags();
                if src_flags.contains(Flags::HUGE_PAGE) {
                    if !src_flags.contains(Flags::USER_ACCESSIBLE) {
                        continue;
                    }
                    let vaddr_base =
                        ((l4i as u64) << 39) | ((l3i as u64) << 30) | ((l2i as u64) << 21);
                    let src_phys_base = l2e.addr().as_u64();
                    for sub in 0usize..512 {
                        let vaddr = vaddr_base + ((sub as u64) << 12);
                        #[cfg(target_arch = "x86_64")]
                        if is_preinstalled_user_mapping(vaddr) {
                            continue;
                        }
                        let policy = page_policy(vaddr);
                        if policy == ForkPagePolicy::Exclude {
                            continue;
                        }
                        let copied_flags = if policy == ForkPagePolicy::Shared {
                            src_flags
                        } else {
                            Flags::from_bits_retain(super::cow_access::copy_private(
                                src_flags.bits(),
                                policy.private_write_authorized(src_flags),
                            ))
                        };
                        copy_page(
                            dst_table_phys,
                            dst_l4,
                            vaddr,
                            src_phys_base + ((sub as u64) << 12),
                            copied_flags,
                            phys_off,
                        )?;
                        copied_pages += 1;
                    }
                    continue;
                }
                let src_l1 = unsafe { &mut *((l2e.addr().as_u64() + phys_off) as *mut PageTable) };
                for l1i in 0usize..512 {
                    let pte = &mut src_l1[l1i];
                    if pte.is_unused() {
                        continue;
                    }
                    let src_flags = pte.flags();
                    if !src_flags.contains(Flags::USER_ACCESSIBLE) {
                        continue;
                    }

                    let vaddr = ((l4i as u64) << 39)
                        | ((l3i as u64) << 30)
                        | ((l2i as u64) << 21)
                        | ((l1i as u64) << 12);
                    #[cfg(target_arch = "x86_64")]
                    if is_preinstalled_user_mapping(vaddr) {
                        continue;
                    }
                    let policy = page_policy(vaddr);
                    match policy {
                        ForkPagePolicy::Exclude => continue,
                        ForkPagePolicy::Shared => {
                            share_page(
                                dst_table_phys,
                                dst_l4,
                                vaddr,
                                pte.addr().as_u64(),
                                src_flags,
                                phys_off,
                            )?;
                            shared_pages += 1;
                        }
                        ForkPagePolicy::Private
                        | ForkPagePolicy::PrivateWritable
                        | ForkPagePolicy::PrivateReadOnly => {
                            let shared_flags =
                                Flags::from_bits_retain(super::cow_access::clone_private(
                                    src_flags.bits(),
                                    policy.private_write_authorized(src_flags),
                                ));
                            pte.set_addr(pte.addr(), shared_flags);
                            // フレームを共有する前にキャッシュされた書き込み権限を無効化する。
                            // 複製元はすでに COW なので、複製先の準備に失敗しても無効化が必要。
                            flush_page_if_active(src_table_phys, vaddr);
                            share_page(
                                dst_table_phys,
                                dst_l4,
                                vaddr,
                                pte.addr().as_u64(),
                                shared_flags,
                                phys_off,
                            )?;
                            shared_pages += 1;
                        }
                    }
                }
            }
        }
    }

    dst_guard.disarm();
    crate::performance::record_process_fork(started, copied_pages, shared_pages);
    Ok(dst_table_phys)
}

/// ユーザーページテーブル用のL3/L2/L1階層を指定アドレスまで事前作成
///
/// 物理メモリ直接マップ経由でユーザーL4にアクセスし、必要なL3/L2/L1テーブルを作成
fn ensure_user_page_table_hierarchy(l4_virt: u64, vaddr: u64, phys_off: u64) -> Result<()> {
    use crate::arch::memory::paging::PageTableFlags as Flags;

    let l4_index = ((vaddr >> 39) & 0x1ff) as usize;
    let l3_index = ((vaddr >> 30) & 0x1ff) as usize;
    let l2_index = ((vaddr >> 21) & 0x1ff) as usize;

    let l4 = unsafe { &mut *(l4_virt as *mut PageTable) };

    // L3テーブルをチェック/作成
    if l4[l4_index].is_unused() {
        crate::debug!("Creating new L3 table for L4[{}]", l4_index);
        let l3_frame = frame::allocate_zeroed_frame()?;
        let l3_phys = l3_frame.start_address().as_u64();

        // ユーザーL4にL3を記録
        l4[l4_index].set_addr(
            PhysAddr::new(l3_phys),
            Flags::PRESENT | Flags::WRITABLE | Flags::USER_ACCESSIBLE,
        );
    } else {
        let mut flags =
            l4[l4_index].flags() | Flags::PRESENT | Flags::WRITABLE | Flags::USER_ACCESSIBLE;
        flags.remove(Flags::NO_EXECUTE);
        let addr = l4[l4_index].addr();
        l4[l4_index].set_addr(addr, flags);
    }

    // L2テーブルをチェック/作成
    let l3_phys = l4[l4_index].addr().as_u64();
    let l3_virt = l3_phys + phys_off;
    let l3 = unsafe { &mut *(l3_virt as *mut PageTable) };

    if l3[l3_index].flags().contains(Flags::HUGE_PAGE) {
        return Err(Kernel::Memory(Memory::AlreadyMapped));
    }

    if l3[l3_index].is_unused() {
        crate::debug!("Creating new L2 table for L3[{}]", l3_index);
        let l2_frame = frame::allocate_zeroed_frame()?;
        let l2_phys = l2_frame.start_address().as_u64();

        // ユーザーL3にL2を記録
        l3[l3_index].set_addr(
            PhysAddr::new(l2_phys),
            Flags::PRESENT | Flags::WRITABLE | Flags::USER_ACCESSIBLE,
        );
    } else {
        let mut flags =
            l3[l3_index].flags() | Flags::PRESENT | Flags::WRITABLE | Flags::USER_ACCESSIBLE;
        flags.remove(Flags::NO_EXECUTE);
        let addr = l3[l3_index].addr();
        l3[l3_index].set_addr(addr, flags);
    }

    // L1テーブルをチェック/作成（対象 L2 エントリのみ）
    let l2_phys = l3[l3_index].addr().as_u64();
    let l2_virt = l2_phys + phys_off;
    let l2 = unsafe { &mut *(l2_virt as *mut PageTable) };

    let l2_flags = l2[l2_index].flags();
    if l2[l2_index].is_unused() || l2_flags.contains(Flags::HUGE_PAGE) {
        let l1_frame = frame::allocate_zeroed_frame()?;
        let l1_phys = l1_frame.start_address().as_u64();

        // 起動時の恒等マッピングには隣接するカーネルページが含まれうる。
        // 各ページのアドレスと権限を保持して分割する。
        if l2_flags.contains(Flags::HUGE_PAGE) {
            let raw_base = l2[l2_index].addr().as_u64();
            let base = raw_base & !((1 << 21) - 1);
            let mut leaf_flags = l2_flags;
            leaf_flags.remove(Flags::HUGE_PAGE);
            if raw_base & (1 << 12) != 0 {
                // 巨大ページの PAT はビット 12、4 KiB ページではビット 7 に置く。
                leaf_flags.insert(Flags::HUGE_PAGE);
            }
            let leaves = unsafe { &mut *((l1_phys + phys_off) as *mut PageTable) };
            for index in 0..512 {
                leaves[index].set_addr(PhysAddr::new(base + index as u64 * 4096), leaf_flags);
            }
        }

        l2[l2_index].set_addr(
            PhysAddr::new(l1_phys),
            Flags::PRESENT | Flags::WRITABLE | Flags::USER_ACCESSIBLE,
        );
    } else {
        let mut flags =
            l2[l2_index].flags() | Flags::PRESENT | Flags::WRITABLE | Flags::USER_ACCESSIBLE;
        flags.remove(Flags::NO_EXECUTE);
        let addr = l2[l2_index].addr();
        l2[l2_index].set_addr(addr, flags);
    }

    Ok(())
}

/// 指定したページテーブル（物理アドレス）にセグメントをマップしてコピーする
///
/// ページテーブルとデータは物理メモリ直接マップ経由で操作する。
/// 呼び出し側は対象アドレス空間の変更を直列化する必要がある。
///
/// ## 引数
/// - `table_phys`: マップ先のページテーブルの物理アドレス
/// - `vaddr`: セグメントの開始仮想アドレス
/// - `filesz`: セグメントのファイルサイズ（ELFヘッダのp_filesz）
/// - `memsz`: セグメントのメモリサイズ（ELFヘッダのp_memsz）
/// - `src`: セグメントのデータが格納されたバッファ
/// - `writable`: セグメントをRWXのどれでマップするか
/// - `executable`: セグメントをRWXのどれでマップするか
///
/// ## 戻り値
/// 成功した場合は `Ok(())`、失敗した場合はエラー
/// # 安全性
/// 編集中はルートを保持し、他の書き込みを排除する。
/// 起動処理やページテーブル内部以外からは TableEdit の利用を推奨する。
pub(crate) unsafe fn map_and_copy_segment_to(
    table_phys: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    src: &[u8],
    writable: bool,
    executable: bool,
    code_domain: Option<(&[u8; 32], bool)>,
) -> Result<()> {
    use crate::arch::memory::paging::PageTableFlags as Flags;
    use crate::result::{Kernel, Memory};

    if writable && executable {
        return Err(Kernel::Memory(Memory::PermissionDenied));
    }

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    // カーネルのコピー元と直接マッピング上の宛先は両方とも特権アドレス。
    // x86 では処理中も SMAP と SMEP を有効に保つ。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    if memsz == 0 {
        return if filesz == 0 {
            Ok(())
        } else {
            Err(Kernel::InvalidParam)
        };
    }
    if memsz < filesz || (filesz as usize) > src.len() {
        return Err(Kernel::InvalidParam);
    }
    let file_end = vaddr
        .checked_add(filesz)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let mem_end = vaddr
        .checked_add(memsz)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;

    check_user_mapping_range(table_phys, vaddr, memsz)?;

    // 一時的なカーネル仮想アドレスを共用すると CPU 間やアドレス空間間で競合する。
    // 恒久的な直接マッピングで L4 を参照し、共有マッピングの変更や他 CPU の変換の無効化を避ける。
    let l4_virt = table_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;

    // 末端テーブルごとに一度だけ階層をたどる。保護設定と同様にルートの変更前にゼロページを拒否する。
    if vaddr < 4096 {
        return Err(Kernel::Memory(Memory::InvalidAddress));
    }

    let mut final_flags = Flags::PRESENT | Flags::USER_ACCESSIBLE | RESIDENT_RAM;
    if writable {
        final_flags |= Flags::WRITABLE;
    }
    if executable {
        // 実行可能な区間は命令の取得を許可する。
    } else {
        // 実行不可の区間には NO_EXECUTE を設定する。
        final_flags |= Flags::NO_EXECUTE;
    }

    let start = vaddr & !0xfffu64;
    let end = mem_end
        .checked_add(0xfff)
        .map(|v| v & !0xfffu64)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;

    let active = arch64::is_root_active(table_phys);
    let code_domain = code_domain.filter(|_| !writable && !active);
    let mut needs_protection_pass = !cfg!(target_arch = "x86_64") || active;
    let mut page_addr = start;
    while page_addr < end {
        let l4_index = ((page_addr >> 39) & 0x1ff) as usize;
        let l3_index = ((page_addr >> 30) & 0x1ff) as usize;
        let l2_index = ((page_addr >> 21) & 0x1ff) as usize;
        let l1_index = ((page_addr >> 12) & 0x1ff) as usize;

        if page_addr == start || l1_index == 0 {
            ensure_user_page_table_hierarchy(l4_virt, page_addr, phys_off)?;
        }

        // 直接ページテーブルにエントリを作成

        crate::debug!(
            "Mapping page {:#x} (L4[{}]->L3[{}]->L2[{}]->L1[{}])",
            page_addr,
            l4_index,
            l3_index,
            l2_index,
            l1_index
        );

        let l4 = unsafe { &mut *(l4_virt as *mut PageTable) };
        let l3_phys = l4[l4_index].addr().as_u64();
        if l3_phys == 0 {
            crate::error!("L3 not allocated at L4[{}]", l4_index);
            return Err(Kernel::Memory(Memory::InvalidAddress));
        }

        let l3 = unsafe { &mut *((l3_phys + phys_off) as *mut PageTable) };
        let l2_phys = l3[l3_index].addr().as_u64();
        if l2_phys == 0 {
            crate::error!("L2 not allocated at L3[{}]", l3_index);
            return Err(Kernel::Memory(Memory::InvalidAddress));
        }

        let l2 = unsafe { &mut *((l2_phys + phys_off) as *mut PageTable) };
        let l1_phys = l2[l2_index].addr().as_u64();
        if l1_phys == 0 {
            crate::error!("L1 not allocated at L2[{}]", l2_index);
            return Err(Kernel::Memory(Memory::InvalidAddress));
        }

        let l1 = unsafe { &mut *((l1_phys + phys_off) as *mut PageTable) };

        let previous_flags = l1[l1_index].flags();
        let existing = !l1[l1_index].is_unused() && previous_flags.contains(Flags::USER_ACCESSIBLE);
        // 新規ページの全体がファイル由来の場合だけ共有できる。
        // 複製後も各末端エントリーは読み取り専用とし、別途許可された書き込みには先に COW を適用する。
        let full_page = page_addr >= vaddr && page_addr + 4096 <= file_end;
        if !active && full_page && !existing {
            let src_off = (page_addr - vaddr) as usize;
            // 呼び出し元は非アクティブなテーブルを排他している。
            // 連続処理の範囲は許可されたセグメントのファイル部分に限る。
            let installed = unsafe {
                segment::install(
                    l1,
                    l1_index,
                    &src[src_off..filesz as usize],
                    phys_off,
                    final_flags,
                    code_domain,
                )?
            };
            // 新規ページは COW を含めて常駐状態がすべて等しい。
            super::residency_native::transition_run(table_phys, 0, final_flags.bits(), installed as u64);
            page_addr += installed as u64 * 4096;
            continue;
        }
        let phys_frame_addr = if existing {
            // LOAD セグメントは境界ページを共有できる。新しい区間外のバイトを保ち、
            // 書き込み権限と実行権限の重複をすべて拒否する。
            if previous_flags.contains(COPY_ON_WRITE)
                || (!previous_flags.contains(Flags::NO_EXECUTE) && writable)
                || (previous_flags.contains(Flags::WRITABLE) && executable)
            {
                return Err(Kernel::Memory(Memory::PermissionDenied));
            }
            needs_protection_pass = true;
            l1[l1_index].addr().as_u64()
        } else if full_page {
            // エントリーの公開前に、以下のコピーで全バイトを上書きする。
            frame::allocate_frame()?.start_address().as_u64()
        } else {
            frame::allocate_zeroed_frame()?.start_address().as_u64()
        };

        // ELFデータを物理フレームに直接書き込む
        let page_start = page_addr;
        let page_end = page_addr + 4096;
        let copy_start = core::cmp::max(page_start, vaddr);
        let copy_end = core::cmp::min(page_end, file_end);
        if copy_start < copy_end {
            let src_off = (copy_start - vaddr) as usize;
            let dst_off = (copy_start - page_start) as usize;
            let len = (copy_end - copy_start) as usize;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr().add(src_off),
                    (phys_frame_addr + phys_off + dst_off as u64) as *mut u8,
                    len,
                );
            }
        }

        l1[l1_index].set_addr(PhysAddr::new(phys_frame_addr), final_flags);
        record_user_leaf_change(table_phys, previous_flags, final_flags);
        page_addr += 4096;
    }

    // 非アクティブな x86 ルートの新規ページはすでに最終権限を持つ。
    // 使用中のルートや既存のユーザーページを共有する区間では、
    // 各アーキテクチャ固有の更新とキャッシュの無効化を行う。
    if needs_protection_pass {
        protect_user_range_in_table(table_phys, start, end - start, true, writable, executable)?;
    }

    Ok(())
}
///
/// 既存のマッピングの WRITABLE と NO_EXECUTE を更新する。書き込みと実行の同時許可は拒否する。
pub fn protect_user_range_in_table(
    table_phys: u64,
    addr: u64,
    len: u64,
    present: bool,
    writable: bool,
    executable: bool,
) -> Result<()> {
    use crate::arch::memory::paging::PageTableFlags as Flags;
    use crate::result::{Kernel, Memory};

    if present && writable && executable {
        return Err(Kernel::Memory(Memory::PermissionDenied));
    }
    if len == 0 {
        return Ok(());
    }
    if addr == 0 || addr > USER_SPACE_END {
        return Err(Kernel::Memory(Memory::InvalidAddress));
    }
    let end_inclusive = addr
        .checked_add(len.saturating_sub(1))
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    if end_inclusive > USER_SPACE_END {
        return Err(Kernel::Memory(Memory::InvalidAddress));
    }

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    let start = addr & !0xfffu64;
    let end = end_inclusive
        .checked_add(0x1000)
        .map(|v| v & !0xfffu64)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let l4 = unsafe { &mut *((table_phys + phys_off) as *mut PageTable) };
    let mut pt = unsafe { OffsetPageTable::new(l4, VirtAddr::new(phys_off)) };
    let table_active = arch64::is_root_active(table_phys);

    let mut page_addr = start;
    while page_addr < end {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(page_addr));
        let existing_flags = user_page_flags_in_table(table_phys, page_addr)
            .ok_or(Kernel::Memory(Memory::NotMapped))?;
        if !existing_flags.contains(Flags::PRESENT)
            || !existing_flags.contains(Flags::USER_ACCESSIBLE)
        {
            return Err(Kernel::Memory(Memory::NotMapped));
        }

        let mut new_flags = existing_flags;
        new_flags.remove(Flags::PRESENT | Flags::WRITABLE | Flags::NO_EXECUTE);
        if present {
            new_flags |= Flags::PRESENT | Flags::USER_ACCESSIBLE;
            if writable && existing_flags.contains(COPY_ON_WRITE) {
                return Err(Kernel::Memory(Memory::PermissionDenied));
            }
            if writable {
                new_flags |= Flags::WRITABLE;
            }
            if !executable {
                new_flags |= Flags::NO_EXECUTE;
            }
        } else {
            new_flags |= Flags::USER_ACCESSIBLE | Flags::NO_EXECUTE;
        }

        let flush = unsafe {
            pt.update_flags(page, new_flags)
                .map_err(|_| Kernel::Memory(Memory::InvalidAddress))?
        };
        if table_active {
            flush.flush();
        } else {
            flush.ignore();
        }
        page_addr = page_addr
            .checked_add(4096)
            .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    }

    Ok(())
}

/// 指定したページテーブルで、既存マッピングの WRITABLE / NO_EXECUTE を更新する。
/// カーネル用の範囲も扱えるが、W+X は拒否する。
pub fn protect_range_in_table(
    table_phys: u64,
    addr: u64,
    len: u64,
    present: bool,
    writable: bool,
    executable: bool,
) -> Result<()> {
    use crate::arch::memory::paging::PageTableFlags as Flags;
    use crate::result::{Kernel, Memory};

    if present && writable && executable {
        return Err(Kernel::Memory(Memory::PermissionDenied));
    }
    if len == 0 {
        return Ok(());
    }

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    let start = addr & !0xfffu64;
    let end = addr
        .checked_add(len.saturating_sub(1))
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?
        .checked_add(0x1000)
        .map(|v| v & !0xfffu64)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;

    let l4 = unsafe { &mut *((table_phys + phys_off) as *mut PageTable) };
    let mut pt = unsafe { OffsetPageTable::new(l4, VirtAddr::new(phys_off)) };
    let table_active = arch64::is_root_active(table_phys);

    let mut page_addr = start;
    while page_addr < end {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(page_addr));
        let (_, existing_flags) = translate_addr_in_table(table_phys, VirtAddr::new(page_addr))
            .ok_or(Kernel::Memory(Memory::NotMapped))?;
        if !existing_flags.contains(Flags::PRESENT) {
            return Err(Kernel::Memory(Memory::NotMapped));
        }

        let mut new_flags = existing_flags;
        new_flags
            .remove(Flags::PRESENT | Flags::WRITABLE | Flags::NO_EXECUTE | Flags::USER_ACCESSIBLE);
        if present {
            new_flags |= Flags::PRESENT;
        }
        if writable && !existing_flags.contains(COPY_ON_WRITE) {
            new_flags |= Flags::WRITABLE;
        }
        if !executable {
            new_flags |= Flags::NO_EXECUTE;
        }
        if existing_flags.contains(Flags::USER_ACCESSIBLE) {
            new_flags |= Flags::USER_ACCESSIBLE;
        }

        let flush = unsafe {
            pt.update_flags(page, new_flags)
                .map_err(|_| Kernel::Memory(Memory::InvalidAddress))?
        };
        if table_active {
            flush.flush();
        } else {
            flush.ignore();
        }

        page_addr += 4096;
    }

    Ok(())
}

/// 現在のカーネルページテーブル上で、既存マッピングの属性を更新する。
pub fn protect_current_range(
    addr: u64,
    len: u64,
    present: bool,
    writable: bool,
    executable: bool,
) -> Result<()> {
    let root = arch64::active_kernel_root();
    protect_range_in_table(
        root.start_address().as_u64(),
        addr,
        len,
        present,
        writable,
        executable,
    )
}

/// 指定したページテーブルでユーザー範囲をアンマップし、対応フレームを解放する
pub fn unmap_range_in_table(table_phys: u64, addr: u64, length: u64) -> Result<()> {
    if length == 0 {
        return Ok(());
    }
    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    let end_raw = addr
        .checked_add(length)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let start = addr & !0xfffu64;
    let end = end_raw
        .checked_add(0xfff)
        .map(|v| v & !0xfffu64)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;

    let l4 = unsafe { &mut *((table_phys + phys_off) as *mut PageTable) };
    let mut pt = unsafe { OffsetPageTable::new(l4, VirtAddr::new(phys_off)) };

    let mut page_addr = start;
    while page_addr < end {
        if !page_is_user_mapped_in_table(table_phys, page_addr) {
            page_addr += 4096;
            continue;
        }
        let previous_flags =
            user_page_flags_in_table(table_phys, page_addr).unwrap_or_else(PageTableFlags::empty);
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(page_addr));
        if let Ok((frame, flush)) = pt.unmap(page) {
            record_user_leaf_change(table_phys, previous_flags, PageTableFlags::empty());
            flush.ignore();
            release_user_frame(frame.start_address().as_u64());
        }
        page_addr += 4096;
    }
    Ok(())
}

/// アンマップするが、フレームの解放は行わない（フレーム所有権を移すときに使用）
pub fn unmap_range_in_table_preserve_frames(table_phys: u64, addr: u64, length: u64) -> Result<()> {
    if length == 0 {
        return Ok(());
    }
    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    let end_raw = addr
        .checked_add(length)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let start = addr & !0xfffu64;
    let end = end_raw
        .checked_add(0xfff)
        .map(|v| v & !0xfffu64)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;

    let l4 = unsafe { &mut *((table_phys + phys_off) as *mut PageTable) };
    let mut pt = unsafe { OffsetPageTable::new(l4, VirtAddr::new(phys_off)) };

    let mut page_addr = start;
    while page_addr < end {
        if !page_is_user_mapped_in_table(table_phys, page_addr) {
            page_addr += 4096;
            continue;
        }
        let previous_flags =
            user_page_flags_in_table(table_phys, page_addr).unwrap_or_else(PageTableFlags::empty);
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(page_addr));
        if let Ok((_, flush)) = pt.unmap(page) {
            // 所有権を移譲したため物理フレームは解放しない。
            record_user_leaf_change(table_phys, previous_flags, PageTableFlags::empty());
            flush.ignore();
        }
        page_addr += 4096;
    }
    Ok(())
}

fn deallocate_4k_frame_by_phys(frame_phys: u64) {
    let frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(frame_phys));
    let _ = frame::deallocate_frame(frame);
}

#[derive(Clone, Copy)]
pub enum MappingCache {
    /// 共有 RAM。ユーザールートが常駐 RAM への参照を保持する。
    WriteBack,
    /// 借用したデバイス領域。プロセスの常駐 RAM には含めない。
    Uncached,
}

impl MappingCache {
    fn flags(self) -> PageTableFlags {
        match self {
            Self::WriteBack => PageTableFlags::empty(),
            Self::Uncached => PageTableFlags::WRITE_THROUGH | PageTableFlags::NO_CACHE,
        }
    }
}

/// 物理アドレス範囲をユーザープロセスのページテーブルにマップする
///
/// フレームバッファなどの MMIO 領域をユーザー空間へ公開するために使用する。
/// 新規フレームは割り当てず、指定された物理アドレスのページをそのままマップする。
///
/// ## 引数
/// * `table_phys` - ユーザープロセスの L4 ページテーブルの物理アドレス
/// * `virt_addr`  - マップ先の仮想アドレス (4KiB アライン済み)
/// * `phys_addr`  - マップ元の物理アドレス (4KiB アライン済み)
/// * `size`       - マップするサイズ (バイト単位)
pub fn map_physical_range_to_user(
    table_phys: u64,
    virt_addr: u64,
    phys_addr: u64,
    size: u64,
    cache: MappingCache,
) -> Result<()> {
    use crate::arch::memory::paging::PageTableFlags as Flags;
    use crate::result::{Kernel, Memory};

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    if size == 0 {
        return Ok(());
    }

    check_user_mapping_range(table_phys, virt_addr, size)?;

    let l4 = unsafe { &mut *((table_phys + phys_off) as *mut PageTable) };
    let mut pt = unsafe { OffsetPageTable::new(l4, VirtAddr::new(phys_off)) };

    // MMIO はキャッシュ禁止。共有 RAM は別名マッピングと同じ書き戻し方式にする。
    let flags = Flags::PRESENT
        | Flags::WRITABLE
        | Flags::USER_ACCESSIBLE
        | Flags::NO_EXECUTE
        | cache.flags()
        | match cache {
            MappingCache::WriteBack => RESIDENT_RAM,
            MappingCache::Uncached => Flags::empty(),
        };

    let virt_start = virt_addr & !0xfffu64;
    let phys_start = phys_addr & !0xfffu64;
    let total_pages = size.checked_add(0xfff).map(|v| v >> 12).unwrap_or(0);

    for i in 0..total_pages {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt_start + i * 4096));
        let frame = PhysFrame::containing_address(PhysAddr::new(phys_start + i * 4096));

        let previous_flags =
            with_user_leaf_entry_mut(table_phys, virt_start + i * 4096, |entry| entry.flags())
                .unwrap_or_else(Flags::empty);
        let map_result = unsafe {
            let mut alloc_lock = frame::lock_allocator();
            let alloc_ref = alloc_lock
                .as_mut()
                .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
            pt.map_to(page, frame, flags, alloc_ref)
        };

        match map_result {
            Ok(flush) => {
                flush.ignore();
                record_user_leaf_change(table_phys, previous_flags, flags);
            }
            Err(crate::arch::memory::paging::mapper::MapToError::PageAlreadyMapped(_)) => unsafe {
                if let Ok((_, flush)) = pt.unmap(page) {
                    flush.ignore();
                    record_user_leaf_change(table_phys, previous_flags, Flags::empty());
                }
                let mut alloc_lock2 = frame::lock_allocator();
                let alloc_ref2 = alloc_lock2
                    .as_mut()
                    .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
                pt.map_to(page, frame, flags, alloc_ref2)
                    .map_err(|_| Kernel::Memory(Memory::InvalidAddress))?
                    .ignore();
                drop(alloc_lock2);
                record_user_leaf_change(table_phys, Flags::empty(), flags);
            },
            Err(_) => return Err(Kernel::Memory(Memory::InvalidAddress)),
        }
    }

    Ok(())
}

/// キャッシュ所有の RAM フレームをユーザー空間にマッピングし、
/// 新しい所有者としてそのマッピングを記録する。
pub fn map_shared_frame_to_user(
    table_phys: u64,
    virt_addr: u64,
    frame_phys: u64,
    writable: bool,
    executable: bool,
) -> Result<()> {
    use crate::arch::memory::paging::PageTableFlags as Flags;
    use crate::result::{Kernel, Memory};

    if virt_addr & 0xfff != 0 || frame_phys & 0xfff != 0 || writable && executable {
        return Err(Kernel::Memory(Memory::InvalidAddress));
    }
    check_user_mapping_range(table_phys, virt_addr, 4096)?;
    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    let l4 = unsafe { &mut *((table_phys + phys_off) as *mut PageTable) };
    let mut page_table = unsafe { OffsetPageTable::new(l4, VirtAddr::new(phys_off)) };
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt_addr));
    let frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(frame_phys));
    let mut flags = Flags::PRESENT | Flags::USER_ACCESSIBLE | RESIDENT_RAM;
    if writable {
        flags |= Flags::WRITABLE;
    }
    if !executable {
        flags |= Flags::NO_EXECUTE;
    }

    retain_shared_user_frame(frame_phys)?;
    let map_result = {
        let mut allocator_guard = frame::lock_allocator();
        let Some(allocator) = allocator_guard.as_mut() else {
            drop(allocator_guard);
            release_user_frame(frame_phys);
            return Err(Kernel::Memory(Memory::OutOfMemory));
        };
        // アクセス権限は末端で強制する。読み取り専用で共有したページへの書き込み例外で
        // 後から権限を更新できるように、上位エントリーでは書き込みを許可する。
        let parent_flags = Flags::PRESENT | Flags::WRITABLE | Flags::USER_ACCESSIBLE;
        unsafe { page_table.map_to_with_table_flags(page, frame, flags, parent_flags, allocator) }
    };
    match map_result {
        Ok(flush) => {
            record_user_leaf_change(table_phys, Flags::empty(), flags);
            flush.ignore();
            flush_page_if_active(table_phys, virt_addr);
            Ok(())
        }
        Err(_) => {
            release_user_frame(frame_phys);
            Err(Kernel::Memory(Memory::InvalidAddress))
        }
    }
}

/// プロセスのユーザーアドレス空間を指定したルートに切り替える
///
/// ## 引数
/// - `table_phys`: 切り替えるページテーブルの物理アドレス
///
/// ## 安全性
/// - `table_phys`が有効なページテーブルの物理アドレスであることを呼び出し元が保証する必要がある
pub fn switch_page_table(table_phys: u64) {
    if table_phys == 0 || (table_phys & 0xfff) != 0 {
        crate::warn!(
            "Refusing to switch to invalid page table address: {:#x}",
            table_phys
        );
        return;
    }
    unsafe {
        let frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(table_phys));
        arch64::activate_user_root(frame);
    }
}

/// 指定したページテーブル上で仮想アドレスを物理アドレスへ変換する（簡易版）
///
/// # 引数
/// * `table_phys` - ページテーブルの物理アドレス
/// * `virt_addr` - 変換する仮想アドレス
///
/// # 戻り値
/// 成功時: 物理アドレス
/// エラー時: None
pub fn virt_to_phys_in_table(table_phys: u64, virt_addr: u64) -> Option<u64> {
    translate_addr_in_table(table_phys, VirtAddr::new(virt_addr)).map(|(p, _)| p.as_u64())
}

/// 指定したページテーブルに物理ページをマップする
///
/// # 引数
/// * `table_phys` - ページテーブルの物理アドレス
/// * `virt_addr` - マップ先の仮想アドレス（ページアラインド済み）
/// * `phys_addr` - 物理ページアドレス（ページアラインド済み）
/// * `writable` - 書き込み可能フラグ
/// * `user_accessible` - ユーザーアクセス可能フラグ
///
/// # 戻り値
/// 成功時: Ok(())
/// エラー時: Err(Kernel::Memory(Memory::*)
/// # 安全性
/// 呼び出し中はルートを保持し、階層への他の書き込みを排除する。
pub(crate) unsafe fn map_page_in_table(
    table_phys: u64,
    virt_addr: u64,
    phys_addr: u64,
    writable: bool,
    user_accessible: bool,
) -> Result<()> {
    if (table_phys & 0xfff) != 0 {
        return Err(Kernel::Memory(Memory::AlignmentError));
    }
    if (virt_addr & 0xfff) != 0 {
        return Err(Kernel::Memory(Memory::AlignmentError));
    }
    if (phys_addr & 0xfff) != 0 {
        return Err(Kernel::Memory(Memory::AlignmentError));
    }

    if user_accessible {
        check_user_mapping_range(table_phys, virt_addr, 4096)?;
    }

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();

    // ページテーブルエントリを手動で歩いてマップ
    let l4_vaddr = table_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let l4 = unsafe { &mut *(l4_vaddr as *mut PageTable) };

    let vaddr = VirtAddr::new(virt_addr);
    let l4i = vaddr.p4_index();
    let l4e = &mut l4[l4i];

    // L3テーブルの確保またはアクセス
    let l3_phys = if l4e.is_unused() || !l4e.flags().contains(PageTableFlags::PRESENT) {
        let new_l3_frame = frame::allocate_zeroed_frame()?;
        let new_l3 = new_l3_frame.start_address().as_u64();
        let mut flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        if user_accessible {
            flags |= PageTableFlags::USER_ACCESSIBLE;
        }
        l4e.set_addr(PhysAddr::new(new_l3), flags);
        new_l3
    } else {
        if user_accessible && !l4e.flags().contains(PageTableFlags::USER_ACCESSIBLE) {
            l4e.set_addr(l4e.addr(), l4e.flags() | PageTableFlags::USER_ACCESSIBLE);
        }
        l4e.addr().as_u64()
    };

    let l3_vaddr = l3_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let l3 = unsafe { &mut *(l3_vaddr as *mut PageTable) };
    let l3i = vaddr.p3_index();
    let l3e = &mut l3[l3i];

    if !l3e.is_unused()
        && l3e.flags().contains(PageTableFlags::PRESENT)
        && l3e.flags().contains(PageTableFlags::HUGE_PAGE)
    {
        return Err(Kernel::Memory(Memory::AlreadyMapped));
    }

    // L2テーブルの確保またはアクセス
    let l2_phys = if l3e.is_unused() || !l3e.flags().contains(PageTableFlags::PRESENT) {
        let new_l2_frame = frame::allocate_zeroed_frame()?;
        let new_l2 = new_l2_frame.start_address().as_u64();
        let mut flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        if user_accessible {
            flags |= PageTableFlags::USER_ACCESSIBLE;
        }
        l3e.set_addr(PhysAddr::new(new_l2), flags);
        new_l2
    } else {
        if user_accessible && !l3e.flags().contains(PageTableFlags::USER_ACCESSIBLE) {
            l3e.set_addr(l3e.addr(), l3e.flags() | PageTableFlags::USER_ACCESSIBLE);
        }
        l3e.addr().as_u64()
    };

    let l2_vaddr = l2_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let l2 = unsafe { &mut *(l2_vaddr as *mut PageTable) };
    let l2i = vaddr.p2_index();
    let l2e = &mut l2[l2i];

    if !l2e.is_unused()
        && l2e.flags().contains(PageTableFlags::PRESENT)
        && l2e.flags().contains(PageTableFlags::HUGE_PAGE)
    {
        return Err(Kernel::Memory(Memory::AlreadyMapped));
    }

    // L1テーブルの確保またはアクセス
    let l1_phys = if l2e.is_unused() || !l2e.flags().contains(PageTableFlags::PRESENT) {
        let new_l1_frame = frame::allocate_zeroed_frame()?;
        let new_l1 = new_l1_frame.start_address().as_u64();
        let mut flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        if user_accessible {
            flags |= PageTableFlags::USER_ACCESSIBLE;
        }
        l2e.set_addr(PhysAddr::new(new_l1), flags);
        new_l1
    } else {
        if user_accessible && !l2e.flags().contains(PageTableFlags::USER_ACCESSIBLE) {
            l2e.set_addr(l2e.addr(), l2e.flags() | PageTableFlags::USER_ACCESSIBLE);
        }
        l2e.addr().as_u64()
    };

    let l1_vaddr = l1_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let l1 = unsafe { &mut *(l1_vaddr as *mut PageTable) };
    let l1i = vaddr.p1_index();
    let l1e = &mut l1[l1i];

    // 最終マッピング
    let mut flags = PageTableFlags::PRESENT;
    if writable {
        flags |= PageTableFlags::WRITABLE;
    }
    if user_accessible {
        flags |= PageTableFlags::USER_ACCESSIBLE | RESIDENT_RAM;
    } else {
        flags |= KERNEL_MAPPING;
    }
    flags |= PageTableFlags::NO_EXECUTE;
    let previous_flags = l1e.flags();
    l1e.set_addr(PhysAddr::new(phys_addr), flags);
    record_user_leaf_change(table_phys, previous_flags, flags);

    Ok(())
}

/// 指定したページテーブルから仮想ページをアンマップする
///
/// # 引数
/// * `table_phys` - ページテーブルの物理アドレス
/// * `virt_addr` - アンマップする仮想アドレス（ページアラインド済み）
///
/// # 戻り値
/// 成功時: Ok(())
/// エラー時: Err(Kernel::Memory(Memory::*)
pub fn unmap_page_in_table(table_phys: u64, virt_addr: u64) -> Result<()> {
    if (table_phys & 0xfff) != 0 {
        return Err(Kernel::Memory(Memory::AlignmentError));
    }
    if (virt_addr & 0xfff) != 0 {
        return Err(Kernel::Memory(Memory::AlignmentError));
    }

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    let l4_vaddr = table_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let l4 = unsafe { &mut *(l4_vaddr as *mut PageTable) };

    let vaddr = VirtAddr::new(virt_addr);
    let l4i = vaddr.p4_index();
    let l4e = &mut l4[l4i];

    if l4e.is_unused() || !l4e.flags().contains(PageTableFlags::PRESENT) {
        return Ok(()); // すでにアンマップ済み
    }

    let l3_phys = l4e.addr().as_u64();
    let l3_vaddr = l3_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let l3 = unsafe { &mut *(l3_vaddr as *mut PageTable) };
    let l3i = vaddr.p3_index();
    let l3e = &mut l3[l3i];

    if l3e.is_unused() || !l3e.flags().contains(PageTableFlags::PRESENT) {
        return Ok(());
    }

    let l2_phys = l3e.addr().as_u64();
    let l2_vaddr = l2_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let l2 = unsafe { &mut *(l2_vaddr as *mut PageTable) };
    let l2i = vaddr.p2_index();
    let l2e = &mut l2[l2i];

    if l2e.is_unused() || !l2e.flags().contains(PageTableFlags::PRESENT) {
        return Ok(());
    }

    let l1_phys = l2e.addr().as_u64();
    let l1_vaddr = l1_phys
        .checked_add(phys_off)
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let l1 = unsafe { &mut *(l1_vaddr as *mut PageTable) };
    let l1i = vaddr.p1_index();
    let l1e = &mut l1[l1i];

    // エントリをクリア
    let previous_flags = l1e.flags();
    l1e.set_unused();
    record_user_leaf_change(table_phys, previous_flags, PageTableFlags::empty());

    flush_page_if_active(table_phys, virt_addr);

    Ok(())
}

/// 指定した4KiBページが期待する物理フレームを指す場合だけアンマップする。
///
/// スタック専用の上位アドレスで使い、空になった中間テーブルも回収する。
/// 共有ページテーブル階層には使用しない。
pub fn unmap_private_page_in_table(
    table_phys: u64,
    virt_addr: u64,
    expected_phys: u64,
) -> Result<bool> {
    if (table_phys | virt_addr | expected_phys) & 0xfff != 0 {
        return Err(Kernel::Memory(Memory::AlignmentError));
    }

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    let table_at = |phys: u64| -> Result<&mut PageTable> {
        let virt = phys
            .checked_add(phys_off)
            .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
        Ok(unsafe { &mut *(virt as *mut PageTable) })
    };
    let table_is_empty = |table: &PageTable| table.iter().all(|entry| entry.is_unused());

    let l4 = table_at(table_phys)?;
    let vaddr = VirtAddr::new(virt_addr);
    let l4e = &mut l4[vaddr.p4_index()];
    if l4e.is_unused() || !l4e.flags().contains(PageTableFlags::PRESENT) {
        return Ok(false);
    }
    let l3_phys = l4e.addr().as_u64();
    let l3 = table_at(l3_phys)?;
    let l3e = &mut l3[vaddr.p3_index()];
    if l3e.is_unused()
        || !l3e.flags().contains(PageTableFlags::PRESENT)
        || l3e.flags().contains(PageTableFlags::HUGE_PAGE)
    {
        return Ok(false);
    }
    let l2_phys = l3e.addr().as_u64();
    let l2 = table_at(l2_phys)?;
    let l2e = &mut l2[vaddr.p2_index()];
    if l2e.is_unused()
        || !l2e.flags().contains(PageTableFlags::PRESENT)
        || l2e.flags().contains(PageTableFlags::HUGE_PAGE)
    {
        return Ok(false);
    }
    let l1_phys = l2e.addr().as_u64();
    let l1 = table_at(l1_phys)?;
    let l1e = &mut l1[vaddr.p1_index()];
    if l1e.is_unused()
        || !l1e.flags().contains(PageTableFlags::PRESENT)
        || l1e.addr().as_u64() != expected_phys
    {
        return Ok(false);
    }

    let previous_flags = l1e.flags();
    l1e.set_unused();
    record_user_leaf_change(table_phys, previous_flags, PageTableFlags::empty());
    flush_page_if_active(table_phys, virt_addr);

    if table_is_empty(l1) {
        l2e.set_unused();
        deallocate_4k_frame_by_phys(l1_phys);
        if table_is_empty(l2) {
            l3e.set_unused();
            deallocate_4k_frame_by_phys(l2_phys);
            if table_is_empty(l3) {
                l4e.set_unused();
                deallocate_4k_frame_by_phys(l3_phys);
            }
        }
    }
    Ok(true)
}

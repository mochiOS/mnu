//! ユーザー空間のページテーブルを末端から順に解放する。

#[cfg(target_arch = "x86_64")]
use super::is_preinstalled_user_mapping;
use super::{
    deallocate_4k_frame_by_phys, physical_memory_offset, release_user_frame, PageTable,
    PageTableEntry, PageTableFlags,
};
use crate::mem::{residency_native, root_lifetime};
use crate::result::{Kernel, Memory, Result};

/// 所有者が手放したユーザーページテーブルを、最後のpinの解放後に破棄する。
pub fn destroy_user_page_table(table_phys: u64) -> Result<()> {
    destroy_user_page_table_inner(table_phys, true)
}

/// 最後のピンを外す際も安全性を検査し、破棄の再登録だけを省く。
pub(crate) fn destroy_user_page_table_unpinned(table_phys: u64) -> Result<()> {
    destroy_user_page_table_inner(table_phys, false)
}

fn destroy_user_page_table_inner(table_phys: u64, may_defer: bool) -> Result<()> {
    if table_phys == 0 || (table_phys & 0xfff) != 0 {
        return Err(Kernel::InvalidParam);
    }
    if crate::task::kernel_stack_table_in_use(table_phys) {
        return Err(Kernel::Memory(Memory::PermissionDenied));
    }

    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    if may_defer && root_lifetime::retire(table_phys) {
        return Ok(());
    }

    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    let l4 = unsafe { &mut *((table_phys + phys_off) as *mut PageTable) };

    // L4 の上半分はカーネルで共有する。
    for i in 0..256 {
        destroy_branch(
            &mut l4[i],
            phys_off,
            (i as u64) << 39,
            destroy_user_l3_table,
        );
    }

    residency_native::retire(table_phys);
    deallocate_4k_frame_by_phys(table_phys);
    Ok(())
}

fn is_user_entry(entry: &PageTableEntry) -> bool {
    !entry.is_unused()
        && entry
            .flags()
            .contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE)
}

fn destroy_branch(
    entry: &mut PageTableEntry,
    phys_off: u64,
    base: u64,
    destroy_child: impl FnOnce(u64, u64, u64),
) {
    if !is_user_entry(entry) {
        return;
    }

    // 巨大ページは下位テーブルを持たないので、エントリーだけを外す。
    if !entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        destroy_child(entry.addr().as_u64(), phys_off, base);
    }

    entry.set_unused();
}

fn destroy_user_l3_table(phys: u64, phys_off: u64, base: u64) {
    let table = unsafe { &mut *((phys + phys_off) as *mut PageTable) };

    for i in 0..512 {
        destroy_branch(
            &mut table[i],
            phys_off,
            base + ((i as u64) << 30),
            destroy_user_l2_table,
        );
    }

    deallocate_4k_frame_by_phys(phys);
}

fn destroy_user_l2_table(phys: u64, phys_off: u64, base: u64) {
    let table = unsafe { &mut *((phys + phys_off) as *mut PageTable) };

    for i in 0..512 {
        destroy_branch(
            &mut table[i],
            phys_off,
            base + ((i as u64) << 21),
            destroy_user_l1_table,
        );
    }

    deallocate_4k_frame_by_phys(phys);
}

fn destroy_user_l1_table(phys: u64, phys_off: u64, base: u64) {
    let table = unsafe { &mut *((phys + phys_off) as *mut PageTable) };

    for i in 0..512 {
        destroy_leaf(&mut table[i], base + (i as u64) * 4096);
    }

    deallocate_4k_frame_by_phys(phys);
}

fn destroy_leaf(entry: &mut PageTableEntry, vaddr: u64) {
    if !is_user_entry(entry) {
        return;
    }

    #[cfg(target_arch = "x86_64")]
    if is_preinstalled_user_mapping(vaddr) {
        entry.set_unused();
        return;
    }

    release_user_frame(entry.addr().as_u64());
    entry.set_unused();
}

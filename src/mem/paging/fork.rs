//! 子のアドレス空間を作り、ユーザー領域のページを複製する。

use super::{
    create_user_page_table, destroy_user_page_table, flush_page_if_active, physical_memory_offset,
    record_user_leaf_change, retain_shared_user_frame, ForkPagePolicy, PageTable, PageTableEntry,
    PageTableFlags as Flags, PhysAddr, VirtAddr, RESIDENT_RAM,
};
use crate::mem::{cow_access, frame};
use crate::result::{Kernel, Memory, Result};

struct Destination(Option<u64>);

impl Drop for Destination {
    fn drop(&mut self) {
        if let Some(table) = self.0 {
            let _ = destroy_user_page_table(table);
        }
    }
}

/// 共有ページは権限を保ち、専用ページは書き込み時に複製する。
/// 巨大ページは 4 KiB ごとに複製し、共有対象外の領域を除く。
pub fn clone_user_page_table(
    src_table_phys: u64,
    page_policy: impl Fn(u64) -> ForkPagePolicy,
) -> Result<u64> {
    let started = crate::performance::process_fork_start();
    let phys_off = physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    // 複製時は特権側の別名マッピングからフレームを読み書きする。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();

    let dst_table_phys = create_user_page_table()?;
    let mut dst_guard = Destination(Some(dst_table_phys));

    let src_l4 = unsafe { &*((src_table_phys + phys_off) as *const PageTable) };
    let dst_l4 = unsafe { &mut *((dst_table_phys + phys_off) as *mut PageTable) };

    let mut fork = Fork {
        source: src_table_phys,
        destination: dst_table_phys,
        root: dst_l4,
        offset: phys_off,
        policy: page_policy,
        copied: 0,
        shared: 0,
    };
    fork.walk_root(src_l4)?;

    dst_guard.0 = None;
    crate::performance::record_process_fork(started, fork.copied, fork.shared);
    Ok(dst_table_phys)
}

struct Fork<'a, F> {
    source: u64,
    destination: u64,
    root: &'a mut PageTable,
    offset: u64,
    policy: F,
    copied: u64,
    shared: u64,
}

fn present(entry: &PageTableEntry) -> bool {
    !entry.is_unused() && entry.flags().contains(Flags::PRESENT)
}

impl<F: Fn(u64) -> ForkPagePolicy> Fork<'_, F> {
    fn walk_root(&mut self, root: &PageTable) -> Result<()> {
        // 上半分のカーネル領域は新しいルートの初期化時に設定済み。
        for index in 0usize..256 {
            self.walk_l3(&root[index], (index as u64) << 39)?;
        }
        Ok(())
    }

    fn walk_l3(&mut self, entry: &PageTableEntry, base: u64) -> Result<()> {
        if !present(entry) {
            return Ok(());
        }

        let table = unsafe { &*((entry.addr().as_u64() + self.offset) as *const PageTable) };
        for index in 0usize..512 {
            self.walk_l2(&table[index], base | ((index as u64) << 30))?;
        }
        Ok(())
    }

    fn walk_l2(&mut self, entry: &PageTableEntry, base: u64) -> Result<()> {
        if !present(entry) || entry.flags().contains(Flags::HUGE_PAGE) {
            return Ok(());
        }

        let table = unsafe { &*((entry.addr().as_u64() + self.offset) as *const PageTable) };
        for index in 0usize..512 {
            self.walk_l1(&table[index], base | ((index as u64) << 21))?;
        }
        Ok(())
    }

    fn walk_l1(&mut self, entry: &PageTableEntry, base: u64) -> Result<()> {
        if !present(entry) {
            return Ok(());
        }
        if entry.flags().contains(Flags::HUGE_PAGE) {
            return self.split_huge(entry, base);
        }

        let table = unsafe { &mut *((entry.addr().as_u64() + self.offset) as *mut PageTable) };
        for index in 0usize..512 {
            self.share_leaf(&mut table[index], base | ((index as u64) << 12))?;
        }
        Ok(())
    }

    fn page_policy(&self, vaddr: u64) -> ForkPagePolicy {
        #[cfg(target_arch = "x86_64")]
        if super::is_preinstalled_user_mapping(vaddr) {
            return ForkPagePolicy::Exclude;
        }
        (self.policy)(vaddr)
    }

    fn split_huge(&mut self, entry: &PageTableEntry, base: u64) -> Result<()> {
        let flags = entry.flags();
        if !flags.contains(Flags::USER_ACCESSIBLE) {
            return Ok(());
        }

        let physical = entry.addr().as_u64();
        for index in 0..512u64 {
            let offset = index << 12;
            self.copy_leaf(base + offset, physical + offset, flags)?;
        }
        Ok(())
    }

    fn copy_leaf(&mut self, vaddr: u64, physical: u64, flags: Flags) -> Result<()> {
        let policy = self.page_policy(vaddr);
        let copied = match policy {
            ForkPagePolicy::Exclude => return Ok(()),
            ForkPagePolicy::Shared => flags,
            ForkPagePolicy::Private
            | ForkPagePolicy::PrivateWritable
            | ForkPagePolicy::PrivateReadOnly => Flags::from_bits_retain(cow_access::copy_private(
                flags.bits(),
                policy.private_write_authorized(flags),
            )),
        };

        copy_page(
            self.destination,
            self.root,
            vaddr,
            physical,
            copied,
            self.offset,
        )?;
        self.copied += 1;
        Ok(())
    }

    fn share_leaf(&mut self, pte: &mut PageTableEntry, vaddr: u64) -> Result<()> {
        if pte.is_unused() || !pte.flags().contains(Flags::USER_ACCESSIBLE) {
            return Ok(());
        }

        let policy = self.page_policy(vaddr);
        if policy == ForkPagePolicy::Exclude {
            return Ok(());
        }

        let flags = if policy == ForkPagePolicy::Shared {
            pte.flags()
        } else {
            let shared_flags = Flags::from_bits_retain(cow_access::clone_private(
                pte.flags().bits(),
                policy.private_write_authorized(pte.flags()),
            ));
            pte.set_addr(pte.addr(), shared_flags);
            // 共有に失敗しても親の書き込み権限を残さない。
            flush_page_if_active(self.source, vaddr);
            shared_flags
        };

        share_page(
            self.destination,
            self.root,
            vaddr,
            pte.addr().as_u64(),
            flags,
            self.offset,
        )?;
        self.shared += 1;
        Ok(())
    }
}

fn allocate_table(entry: &mut PageTableEntry, mut flags: Flags, user: bool) -> Result<()> {
    let frame = frame::allocate_zeroed_frame()?;
    flags |= Flags::PRESENT | Flags::WRITABLE;
    if user {
        flags |= Flags::USER_ACCESSIBLE;
    }
    entry.set_addr(frame.start_address(), flags);
    Ok(())
}

fn ensure_child(entry: &mut PageTableEntry, level: u8, user: bool) -> Result<u64> {
    if !present(entry) {
        allocate_table(entry, Flags::empty(), user)?;
        return Ok(entry.addr().as_u64());
    }

    let flags = entry.flags();
    if level == 3 && flags.contains(Flags::HUGE_PAGE) {
        return Err(Kernel::Memory(Memory::InvalidAddress));
    }
    if level == 2 && flags.contains(Flags::HUGE_PAGE) {
        // 分割後の実行権限は各ページの末端エントリーで管理する。
        let mut parent = flags;
        parent.remove(Flags::HUGE_PAGE | Flags::NO_EXECUTE);
        allocate_table(entry, parent, user)?;
    } else if user && !flags.contains(Flags::USER_ACCESSIBLE) {
        entry.set_addr(entry.addr(), flags | Flags::USER_ACCESSIBLE);
    }
    Ok(entry.addr().as_u64())
}

fn destination_leaf(
    root: &mut PageTable,
    address: u64,
    offset: u64,
    user: bool,
) -> Result<&mut PageTableEntry> {
    let addr = VirtAddr::new(address);
    let l3_phys = ensure_child(&mut root[addr.p4_index()], 4, user)?;
    let l3 = unsafe { &mut *((l3_phys + offset) as *mut PageTable) };
    let l2_phys = ensure_child(&mut l3[addr.p3_index()], 3, user)?;
    let l2 = unsafe { &mut *((l2_phys + offset) as *mut PageTable) };
    let l1_phys = ensure_child(&mut l2[addr.p2_index()], 2, user)?;
    let l1 = unsafe { &mut *((l1_phys + offset) as *mut PageTable) };

    let entry = &mut l1[addr.p1_index()];
    if present(entry) {
        return Err(Kernel::Memory(Memory::AlreadyMapped));
    }
    Ok(entry)
}

fn copy_page(
    dst_table_phys: u64,
    dst_l4: &mut PageTable,
    vaddr: u64,
    src_phys: u64,
    src_flags: Flags,
    phys_off: u64,
) -> Result<()> {
    let l1e = destination_leaf(
        dst_l4,
        vaddr,
        phys_off,
        src_flags.contains(Flags::USER_ACCESSIBLE),
    )?;
    let previous_flags = l1e.flags();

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
    let l1e = destination_leaf(dst_l4, vaddr, phys_off, true)?;
    let previous_flags = l1e.flags();

    retain_shared_user_frame(src_phys)?;
    l1e.set_addr(PhysAddr::new(src_phys), flags);
    record_user_leaf_change(dst_table_phys, previous_flags, flags);
    Ok(())
}

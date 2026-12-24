//! 退避直後の操作は元の仮想メモリのロック中に限る。
//! 後で操作する記録にはポインターを残さず、位置から再検索して退避状態を確認する。
//! x86 では特権側の直接マッピングを使い、復元も含めて SMAP と SMEP を有効に保つ。
use super::{
    physical_memory_offset, release_user_frame, with_user_leaf_entry_mut, Kernel, Memory,
    PageTableEntry, PageTableFlags, Result,
};

/// 一時的に無効化したユーザーのエントリー。復元または解放まで参照を保持する。
/// 退避状態も位置の記録もシステムコールから公開しない。
pub(crate) struct SuspendedUserPage {
    entry: *mut PageTableEntry,
    record: RecordedUserPage,
}

/// 生ポインターや参照を残さない。所有者は別途ルートと共有元の排他を保持する。
/// 記録を破棄しただけではマッピングの後処理は終わらない。
#[must_use = "retain in a journal until explicit restoration or release"]
pub(crate) struct RecordedUserPage {
    table: u64,
    address: u64,
    original: PageTableEntry,
}

/// # 安全性
/// 復元または解放までプロセス表をロックし、テーブルを保持して末端の変更を排除する。
/// 記録をロック外に持ち出す場合は、ルートの寿命と対象マッピングの変更禁止を別途保証する。
pub(crate) unsafe fn suspend_user_page(
    table_phys: u64,
    page_addr: u64,
) -> Result<Option<SuspendedUserPage>> {
    if table_phys == 0
        || table_phys & 4095 != 0
        || page_addr & 4095 != 0
        || page_addr >= 0x0000_8000_0000_0000
    {
        return Err(Kernel::Memory(Memory::InvalidAddress));
    }
    if physical_memory_offset().is_none() {
        return Err(Kernel::Memory(Memory::NotMapped));
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    Ok(with_user_leaf_entry_mut(table_phys, page_addr, |entry| {
        if entry.is_unused() || !entry.flags().contains(PageTableFlags::USER_ACCESSIBLE) {
            return None;
        }
        let original = entry.clone();
        let mut flags = entry.flags();
        flags.remove(PageTableFlags::PRESENT);
        entry.set_addr(entry.addr(), flags);
        Some(SuspendedUserPage {
            entry,
            record: RecordedUserPage {
                table: table_phys,
                address: page_addr,
                original,
            },
        })
    })
    .flatten())
}

impl SuspendedUserPage {
    pub(crate) fn suffix_address(&self, offset: usize) -> Result<(u64, usize)> {
        self.record.suffix_address(offset)
    }

    /// 借用したポインターを捨て、位置の記録だけにする。寿命、排他、後処理は所有者が保証する。
    pub(crate) fn into_record(self) -> RecordedUserPage {
        self.record
    }

    /// # 安全性
    /// 元のマッピングのロックを保持しテーブルが有効であること。
    pub(crate) unsafe fn restore(self) {
        #[cfg(not(target_arch = "x86_64"))]
        let _smap_guard = crate::cpu::SmapSmepGuard::new();
        unsafe {
            *self.entry = self.record.original;
        }
    }

    /// # 安全性
    /// 復元時の条件に加え、退避後に全 CPU が変換の無効化を確認していること。
    pub(crate) unsafe fn release(self) {
        let frame = self.record.original.addr().as_u64();
        unsafe {
            self.detach();
        }
        release_user_frame(frame);
    }

    /// # 安全性
    /// 解放と同じ排他と同期が必要。機器の MMIO など外部の所有権は移さない。
    pub(crate) unsafe fn detach(self) {
        #[cfg(not(target_arch = "x86_64"))]
        let _smap_guard = crate::cpu::SmapSmepGuard::new();
        unsafe {
            let previous_flags = (*self.entry).flags();
            (*self.entry).set_unused();
            super::record_user_leaf_change(
                self.record.table,
                previous_flags,
                PageTableFlags::empty(),
            );
        }
    }
}

impl RecordedUserPage {
    pub(crate) fn location(&self) -> (u64, u64) {
        (self.table, self.address)
    }

    /// データに触れず物理アクセスを検査する。所有者は後続操作までフレームを保持する。
    pub(crate) fn suffix_address(&self, offset: usize) -> Result<(u64, usize)> {
        if offset > 4096 {
            return Err(Kernel::Memory(Memory::InvalidAddress));
        }
        let length = 4096 - offset;
        let start = physical_memory_offset()
            .and_then(|base| base.checked_add(self.original.addr().as_u64()))
            .and_then(|base| base.checked_add(offset as u64))
            .filter(|start| start.checked_add(length as u64).is_some())
            .ok_or(Kernel::Memory(Memory::NotMapped))?;
        Ok((start, length))
    }

    fn matches(&self, current: &PageTableEntry) -> bool {
        // TLB の同期前に古い変換から参照・変更ビットが立つことがある。
        // 所有権に影響しないこの二ビット以外は完全一致し、存在ビットは消えたままであること。
        let accessed_dirty = (PageTableFlags::ACCESSED | PageTableFlags::DIRTY).bits();
        current.addr() == self.original.addr()
            && current.flags().bits() & !accessed_dirty
                == self.original.flags().bits() & !(accessed_dirty | PageTableFlags::PRESENT.bits())
    }

    /// # 安全性
    /// ルートとロックを保持して検査する。編集完了まで対象への変更を排除する必要がある。
    pub(crate) unsafe fn is_current(&self) -> bool {
        #[cfg(not(target_arch = "x86_64"))]
        let _smap_guard = crate::cpu::SmapSmepGuard::new();
        with_user_leaf_entry_mut(self.table, self.address, |entry| self.matches(entry))
            .unwrap_or(false)
    }

    fn edit_matching(
        &self,
        entry: &mut PageTableEntry,
        edit: impl FnOnce(&mut PageTableEntry, &PageTableEntry),
    ) -> bool {
        if !self.matches(entry) {
            return false;
        }
        let previous_flags = entry.flags();
        edit(entry, &self.original);
        super::record_user_leaf_change(self.table, previous_flags, entry.flags());
        true
    }

    unsafe fn try_edit(
        self,
        edit: impl FnOnce(&mut PageTableEntry, &PageTableEntry),
    ) -> core::result::Result<(), Self> {
        #[cfg(not(target_arch = "x86_64"))]
        let _smap_guard = crate::cpu::SmapSmepGuard::new();
        let changed = with_user_leaf_entry_mut(self.table, self.address, |entry| {
            self.edit_matching(entry, edit)
        })
        .unwrap_or(false);
        if changed {
            Ok(())
        } else {
            Err(self)
        }
    }

    /// # 安全性
    /// ルートとロックを保持し、対象の変更を排除する。消失や置換を検出した場合は記録も現在の項目も変更しない。
    pub(crate) unsafe fn try_restore(self) -> core::result::Result<(), Self> {
        unsafe {
            self.try_edit(|entry, original| {
                let hardware = entry.flags() & (PageTableFlags::ACCESSED | PageTableFlags::DIRTY);
                entry.set_addr(original.addr(), original.flags() | hardware);
            })
        }
    }

    /// # 安全性
    /// 復元時の条件に加え、退避後に全 CPU の応答を確認する。検査失敗時はフレームの参照を解放しない。
    pub(crate) unsafe fn try_release(self) -> core::result::Result<(), Self> {
        let frame = self.original.addr().as_u64();
        unsafe {
            self.try_detach()?;
        }
        release_user_frame(frame);
        Ok(())
    }

    /// # 安全性
    /// 解放と同じ排他、寿命、同期を保証する。外部所有の領域なのでフレームをアロケーターに返さない。
    pub(crate) unsafe fn try_detach(self) -> core::result::Result<(), Self> {
        unsafe { self.try_edit(|entry, _| entry.set_unused()) }
    }
}

//! 権限変更に必要な確保と検査をページ表の編集前に済ませる。
//! 共有中の専用ページは権限変更時には複製せず、実際の書き込み例外で複製する。
use super::{PageTableEntry, PageTableFlags as Flags, Result, TableEdit};
use core::{marker::PhantomData, ptr::NonNull};

#[must_use]
pub(crate) struct PreparedProtection<'owner> {
    entry: NonNull<PageTableEntry>,
    table: u64,
    address: u64,
    before: Flags,
    after: Flags,
    applied: bool,
    _owner: PhantomData<&'owner mut ()>,
}

impl<'owner> TableEdit<'owner> {
    pub(crate) fn prepare_protection(
        &mut self,
        address: u64,
        present: bool,
        writable: bool,
        executable: bool,
    ) -> Result<Option<PreparedProtection<'owner>>> {
        if present && writable && executable {
            return Err(super::Kernel::Memory(super::Memory::PermissionDenied));
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _smap = crate::cpu::SmapSmepGuard::new();
        Ok(
            super::with_user_leaf_entry_mut(self.table(), address, |entry| {
                self.prepare_entry(entry, address, present, writable, executable)
            })
            .flatten(),
        )
    }
}

fn protection_flags(before: Flags, present: bool, writable: bool, executable: bool) -> Flags {
    let mut after = before;
    after.remove(Flags::PRESENT | Flags::WRITABLE | Flags::NO_EXECUTE);
    if present {
        after.insert(Flags::PRESENT);
    }
    // 共有フレームには直接書き込ませず、次の書き込み時に複製する。
    if present && writable && !before.contains(super::COPY_ON_WRITE) {
        after.insert(Flags::WRITABLE);
    }
    if !present || !executable {
        after.insert(Flags::NO_EXECUTE);
    }
    Flags::from_bits_retain(super::super::cow_access::with_write_access(
        after.bits(),
        writable,
    ))
}

impl<'owner> TableEdit<'owner> {
    fn prepare_entry(
        &self,
        entry: &mut PageTableEntry,
        address: u64,
        present: bool,
        writable: bool,
        executable: bool,
    ) -> Option<PreparedProtection<'owner>> {
        let before = entry.flags();
        if entry.is_unused() || !before.contains(Flags::USER_ACCESSIBLE) {
            return None;
        }
        Some(PreparedProtection {
            entry: NonNull::from(entry),
            table: self.table(),
            address,
            before,
            after: protection_flags(before, present, writable, executable),
            applied: false,
            _owner: PhantomData,
        })
    }
}

impl PreparedProtection<'_> {
    fn write(&mut self, flags: Flags) {
        #[cfg(not(target_arch = "x86_64"))]
        let _smap = crate::cpu::SmapSmepGuard::new();
        // 編集中はルートを保持し他の変更を排除する。末端へのポインターはその範囲だけで使い、フレームを置換しない。
        let entry = unsafe { self.entry.as_mut() };
        let old = entry.flags();
        let hardware = old & (Flags::ACCESSED | Flags::DIRTY);
        entry.set_addr(entry.addr(), flags | hardware);
        super::record_user_leaf_change(self.table, old, entry.flags());
        super::flush_page_if_active(self.table, self.address);
    }
    pub(crate) fn apply(&mut self) {
        self.write(self.after);
        self.applied = true;
    }
    pub(crate) fn restore(&mut self) {
        if self.applied {
            self.write(self.before);
            self.applied = false;
        }
    }
    pub(crate) fn commit(mut self) {
        self.applied = false;
    }
}
impl Drop for PreparedProtection<'_> {
    fn drop(&mut self) {
        self.restore();
    }
}

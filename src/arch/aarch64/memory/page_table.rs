//! AArch64 のページ記述子とテーブル。共有 VM のフラグをハードウェア形式に変換する。

use super::{PageTableFlags, PhysAddr};
use core::{
    ops,
    ptr::{read_volatile, write_volatile},
};

const PHYSICAL: u64 = 0x0000_ffff_ffff_f000;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

#[repr(transparent)]
pub struct PageTableEntry {
    value: u64,
}

impl Clone for PageTableEntry {
    fn clone(&self) -> Self {
        Self { value: self.raw() }
    }
}

impl core::fmt::Debug for PageTableEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("PageTableEntry").field(&self.raw()).finish()
    }
}

impl PageTableEntry {
    pub const fn new() -> Self {
        Self { value: 0 }
    }

    fn raw(&self) -> u64 {
        unsafe { read_volatile(&self.value) }
    }

    pub fn is_unused(&self) -> bool {
        self.raw() == 0
    }

    pub fn addr(&self) -> PhysAddr {
        PhysAddr::new(self.raw() & PHYSICAL)
    }

    pub fn flags(&self) -> PageTableFlags {
        let raw = self.raw();
        if raw == 0 {
            return PageTableFlags::empty();
        }

        let mut flags = (raw >> 46) & (7 << 9); // SW[57:55] を論理ビット [11:9] に変換
        flags |= ((raw >> 58) & 1) << 52;
        if raw & 1 != 0 {
            flags |= PageTableFlags::PRESENT.bits();
        }
        if raw & (1 << 6) != 0 {
            flags |= PageTableFlags::USER_ACCESSIBLE.bits();
        }
        if raw & (1 << 7) == 0 {
            flags |= PageTableFlags::WRITABLE.bits() | PageTableFlags::DIRTY.bits();
        }
        if raw & (1 << 10) != 0 {
            flags |= PageTableFlags::ACCESSED.bits();
        }
        if raw & 3 == 1 {
            flags |= PageTableFlags::HUGE_PAGE.bits();
        }

        let nx = if flags & PageTableFlags::USER_ACCESSIBLE.bits() != 0 {
            UXN
        } else {
            PXN
        };
        if raw & nx != 0 {
            flags |= PageTableFlags::NO_EXECUTE.bits();
        }

        match (raw >> 2) & 7 {
            1 => flags |= PageTableFlags::NO_CACHE.bits() | PageTableFlags::WRITE_THROUGH.bits(),
            2 => flags |= PageTableFlags::NO_CACHE.bits(),
            3 => flags |= PageTableFlags::WRITE_THROUGH.bits(),
            _ => {}
        }
        PageTableFlags::from_bits_retain(flags)
    }

    pub fn set_addr(&mut self, physical: PhysAddr, flags: PageTableFlags) {
        assert!(physical.is_aligned(4096));
        let bits = flags.bits();
        let user = flags.contains(PageTableFlags::USER_ACCESSIBLE);
        let writable = flags.contains(PageTableFlags::WRITABLE);
        let executable = !flags.contains(PageTableFlags::NO_EXECUTE) && !writable;

        let mut raw = physical.as_u64() | (3 << 8) | (1 << 10);
        raw |= (bits & (7 << 9)) << 46;
        raw |= ((bits >> 52) & 1) << 58;
        if flags.contains(PageTableFlags::PRESENT) {
            raw |= if flags.contains(PageTableFlags::HUGE_PAGE) {
                1
            } else {
                3
            };
        }
        if user {
            raw |= (1 << 6) | (1 << 11);
        }
        if !writable {
            raw |= 1 << 7;
        }
        if user || !executable {
            raw |= PXN;
        }
        if !user || !executable {
            raw |= UXN;
        }

        let cache = bits & (PageTableFlags::WRITE_THROUGH | PageTableFlags::NO_CACHE).bits();
        raw |= match cache {
            0x18 => 1 << 2,
            0x10 => 2 << 2,
            0x8 => 3 << 2,
            _ => 0,
        };
        // デバイス記述子に実行権を与えない。
        if cache == 0x18 {
            raw |= PXN | UXN;
        }
        self.replace(raw);
    }

    pub fn set_unused(&mut self) {
        self.replace(0);
    }

    fn replace(&mut self, raw: u64) {
        let old = self.raw();
        if old == raw {
            return;
        }

        // 物理アドレス、種別、メモリ属性が同じなら権限とソフトウェア情報だけを不可分に変更できる。
        // 無視される情報の変更のために実行中のカーネルを覆うテーブルを外してはならない。
        // 他の有効な記述子を置換する際は先に旧記述子を無効化する。
        let permissions = (3 << 6) | (1 << 10) | (1 << 11) | PXN | UXN | (15 << 55);
        let direct = old & 3 == 3
            && raw & 3 == 3
            && (old ^ raw) & !permissions == 0
            && old & !raw & (1 << 11) == 0;
        if old & 1 != 0 && !direct {
            self.write_and_invalidate(0);
        }
        self.write_and_invalidate(raw);
    }

    #[inline]
    fn write_and_invalidate(&mut self, raw: u64) {
        unsafe {
            write_volatile(&mut self.value, raw);
            core::arch::asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                options(nostack)
            );
        }
    }
}

#[repr(C, align(4096))]
pub struct PageTable {
    entries: [PageTableEntry; 512],
}

impl PageTable {
    pub const fn zeroed() -> Self {
        Self {
            entries: [const { PageTableEntry::new() }; 512],
        }
    }

    /// ウォーカーに公開する前に専有テーブルを消去する。
    pub fn clear(&mut self) {
        for entry in &mut self.entries {
            unsafe { write_volatile(&mut entry.value, 0) };
        }
    }

    pub fn iter(&self) -> core::slice::Iter<'_, PageTableEntry> {
        self.entries.iter()
    }

    pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, PageTableEntry> {
        self.entries.iter_mut()
    }

    pub(crate) unsafe fn raw_entry(table: *mut Self, index: usize) -> *mut u64 {
        unsafe { core::ptr::addr_of_mut!((*table).entries[index].value) }
    }
}

impl ops::Index<usize> for PageTable {
    type Output = PageTableEntry;
    fn index(&self, index: usize) -> &Self::Output {
        &self.entries[index]
    }
}

impl ops::IndexMut<usize> for PageTable {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.entries[index]
    }
}

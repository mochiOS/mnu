use super::{PhysAddr, VirtAddr};
use core::{marker::PhantomData, ops};

pub trait PageSize: Copy + core::fmt::Debug + Eq {
    const SIZE: u64;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size4KiB {}
impl PageSize for Size4KiB {
    const SIZE: u64 = 4096;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressNotAligned;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page<S: PageSize = Size4KiB> {
    address: VirtAddr,
    _size: PhantomData<S>,
}

impl<S: PageSize> Page<S> {
    pub fn containing_address(address: VirtAddr) -> Self {
        Self {
            address: address.align_down(S::SIZE),
            _size: PhantomData,
        }
    }

    pub fn from_start_address(address: VirtAddr) -> Result<Self, AddressNotAligned> {
        if !address.is_aligned(S::SIZE) {
            return Err(AddressNotAligned);
        }
        Ok(Self::containing_address(address))
    }

    pub fn start_address(self) -> VirtAddr {
        self.address
    }

    pub fn p1_index(self) -> usize {
        self.address.p1_index()
    }

    pub fn range_inclusive(start: Self, end: Self) -> PageRange<S> {
        PageRange {
            next: start.address.as_u64(),
            end: end.address.as_u64(),
            _size: PhantomData,
        }
    }
}

pub struct PageRange<S: PageSize> {
    next: u64,
    end: u64,
    _size: PhantomData<S>,
}

impl<S: PageSize> Iterator for PageRange<S> {
    type Item = Page<S>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.next > self.end {
            return None;
        }
        let page = Page::containing_address(VirtAddr::new(self.next));
        match self.next.checked_add(S::SIZE) {
            Some(next) => self.next = next,
            None => {
                self.next = 1;
                self.end = 0;
            }
        }
        Some(page)
    }
}

impl<S: PageSize> ops::Add<u64> for Page<S> {
    type Output = Self;
    fn add(self, rhs: u64) -> Self {
        Self::containing_address(self.address + rhs * S::SIZE)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysFrame<S: PageSize = Size4KiB> {
    address: PhysAddr,
    _size: PhantomData<S>,
}

impl<S: PageSize> PhysFrame<S> {
    pub fn containing_address(address: PhysAddr) -> Self {
        Self {
            address: address.align_down(S::SIZE),
            _size: PhantomData,
        }
    }

    pub fn from_start_address(address: PhysAddr) -> Result<Self, AddressNotAligned> {
        if !address.is_aligned(S::SIZE) {
            return Err(AddressNotAligned);
        }
        Ok(Self::containing_address(address))
    }

    pub fn start_address(self) -> PhysAddr {
        self.address
    }
}

impl<S: PageSize> ops::Add<u64> for PhysFrame<S> {
    type Output = Self;
    fn add(self, rhs: u64) -> Self {
        Self::containing_address(self.address + rhs * S::SIZE)
    }
}

/// VM のアクセスと所有権を表す論理フラグ。ARM 記述子への直書きを避け、COW、休止中の末端、常駐状態の意味を保つ。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageTableFlags(u64);
impl PageTableFlags {
    pub const PRESENT: Self = Self(1);
    pub const WRITABLE: Self = Self(1 << 1);
    pub const USER_ACCESSIBLE: Self = Self(1 << 2);
    pub const WRITE_THROUGH: Self = Self(1 << 3);
    pub const NO_CACHE: Self = Self(1 << 4);
    pub const ACCESSED: Self = Self(1 << 5);
    pub const DIRTY: Self = Self(1 << 6);
    pub const HUGE_PAGE: Self = Self(1 << 7);
    pub const BIT_52: Self = Self(1 << 52);
    pub const NO_EXECUTE: Self = Self(1 << 63);
    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn from_bits_retain(bits: u64) -> Self {
        Self(bits)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl ops::BitOr for PageTableFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl ops::BitAnd for PageTableFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl ops::Not for PageTableFlags {
    type Output = Self;
    fn not(self) -> Self {
        Self(!self.0)
    }
}

impl ops::BitOrAssign for PageTableFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl ops::BitAndAssign for PageTableFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

#[path = "page_table.rs"]
pub mod page_table;
pub use page_table::PageTable;

/// # 安全条件
/// 返すフレームは一意に所有する RAM とする。ここで割り当てたフレームだけを、全マッピングとウォーカーの参照が消えてから返すこと。
pub unsafe trait FrameAllocator<S: PageSize> {
    fn allocate_frame(&mut self) -> Option<PhysFrame<S>>;
    unsafe fn deallocate_frame(&mut self, frame: PhysFrame<S>) -> bool;
}

#[path = "mapper.rs"]
pub mod mapper;
pub use mapper::{Mapper, OffsetPageTable};

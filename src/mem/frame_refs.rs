use crate::result::{Kernel, Memory, Result};
use alloc::vec::Vec;

#[path = "frame_refs/code.rs"]
mod code;
pub(super) use code::CodePage;

const EMPTY: u32 = 0;
const DELETED: u32 = 1;
const INITIAL_CAPACITY: usize = 64;

#[derive(Clone, Copy)]
struct Slot {
    phys: u64,
    // コード索引にあるフレームは弱参照一つを含めて数える。
    // 索引番号は 1 から始まり、0 は通常の所有を表す。
    refs: u32,
    code_slot: u32,
}

impl Slot {
    const EMPTY: Self = Self {
        phys: 0,
        refs: 0,
        code_slot: 0,
    };
}

pub(super) struct FrameReferenceTable {
    slots: Vec<Slot>,
    code: Vec<code::Entry>,
    live: usize,
    deleted: usize,
}

// 削除済みの枠に同じアドレスを重複登録しないよう、空き枠まで照合する。
fn reference_slot(slots: &[Slot], phys: u64) -> (usize, bool) {
    let mut deleted = None;
    let mut index = FrameReferenceTable::hash(phys) & (slots.len() - 1);
    loop {
        let slot = &slots[index];
        if slot.refs == EMPTY {
            return (deleted.unwrap_or(index), false);
        }
        if slot.refs == DELETED {
            deleted.get_or_insert(index);
        } else if slot.phys == phys {
            return (index, true);
        }
        index = (index + 1) & (slots.len() - 1);
    }
}

impl FrameReferenceTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            code: Vec::new(),
            live: 0,
            deleted: 0,
        }
    }

    pub(super) fn retain(&mut self, phys: u64) -> Result<()> {
        self.add_reference(phys).map(|_| ())
    }

    fn add_reference(&mut self, phys: u64) -> Result<usize> {
        self.ensure_insert_capacity()?;
        let (index, found) = reference_slot(&self.slots, phys);
        if !found {
            return Ok(self.insert_reference(phys, index));
        }

        let slot = &mut self.slots[index];
        slot.refs = slot
            .refs
            .checked_add(1)
            .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
        Ok(index)
    }

    fn insert_reference(&mut self, phys: u64, index: usize) -> usize {
        if self.slots[index].refs == DELETED {
            self.deleted -= 1;
        }
        self.slots[index] = Slot {
            phys,
            refs: 2,
            code_slot: 0,
        };
        self.live += 1;
        index
    }

    fn find_reference(&self, phys: u64) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }

        let (index, found) = reference_slot(&self.slots, phys);
        found.then_some(index)
    }

    pub(super) fn release(&mut self, phys: u64) -> bool {
        let Some(index) = self.find_reference(phys) else {
            return true;
        };
        let slot = &mut self.slots[index];
        if slot.refs != 2 {
            slot.refs -= 1;
            return false;
        }

        // 解放や書き込み可能への変更前に、同じロック中でコード索引の弱参照を消す。
        let indexed = slot.code_slot != 0;
        if indexed {
            self.code[slot.code_slot as usize - 1] = code::Entry::EMPTY;
        }
        slot.refs = DELETED;
        self.live -= 1;
        self.deleted += 1;
        indexed
    }

    pub(super) fn has_multiple_owners(&self, phys: u64) -> bool {
        let Some(index) = self.find_reference(phys) else {
            return false;
        };
        let slot = &self.slots[index];
        slot.refs > 1 + u32::from(slot.code_slot != 0)
    }

    fn ensure_insert_capacity(&mut self) -> Result<()> {
        if self.slots.is_empty() {
            return self.rehash(INITIAL_CAPACITY);
        }
        if self.live + self.deleted + 1 <= self.slots.len() * 3 / 4 {
            return Ok(());
        }
        let capacity = if self.live + 1 <= self.slots.len() / 2 {
            self.slots.len()
        } else {
            self.slots
                .len()
                .checked_mul(2)
                .ok_or(Kernel::Memory(Memory::OutOfMemory))?
        };
        self.rehash(capacity)
    }

    fn rehash(&mut self, capacity: usize) -> Result<()> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| Kernel::Memory(Memory::OutOfMemory))?;
        slots.resize(capacity, Slot::EMPTY);
        for old in self.slots.drain(..).filter(|slot| slot.refs >= 2) {
            Self::move_slot(&mut slots, old);
        }

        self.slots = slots;
        self.deleted = 0;
        Ok(())
    }

    fn move_slot(slots: &mut [Slot], old: Slot) {
        let mask = slots.len() - 1;
        let mut index = Self::hash(old.phys) & mask;
        while slots[index].refs != EMPTY {
            index = (index + 1) & mask;
        }
        slots[index] = old;
    }

    fn hash(phys: u64) -> usize {
        let mut value = phys >> 12;
        value ^= value >> 30;
        value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value ^= value >> 27;
        value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
        (value ^ (value >> 31)) as usize
    }
}

//! Same-size slots backed by aligned blocks from the existing heap. Metadata
//! lives outside the allocation, including the list of non-full slabs. Each
//! list link is an index plus one, so the empty table is all zeroes.
//! One descriptor per bucket bounds the footprint. Colliding addresses go
//! through first-fit, with the full base offset checked again on release.
use core::alloc::Layout;

pub(super) const BYTES: usize = 16 * 1024;
const ALIGN: usize = 16;
const CLASSES: usize = 72;

#[derive(Clone, Copy)]
struct Slab {
    free: [u64; 4],
    class: u16,
    used: u16,
    base: usize,
    prev: u16,
    next: u16,
}

impl Slab {
    const EMPTY: Self = Self {
        free: [0; 4],
        class: 0,
        base: 0,
        used: 0,
        prev: 0,
        next: 0,
    };
}

pub(super) struct Slabs<const N: usize> {
    heads: [u16; CLASSES + 1],
    table: [Slab; N],
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Release {
    Direct,
    Occupied,
    Empty(usize),
}

pub(super) fn eligible(layout: Layout) -> bool {
    layout.align() == ALIGN
        && layout.size() % ALIGN == 0
        && (64..=CLASSES * ALIGN).contains(&layout.size())
}

impl<const N: usize> Slabs<N> {
    pub(super) const fn new() -> Self {
        assert!(N != 0 && N <= u16::MAX as usize);
        Self {
            heads: [0; CLASSES + 1],
            table: [Slab::EMPTY; N],
        }
    }

    fn link(&mut self, i: usize) {
        let class = self.table[i].class as usize;
        let head = self.heads[class];
        if head != 0 {
            self.table[head as usize - 1].prev = (i + 1) as u16;
        }
        self.table[i].next = head;
        self.heads[class] = (i + 1) as u16;
    }

    fn unlink(&mut self, i: usize) {
        let Slab {
            prev, next, class, ..
        } = self.table[i];
        if prev == 0 {
            self.heads[class as usize] = next;
        } else {
            self.table[prev as usize - 1].next = next;
        }
        if next != 0 {
            self.table[next as usize - 1].prev = prev;
        }
        self.table[i].next = 0;
        self.table[i].prev = 0;
    }

    // Offsets are relative to the aligned beginning of the kernel heap.
    pub(super) fn take(&mut self, layout: Layout) -> Option<usize> {
        if !eligible(layout) {
            return None;
        }
        let i = self.heads[layout.size() / ALIGN].checked_sub(1)? as usize;
        let slab = &mut self.table[i];
        let base = slab.base;
        let word = slab.free.iter().position(|&free| free != 0)?;
        let bitmap = &mut slab.free[word];
        let slot = word * 64 + bitmap.trailing_zeros() as usize;
        *bitmap &= *bitmap - 1;
        slab.used += 1;
        if slab.used as usize == BYTES / layout.size() {
            self.unlink(i);
        }
        Some(base + slot * layout.size())
    }

    /// Transfer ownership only on success. Assign slot zero to this caller
    /// even if another CPU populated the class while we acquired the slab.
    pub(super) fn register(&mut self, offset: usize, layout: Layout) -> bool {
        let i = (offset / BYTES) % N;
        if !eligible(layout) || offset % BYTES != 0 || self.table[i].class != 0 {
            return false;
        }
        let slab = &mut self.table[i];
        slab.class = (layout.size() / ALIGN) as u16;
        slab.base = offset;
        slab.used = 1;
        // Lowest free bit first. Tail bits past the final whole slot are
        // unreachable because the slab is unlinked as soon as it is full.
        slab.free = [u64::MAX; 4];
        slab.free[0] &= !1;
        self.link(i);
        true
    }

    /// Only post-quarantine blocks can be released. Empty slabs immediately
    /// return to the coalescing heap as one allocation.
    pub(super) fn release(&mut self, offset: usize, layout: Layout) -> Release {
        let i = (offset / BYTES) % N;
        let slab = &mut self.table[i];
        if slab.class == 0 || slab.base != offset - offset % BYTES {
            return Release::Direct;
        }
        let size = slab.class as usize * ALIGN;
        let within = offset % BYTES;
        let slot = within / size;
        if size != layout.size() || within % size != 0 || slot >= BYTES / size {
            return Release::Occupied;
        }
        let bit = 1u64 << (slot % 64);
        let word = &mut slab.free[slot / 64];
        if *word & bit != 0 {
            return Release::Occupied;
        }
        *word |= bit;
        let full = slab.used as usize == BYTES / size;
        slab.used -= 1;
        if slab.used == 0 {
            self.unlink(i);
            self.table[i] = Slab::EMPTY;
            return Release::Empty(offset - within);
        }
        if full {
            self.link(i);
        }
        Release::Occupied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(bytes: usize) -> Layout {
        Layout::from_size_align(bytes, ALIGN).unwrap()
    }

    #[test]
    fn rejects_invalid_or_overlapping_slab_ranges() {
        let mut slabs = Slabs::<2>::new();
        for key in [
            layout(0),
            layout(48),
            layout(97),
            layout(1168),
            Layout::from_size_align(96, 32).unwrap(),
        ] {
            assert!(!slabs.register(0, key));
            assert_eq!(slabs.take(key), None);
        }
        let key = layout(96);
        assert!(!slabs.register(1, key));
        assert!(slabs.register(0, key));
        assert!(!slabs.register(0, layout(128)));
        assert!(!slabs.register(BYTES * 2, key));
        assert_eq!(slabs.release(BYTES * 2, key), Release::Direct);
        assert_eq!(slabs.take(layout(128)), None);
        assert_eq!(slabs.release(BYTES, key), Release::Direct);
        assert_eq!(slabs.release(0, key), Release::Empty(0));
        assert!(slabs.register(BYTES * 2, key));
        assert_eq!(slabs.take(key), Some(BYTES * 2 + 96));
        assert_eq!(slabs.release(0, key), Release::Direct);
        assert_eq!(slabs.release(BYTES * 2, key), Release::Occupied);
        assert_eq!(
            slabs.release(BYTES * 2 + 96, key),
            Release::Empty(BYTES * 2)
        );
    }

    #[test]
    fn only_return_the_last_slot_to_first_fit() {
        for size in (64..=1152).step_by(16) {
            let mut slabs = Slabs::<4>::new();
            let key = layout(size);
            // Fill completely, then free in a different order to exercise
            // unlinking the tail, the middle, and the head.
            for i in 0..4 {
                let base = BYTES * i;
                assert!(slabs.register(base, key));
                for n in 1..BYTES / size {
                    assert_eq!(slabs.take(key), Some(base + n * size));
                }
                assert_eq!(slabs.take(key), None);
            }
            for i in 0..4 {
                let base = BYTES * i;
                assert_eq!(slabs.release(base, key), Release::Occupied);
                assert_eq!(slabs.take(key), Some(base));
                assert_eq!(slabs.release(base, key), Release::Occupied);
            }
            for i in [1, 0, 3, 2] {
                let base = BYTES * i;
                for n in 1..BYTES / size - 1 {
                    assert_eq!(slabs.release(base + n * size, key), Release::Occupied);
                }
                let last = base + (BYTES / size - 1) * size;
                assert_eq!(slabs.release(last, key), Release::Empty(base));
            }
            assert_eq!(slabs.take(key), None);
        }
    }

    #[test]
    fn mixed_churn_never_overlaps_live_slots_or_loses_a_slab() {
        const N: usize = 24;
        let mut slabs = Slabs::<N>::new();
        let mut owners = [0; N];
        let mut live = [false; N * BYTES / ALIGN];
        let mut slots = [None; 400];
        let mut state = 73u32;
        for round in 0..100_000 + slots.len() {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let idx = if round < 100_000 {
                state as usize % slots.len()
            } else {
                round - 100_000
            };
            if let Some((offset, size)) = slots[idx].take() {
                let first: usize = offset / ALIGN;
                let range = &mut live[first..first + size / ALIGN];
                assert!(range.iter().all(|&b| b));
                range.fill(false);
                let i = offset / BYTES;
                owners[i] -= 1;
                let expected = if owners[i] == 0 {
                    Release::Empty(i * BYTES)
                } else {
                    Release::Occupied
                };
                assert_eq!(slabs.release(offset, layout(size)), expected);
            } else if round < 100_000 {
                let size = [80, 96, 112, 176, 272, 592, 1104][(state >> 15) as usize % 7];
                let key = layout(size);
                let offset = if let Some(offset) = slabs.take(key) {
                    offset
                } else if let Some(i) = owners.iter().position(|&n| n == 0) {
                    assert!(slabs.register(i * BYTES, key));
                    i * BYTES
                } else {
                    continue;
                };
                assert!(offset % BYTES + size <= BYTES);
                let first = offset / ALIGN;
                let range = &mut live[first..first + size / ALIGN];
                assert!(range.iter().all(|&b| !b));
                range.fill(true);
                owners[offset / BYTES] += 1;
                slots[idx] = Some((offset, size));
            }
        }
        assert!(owners.iter().all(|&n| n == 0));
        assert!(slabs.heads.iter().all(|&head| head == 0));
    }
}

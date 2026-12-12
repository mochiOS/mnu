//! Exact-size slots for small blocks after the full quarantine delay.
//! Keep all links outside the freed allocation. No arbitrary traversal or
//! allocation while holding the cache lock.
use core::alloc::Layout;

const ALIGN: usize = 16;
const CLASSES: usize = 36;
const SLOTS: usize = 8;

pub(super) struct Reuse<T> {
    bins: [[Option<T>; SLOTS]; CLASSES],
}

impl<T> Reuse<T> {
    pub(super) const fn new() -> Self {
        Self {
            bins: [const { [const { None }; SLOTS] }; CLASSES],
        }
    }

    fn bin(&mut self, layout: Layout) -> Option<&mut [Option<T>; SLOTS]> {
        if layout.align() != ALIGN || layout.size() % ALIGN != 0 {
            return None;
        }
        self.bins.get_mut((layout.size() / ALIGN).checked_sub(1)?)
    }

    pub(super) fn take(&mut self, layout: Layout) -> Option<T> {
        self.bin(layout)?.iter_mut().find_map(Option::take)
    }

    pub(super) fn put(&mut self, layout: Layout, item: T) -> Result<(), T> {
        if let Some(slot) = self.bin(layout).and_then(|bin| bin.iter_mut().find(|s| s.is_none())) {
            *slot = Some(item);
            return Ok(());
        }
        Err(item)
    }

    pub(super) fn evict(&mut self) -> Option<T> {
        self.bins.iter_mut().flatten().find_map(Option::take)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_layout_only() {
        let mut bins = Reuse::new();
        let layout = |n, a| Layout::from_size_align(n, a).unwrap();
        let key = layout(96, 16);
        bins.put(key, 7).unwrap();
        for other in [layout(80, 16), layout(96, 32), layout(97, 16), layout(96, 8)] {
            assert_eq!(bins.take(other), None);
        }
        assert_eq!(bins.take(key), Some(7));
        assert_eq!(bins.take(key), None);
        for bad in [layout(0, 16), layout(81, 16), layout(96, 32), layout(592, 16)] {
            assert_eq!(bins.put(bad, 3), Err(3));
        }
    }

    #[test]
    fn full_bins_return_ownership_and_can_be_drained() {
        let mut bins = Reuse::new();
        for n in 1..=CLASSES {
            let key = Layout::from_size_align(n * ALIGN, ALIGN).unwrap();
            for i in 0..SLOTS {
                bins.put(key, (n, i)).unwrap();
            }
            assert_eq!(bins.put(key, (n, SLOTS)), Err((n, SLOTS)));
        }
        for n in 1..=CLASSES {
            for i in 0..SLOTS {
                assert_eq!(bins.evict(), Some((n, i)));
            }
        }
        assert_eq!(bins.evict(), None);
    }
}

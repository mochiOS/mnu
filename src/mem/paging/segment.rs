//! Install bounded runs of complete file pages in an inactive address space.
use super::{
    frame, release_user_frame, PageTable, PageTableFlags as Flags, PhysAddr, Result, COPY_ON_WRITE,
    COW_WRITE_DISABLED, SHARED_USER_FRAMES,
};
use crate::mem::frame_refs::CodePage;

const RUN: usize = 16;
const PAGE: usize = 4096;

/// The caller has already admitted the segment, validated the source, and
/// excluded concurrent edits to this inactive root. The first leaf is fresh.
/// Never include a user overlap, a partial page, or the next leaf table.
pub(super) unsafe fn install(
    l1: &mut PageTable,
    first: usize,
    source: &[u8],
    offset: u64,
    flags: Flags,
    domain: Option<(&[u8; 32], bool)>,
) -> Result<usize> {
    let limit = RUN.min(512 - first).min(source.len() / PAGE);
    let mut count = 1;
    while count < limit && l1[first + count].is_unused() {
        count += 1;
    }
    let pages = source[..count * PAGE].as_chunks::<PAGE>().0;
    let mut storage = [None; RUN];
    let frames = &mut storage[..count];
    let mut shared = [false; RUN];
    let mut misses = count;
    if let Some((key, builtin)) = domain {
        let mut owners = SHARED_USER_FRAMES.lock();
        for (i, bytes) in pages.iter().enumerate() {
            let page = CodePage::new(bytes, key, builtin);
            frames[i] = owners.reuse_code(&page, |phys, expected| {
                // SAFETY: keyed candidates are initialized immutable read-only frames.
                // The owner lock excludes final release and COW promotion.
                let resident = unsafe { &*((phys + offset) as *const [u8; PAGE]) };
                resident == expected
            });
            if frames[i].is_some() {
                shared[i] = true;
                misses -= 1;
            }
        }
    }

    // No ownership lock while allocating or copying. Each populated slot
    // owns exactly one retained reference or one new, private frame.
    if misses != 0 {
        if let Err(error) = frame::allocate_missing(frames) {
            for &phys in frames.iter().flatten() {
                release_user_frame(phys);
            }
            return Err(error);
        }
        for (i, bytes) in pages.iter().enumerate() {
            if !shared[i] {
                let phys = frames[i].unwrap();
                // SAFETY: this fresh frame is private and disjoint from
                // the kernel snapshot. Initialize all bytes before exposure.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        (phys + offset) as *mut u8,
                        PAGE,
                    );
                }
            }
        }
        if let Some((key, builtin)) = domain {
            let mut owners = SHARED_USER_FRAMES.lock();
            for (i, bytes) in pages.iter().enumerate() {
                if !shared[i] {
                    let page = CodePage::new(bytes, key, builtin);
                    shared[i] = owners.index_code(&page, frames[i].unwrap());
                }
            }
        }
    }

    // Every operation that could fail has finished. Each leaf takes its
    // reference, including unindexed frames when the weak index is full.
    for (i, phys) in frames.iter().enumerate() {
        let leaf_flags = if shared[i] {
            flags | COPY_ON_WRITE | COW_WRITE_DISABLED
        } else {
            flags
        };
        l1[first + i].set_addr(PhysAddr::new(phys.unwrap()), leaf_flags);
    }
    Ok(count)
}

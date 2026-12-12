//! Weak index for complete, authenticated, immutable executable pages.
//! Only the kernel ELF installer can publish frames. The index and ownership
//! counts are protected by the same lock. No entry keeps a page resident.
use super::FrameReferenceTable;

const WAYS: usize = 4;
const SETS: usize = 16384;
const SLOTS: usize = SETS * WAYS;

#[derive(Clone, Copy)]
pub(super) struct Entry {
    phys: u64,
    signer: [u8; 32],
    tag: u32,
    builtin: bool,
}

impl Entry {
    pub(super) const EMPTY: Self = Self {
        phys: 0,
        signer: [0; 32],
        tag: 0,
        builtin: false,
    };
}

pub(in crate::mem) struct CodePage<'a> {
    bytes: &'a [u8; 4096],
    signer: &'a [u8; 32],
    builtin: bool,
    tag: u32,
}

impl<'a> CodePage<'a> {
    pub(in crate::mem) fn new(bytes: &'a [u8; 4096], signer: &'a [u8; 32], builtin: bool) -> Self {
        // Sampling only selects candidates. Even a deliberately colliding
        // input must match the domain and all 4096 bytes before it is used.
        let mut tag = 0x9e37_79b9u32;
        for at in [0, 48, 512, 1024, 2048, 3072, 4000, 4092] {
            let word = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
            tag = (tag ^ word).wrapping_mul(0x85eb_ca6b).rotate_left(13);
        }
        Self {
            bytes,
            signer,
            builtin,
            tag,
        }
    }

    fn set(&self) -> core::ops::Range<usize> {
        let first = (self.tag as usize & (SETS - 1)) * WAYS;
        first..first + WAYS
    }
}

impl FrameReferenceTable {
    /// Retain one real mapping before dropping the caller's frame lock.
    pub(in crate::mem) fn reuse_code(
        &mut self,
        page: &CodePage<'_>,
        mut matches: impl FnMut(u64, &[u8; 4096]) -> bool,
    ) -> Option<u64> {
        let phys = self
            .code
            .get(page.set())?
            .iter()
            .find(|e| {
                e.phys != 0
                    && e.tag == page.tag
                    && e.builtin == page.builtin
                    && &e.signer == page.signer
                    && matches(e.phys, page.bytes)
            })?
            .phys;
        self.retain(phys).ok()?;
        Some(phys)
    }

    /// Publish a newly allocated and fully initialized frame. Refuse a full
    /// set or failed allocation without affecting the private mapping.
    pub(in crate::mem) fn index_code(&mut self, page: &CodePage<'_>, phys: u64) -> bool {
        if phys == 0 || phys & 4095 != 0 {
            return false;
        }
        if self.code.is_empty() {
            if self.code.try_reserve_exact(SLOTS).is_err() {
                return false;
            }
            self.code.resize(SLOTS, Entry::EMPTY);
        }
        let Some(slot) = page.set().find(|&i| self.code[i].phys == 0) else {
            return false;
        };
        let Ok(owner) = self.add_reference(phys) else {
            return false;
        };
        if self.slots[owner].refs != 2 || self.slots[owner].code_slot != 0 {
            self.release(phys);
            return false;
        }
        self.slots[owner].code_slot = (slot + 1) as u32;
        self.code[slot] = Entry {
            phys,
            signer: *page.signer,
            tag: page.tag,
            builtin: page.builtin,
        };
        true
    }
}

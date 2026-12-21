//! Scoped authority for edits to a retained, exclusively owned page-table root.
use super::{Kernel, Memory, Result};
use core::marker::PhantomData;

pub(crate) struct TableEdit<'owner> {
    table: u64,
    _owner: PhantomData<&'owner mut ()>,
    _not_send: PhantomData<*mut ()>,
}

impl<'owner> TableEdit<'owner> {
    /// # Safety
    /// `owner` must retain this root AND exclude all hierarchy/PTE writers for
    /// the borrow: either an unpublished physical root owner, or the VM table
    /// lock. A physical address, root pin alone, or caller-supplied value is not
    /// sufficient. Do not keep this authority after publishing an owned image.
    pub(crate) unsafe fn new<T: ?Sized>(table: u64, _owner: &'owner mut T) -> Result<Self> {
        if table == 0 || table & 4095 != 0 {
            return Err(Kernel::Memory(Memory::InvalidAddress));
        }
        Ok(Self {
            table,
            _owner: PhantomData,
            _not_send: PhantomData,
        })
    }
    pub(crate) fn table(&self) -> u64 {
        self.table
    }

    /// Fill unused leaves within one authorized RAM interval. Shared sources
    /// are provided only by the VM fault handler under process exclusion.
    /// Missing upper levels, retained leaves and COW stay with the general
    /// resolver. Speculative allocation failures stop the run.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn try_ram_run(
        &mut self,
        page: u64,
        pages: u64,
        write: bool,
        shared: Option<(&crate::mem::shared_memory::SharedMemory, u64)>,
    ) -> Result<u64> {
        use super::PageTableFlags as Flags;
        if pages == 0 {
            return Ok(0);
        }
        let bytes = pages.checked_mul(4096).ok_or(Kernel::InvalidParam)?;
        if super::check_user_mapping_range(self.table, page, bytes).is_err() {
            return Ok(0);
        }
        // Only supervisor direct-map addresses are accessed here. Publish
        // initialized frame with its final permissions in a single PTE write.
        let mut flags =
            Flags::PRESENT | Flags::USER_ACCESSIBLE | Flags::NO_EXECUTE | super::RESIDENT_RAM;
        if write {
            flags |= Flags::WRITABLE;
        }
        let installed = super::with_user_leaf_table(
            self.table,
            page,
            super::LeafLookup::PopulateRam,
            |l1, first| {
                // Never index the next table, even if a caller requests a longer run.
                let mut count = pages.min((512 - first) as u64) as usize;
                if let Some((memory, index)) = shared {
                    if !write || !super::frame::has_fault_headroom() {
                        return Ok(0);
                    }
                    let vacant = l1.iter_mut().skip(first).take(count).take_while(|e| e.is_unused());
                    return Ok(memory.install_write_run(index, vacant, |entry, frame| {
                        entry.set_addr(crate::arch::memory::PhysAddr::new(frame), flags);
                    }));
                }
                // Isolated reads stay sparse. Require two preceding resident,
                // read-only data leaves before allocating any extra frames.
                if !write && count > 1 && (first < 2 || (first - 2..first).any(|i| {
                    let prior = l1[i].flags();
                    !prior.contains(flags) || prior.intersects(Flags::WRITABLE | super::COPY_ON_WRITE)
                })) {
                    count = 1;
                }
                for i in 0..count {
                    let entry = &mut l1[first + i];
                    if !entry.is_unused() || (i == 1 && !super::frame::has_fault_headroom()) {
                        return Ok(i as u64);
                    }
                    match super::frame::allocate_zeroed_frame() {
                        Ok(frame) => entry.set_addr(frame.start_address(), flags),
                        Err(error) if i == 0 => return Err(error),
                        Err(_) => return Ok(i as u64),
                    }
                }
                Ok(count as u64)
            },
        )
        .unwrap_or(Ok(0))?;
        // No present translation was replaced. Invalidate the faulting
        // address locally before retrying the instruction.
        if installed != 0 {
            crate::mem::residency_native::transition_run(self.table, 0, flags.bits(), installed);
            super::flush_page_if_active(self.table, page);
        }
        Ok(installed)
    }

    pub(crate) fn map_segment(
        &mut self,
        address: u64,
        file_size: u64,
        memory_size: u64,
        source: &[u8],
        writable: bool,
        executable: bool,
    ) -> Result<()> {
        // SAFETY: construction binds this edit to retained root/exclusion.
        unsafe {
            super::map_and_copy_segment_to(
                self.table,
                address,
                file_size,
                memory_size,
                source,
                writable,
                executable,
                None,
            )
        }
    }

    /// For disjoint RX segments of an authorized, measured ELF snapshot.
    pub(crate) fn map_verified_readonly(
        &mut self,
        address: u64,
        memory_size: u64,
        source: &[u8],
        executable: bool,
        signer: &[u8; 32],
        builtin: bool,
    ) -> Result<()> {
        // SAFETY: identical root/exclusion requirements to map_segment.
        unsafe {
            super::map_and_copy_segment_to(
                self.table,
                address,
                source.len() as u64,
                memory_size,
                source,
                false,
                executable,
                Some((signer, builtin)),
            )
        }
    }
    pub(crate) fn map_frame(
        &mut self,
        address: u64,
        physical: u64,
        writable: bool,
        user_accessible: bool,
    ) -> Result<()> {
        // SAFETY: the same root/exclusion proof covers hierarchy allocation.
        unsafe {
            super::map_page_in_table(self.table, address, physical, writable, user_accessible)
        }
    }
}

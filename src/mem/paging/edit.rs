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

    /// Fill a prefix of unused leaves within one authorized private write
    /// interval. Missing tables, retained leaves and COW stay with the general
    /// resolver. Only failure to allocate the faulting page is fatal.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn try_zeroed_write(&mut self, page: u64, pages: u64) -> Result<u64> {
        use super::PageTableFlags as Flags;
        if pages == 0 {
            return Ok(0);
        }
        let bytes = pages.checked_mul(4096).ok_or(Kernel::InvalidParam)?;
        if super::check_user_mapping_range(self.table, page, bytes).is_err() {
            return Ok(0);
        }
        // Only supervisor direct-map addresses are accessed here. Publish
        // the zeroed frame with its final permissions in a single PTE write.
        let flags = Flags::PRESENT
            | Flags::USER_ACCESSIBLE
            | Flags::WRITABLE
            | Flags::NO_EXECUTE
            | super::RESIDENT_RAM;
        let mut installed = 0;
        for i in 0..pages {
            if i == 1 && !super::frame::has_fault_headroom() {
                break;
            }
            let address = page + i * 4096;
            let result =
                super::with_user_leaf_requiring(self.table, address, Flags::WRITABLE, |entry| {
                    if !entry.is_unused() {
                        return Ok(false);
                    }
                    let frame = super::frame::allocate_zeroed_frame()?;
                    entry.set_addr(frame.start_address(), flags);
                    super::record_user_leaf_change(self.table, Flags::empty(), flags);
                    Ok(true)
                });
            match result {
                Some(Ok(true)) => installed += 1,
                Some(Err(error)) if i == 0 => return Err(error),
                _ => break,
            }
        }
        // No present translation was replaced. Invalidate the faulting
        // address locally before retrying the instruction.
        if installed != 0 {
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

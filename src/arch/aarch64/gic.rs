//! GICv2 CPU-interface mechanism and direct-boot timer routing. The frontend
//! admits physical resources, or EL2 supplies only a virtual CPU interface.
use crate::percpu::hardware_id;
use core::{
    arch::asm,
    marker::PhantomData,
    ptr::{read_volatile, write_volatile},
};
#[cfg(not(mnu_arch_probe))]
use spin::Once;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidRange,
    InterruptsEnabled,
    WrongCpu,
    RegisterRejected,
}

/// Physical GICv2 resources admitted by an EL1 firmware frontend. A native
/// boot can route its local timer without acquiring any virtual IRQ channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(not(mnu_arch_probe))]
pub struct NativeTimer {
    pub distributor: u64,
    pub cpu_interface: u64,
    pub interrupt: u32,
}

#[cfg(not(mnu_arch_probe))]
static NATIVE_TIMER: Once<NativeTimer> = Once::new();

/// # Safety
/// The non-secure boot CPU exclusively owns these two distinct 4 KiB MMIO
/// pages and the banked PPI. No firmware, CPU or driver may program them
/// concurrently. Register this once, before entering the kernel.
#[cfg(not(mnu_arch_probe))]
pub unsafe fn install_native_timer(timer: NativeTimer) -> Result<(), Error> {
    if [timer.distributor, timer.cpu_interface]
        .into_iter()
        .any(|base| base == 0 || base & 4095 != 0 || base >= 1 << 48)
        || timer.distributor == timer.cpu_interface
        || !(16..32).contains(&timer.interrupt)
    {
        return Err(Error::InvalidRange);
    }
    let mut installed = false;
    NATIVE_TIMER.call_once(|| {
        installed = true;
        timer
    });
    if !installed {
        return Err(Error::RegisterRejected);
    }
    Ok(())
}

#[cfg(not(mnu_arch_probe))]
pub(crate) fn native_timer() -> Option<NativeTimer> {
    NATIVE_TIMER.get().copied()
}

/// # Safety
/// `base` is the admitted non-secure Distributor, mapped Device/RW. IRQs
/// remain masked, and the boot CPU exclusively owns the visible interrupts.
#[cfg(not(mnu_arch_probe))]
pub(crate) unsafe fn enable_timer_ppi(base: u64, interrupt: u32) -> Result<(), Error> {
    if crate::arch::interrupts::are_enabled() {
        return Err(Error::InterruptsEnabled);
    }
    // SAFETY: All offsets are architectural registers within that mapped page.
    let read = |offset| unsafe { read_volatile((base + offset) as *const u32) };
    let write = |offset, value| unsafe { write_volatile((base + offset) as *mut u32, value) };
    let timer_bit = 1 << interrupt;
    let banks = (read(4) & 31) + 1;
    for bank in 0..u64::from(banks) {
        let enabled = read(0x100 + bank * 4);
        let active = read(0x300 + bank * 4);
        let foreign_mask = if bank == 0 {
            0xffff_0000 & !timer_bit
        } else {
            u32::MAX
        };
        if enabled & foreign_mask != 0 || active != 0 {
            return Err(Error::RegisterRejected);
        }
    }
    let config_bit = 2 << ((interrupt - 16) * 2);
    write(0x180, timer_bit);
    write(0xc04, read(0xc04) & !config_bit);
    let offset = 0x400 + u64::from(interrupt / 4) * 4;
    let shift = (interrupt % 4) * 8;
    write(offset, (read(offset) & !(0xff << shift)) | (0x80 << shift));
    // Non-secure CTLR bit 0 enables Group 1 where grouping is supported.
    // The security configuration and interrupts owned by firmware are untouched.
    write(0, read(0) | 1);
    write(0x100, timer_bit);
    // SAFETY: Order Distributor writes before the CPU interface is enabled.
    unsafe { asm!("dsb sy", "isb", options(nostack, preserves_flags)) };
    if read(0) & 1 == 0 || read(0x100) & timer_bit == 0 || read(0xc04) & config_bit != 0 {
        write(0x180, timer_bit);
        return Err(Error::RegisterRejected);
    }
    Ok(())
}

/// A CPU-local, privately mapped GICC/GICV register bank. It cannot be sent to
/// another CPU or used as a device-discovery/physical interrupt-routing handle.
pub struct CpuInterface {
    base: u64,
    cpu: u64,
    _local: PhantomData<*mut ()>,
}

impl CpuInterface {
    /// # Safety
    /// Retain this CPU's assigned register bank at `base` for the entire
    /// interface lifetime, mapped privileged RW/Device/XN with IRQs masked.
    /// The range must be a CPU interface, never a Distributor or arbitrary RAM.
    pub unsafe fn new(base: u64, size: u64) -> Result<Self, Error> {
        if base == 0
            || base & 4095 != 0
            || !matches!(size, 4096 | mnu_abi::arm64_interrupts::CPU_INTERFACE_SIZE)
            || !super::memory::VirtAddr::is_canonical(base)
            || base
                .checked_add(size - 1)
                .is_none_or(|end| !super::memory::VirtAddr::is_canonical(end))
        {
            return Err(Error::InvalidRange);
        }
        if crate::arch::interrupts::are_enabled() {
            return Err(Error::InterruptsEnabled);
        }
        Ok(Self {
            base,
            cpu: hardware_id(),
            _local: PhantomData,
        })
    }

    fn check_cpu(&self) -> Result<(), Error> {
        if hardware_id() != self.cpu {
            return Err(Error::WrongCpu);
        }
        if crate::arch::interrupts::are_enabled() {
            return Err(Error::InterruptsEnabled);
        }
        Ok(())
    }

    fn read(&self, offset: u64) -> u32 {
        // SAFETY: Fixed architectural register offset in the retained bank.
        unsafe { read_volatile((self.base + offset) as *const u32) }
    }

    fn write(&mut self, offset: u64, value: u32) {
        // SAFETY: Fixed architectural register offset in the retained bank.
        unsafe { write_volatile((self.base + offset) as *mut u32, value) };
    }

    /// Enable this CPU's interface with combined priority-drop/deactivation.
    /// In the virtual interface the native Domain receives Group 0 interrupts;
    /// EL2 controls their assignment and physical routing, not this register.
    pub fn enable(&mut self) -> Result<(), Error> {
        self.check_cpu()?;
        self.write(4, 0xff); // PMR
        self.write(8, 0); // BPR (hardware may clamp the implemented priority bits)
        self.write(0, 1); // CTLR, EOImode=0
        unsafe { asm!("dsb sy", "isb", options(nostack, preserves_flags)) };
        if self.read(0) & ((1 << 9) | 1) != 1 {
            return Err(Error::RegisterRejected);
        }
        Ok(())
    }

    pub fn acknowledge(&mut self) -> Result<Option<Pending<'_>>, Error> {
        self.check_cpu()?;
        let acknowledgement = self.read(12);
        if acknowledgement & 1023 >= 1020 {
            // Special/spurious IDs must not receive EOIR writes.
            return Ok(None);
        }
        Ok(Some(Pending {
            interface: self,
            acknowledgement,
        }))
    }
}

/// The complete IAR token is retained, including an SGI's source CPU bits.
/// Complete before scheduling; no other CPU may finish this bank's interrupt.
#[must_use = "complete the acknowledged interrupt before scheduling"]
pub struct Pending<'a> {
    interface: &'a mut CpuInterface,
    acknowledgement: u32,
}

impl Pending<'_> {
    pub fn interrupt(&self) -> u32 {
        self.acknowledgement & 1023
    }

    pub fn complete(self) -> Result<(), Error> {
        self.interface.check_cpu()?;
        // Complete device/timer/shared-memory effects before deactivation.
        unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
        self.interface.write(16, self.acknowledgement);
        unsafe { asm!("dsb sy", "isb", options(nostack, preserves_flags)) };
        Ok(())
    }
}

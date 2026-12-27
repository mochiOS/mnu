//! Invoke a firmware-defined transition. Only the boot loader chooses the
//! register and payload. No arbitrary port authority is delegated to callers.
use crate::capability::Capability;
use mnu_abi::boot::{BOOT_FEATURE_HYPERVISOR_DOMAIN, BOOT_FEATURE_PLATFORM_POWER};
use mnu_abi::status::Error;

pub(super) fn request(operation: u64, mode: u64, deadline_ms: u64) -> u64 {
    transition(operation, mode, deadline_ms).map_or_else(Error::into_raw, |()| mnu_abi::SUCCESS)
}

fn transition(operation: u64, mode: u64, deadline_ms: u64) -> Result<(), Error> {
    let name = match operation {
        1 => "power.shutdown",
        2 => "power.reboot",
        _ => return Err(Error::InvalidArgument),
    };
    if mode > 1 {
        return Err(Error::InvalidArgument);
    }
    let authority = Capability::from_str(name).ok_or(Error::AccessDenied)?;
    if !super::security::caller_has_any_capability(&[authority]) {
        return Err(Error::AccessDenied);
    }
    let info = crate::smp::boot_info().ok_or(Error::NotReady)?;
    let power = info.power;
    if crate::hypervisor_guest::is_active()
        || info.feature_flags & BOOT_FEATURE_HYPERVISOR_DOMAIN != 0
        || info.feature_flags & BOOT_FEATURE_PLATFORM_POWER == 0
        || !power.valid()
        || (operation == 1 && power.sleep_port == 0)
        || (operation == 2 && power.reset_port == 0)
    {
        return Err(Error::Unsupported);
    }
    if mode == 0 {
        return Ok(());
    }
    // Reject delayed dispatch after the storage service has resumed. Leave
    // at least one second for firmware to complete the transition.
    let now = super::time::monotonic_nanoseconds() / 1_000_000;
    if now == 0 || deadline_ms.saturating_sub(now) < 1_000 {
        return Err(Error::NotReady);
    }
    // SAFETY: native boot owns the firmware-declared register. Preserve
    // unrelated PM1 control bits; never carry a previous sleep type forward.
    unsafe {
        if operation == 1 {
            let control = crate::arch::port_io::read(power.sleep_port, 2)?;
            let sleep = (control & !(0xf << 10)) | (u64::from(power.sleep_type) << 10) | (1 << 13);
            crate::arch::port_io::write(power.sleep_port, sleep, 2)?;
        } else {
            crate::arch::port_io::write(power.reset_port, power.reset_value.into(), 1)?;
        }
    }
    // Returning from a write alone does not certify a successful transition.
    Err(Error::BackingFailure)
}

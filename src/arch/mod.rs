//! CPU mechanisms selected at compile time. Product and device policy do not
//! belong here; shared kernel code must not depend on an instruction set.

#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
mod selected;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64/mod.rs"]
mod selected;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("mnu does not yet provide CPU primitives for this architecture");

#[cfg(any(target_arch = "aarch64", not(mnu_arch_probe)))]
pub use selected::cpu;
#[cfg(any(target_arch = "aarch64", not(mnu_arch_probe)))]
pub use selected::smp;
#[cfg(all(target_arch = "x86_64", not(mnu_arch_probe)))]
pub(crate) use selected::sha256::digest as accelerated_sha256;
#[cfg(any(target_arch = "aarch64", mnu_arch_probe))]
pub(crate) fn accelerated_sha256(_bytes: &[u8]) -> Option<[u8; 32]> {
    None
}

pub use selected::context;
pub use selected::exception;
pub use selected::fp;
#[cfg(target_arch = "aarch64")]
pub use selected::gic;
#[cfg(target_arch = "aarch64")]
pub use selected::timer;
pub use selected::tls;
pub use selected::thread;
pub use selected::upcall;
#[cfg(not(mnu_arch_probe))]
pub use selected::port_io;
pub mod counter;
pub mod hypercall;
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", not(mnu_arch_probe))
))]
pub use selected::memory;
#[cfg(target_arch = "aarch64")]
pub use selected::paging;
#[cfg(target_arch = "aarch64")]
pub use selected::usermode;

pub mod interrupts;
pub use selected::{stack_pointer, wait_for_interrupt};

/// Stop this CPU without allowing normal interrupt handlers to resume work.
pub fn halt() -> ! {
    interrupts::disable();
    loop {
        wait_for_interrupt();
    }
}

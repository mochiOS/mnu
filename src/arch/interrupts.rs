//! Local maskable interrupt control. This is not an inter-CPU memory barrier.

pub use super::selected::interrupts::{are_enabled, disable, enable};

/// Run a closure with local interrupts disabled, retaining the entry state.
/// The closure must not enable interrupts itself. Nested calls are supported.
#[inline]
pub fn without_interrupts<F: FnOnce() -> R, R>(f: F) -> R {
    let enabled = are_enabled();
    if enabled {
        disable();
    }
    let result = f();
    if enabled {
        enable();
    }
    result
}

/// The idle thread owns the local interrupt mask. On x86, keep wake IPIs
/// pending from the ready-queue check through the transition into halt.
#[inline]
pub(crate) fn idle_once(schedule: impl FnOnce() -> bool) {
    #[cfg(target_arch = "x86_64")]
    {
        disable();
        if schedule() {
            enable();
        } else {
            super::selected::interrupts::enable_and_wait();
        }
    }
    #[cfg(target_arch = "aarch64")]
    if !schedule() {
        super::wait_for_interrupt();
    }
}

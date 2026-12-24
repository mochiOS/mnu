//! VM 向けのアドレスと記述子。共通の論理フラグを AArch64 のハードウェアビットに符号化する。
/// プロセスが TTBR0 を置き換えてもカーネル割り当ては TTBR1 に残す。
pub const KERNEL_HEAP_START: usize = 0xffff_8800_0000_0000;
mod address;
mod control;
pub mod paging;
pub use address::{PhysAddr, VirtAddr};
pub use control::{
    activate_kernel_root, activate_user_root, active_kernel_root, active_user_root,
    flush_all_local, flush_page_local, is_root_active,
};
pub(crate) use control::current_guest_physical;

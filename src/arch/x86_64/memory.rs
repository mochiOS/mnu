//! アーキテクチャ境界で公開するアドレスとページテーブル型。共通 VM の所有権・裏付け処理はこの境界を介して使う。
/// x86 KPTI で既存のカーネルルートのヒープ配置を維持する。
pub const KERNEL_HEAP_START: usize = 0x4444_4444_0000;
pub use x86_64::structures::paging;
pub use x86_64::{PhysAddr, VirtAddr};

use paging::{PhysFrame, Size4KiB};
use x86_64::registers::control::{Cr3, Cr3Flags};

/// x86 は特権とユーザーの両変換に単一ルートを使う。
pub fn active_kernel_root() -> PhysFrame<Size4KiB> {
    Cr3::read().0
}

pub fn active_user_root() -> PhysFrame<Size4KiB> {
    Cr3::read().0
}

pub fn is_root_active(physical: u64) -> bool {
    active_user_root().start_address().as_u64() == physical
}

/// # 安全条件
/// ルートは実行中のコード、スタック、必要な全カーネル範囲をマップすること。VM が所有権と同時利用を管理する。
pub unsafe fn activate_user_root(frame: PhysFrame<Size4KiB>) {
    unsafe { Cr3::write(frame, Cr3Flags::empty()) };
}

/// # 安全条件
/// マッピングと寿命の要件は activate_user_root と同じ。
pub unsafe fn activate_kernel_root(frame: PhysFrame<Size4KiB>) {
    unsafe { activate_user_root(frame) };
}

pub fn flush_page_local(address: VirtAddr) {
    x86_64::instructions::tlb::flush(address);
}

/// グローバルマッピングとキャッシュ済み PCID を含む。割り込みを禁止し、CPU の変換状態を固定して呼ぶこと。
pub fn flush_all_local() {
    unsafe {
        let flags: u64;
        core::arch::asm!("mov {}, cr4", out(reg) flags, options(nostack, preserves_flags));
        core::arch::asm!("mov cr4, {}", in(reg) (flags ^ (1u64 << 7)), options(nostack, preserves_flags));
        core::arch::asm!("mov cr4, {}", in(reg) flags, options(nostack, preserves_flags));
    }
}

//! 共通 CPU 機構の x86_64 実装。

#[cfg(not(mnu_arch_probe))]
pub mod cpu;
#[cfg(not(mnu_arch_probe))]
pub mod smp;
#[cfg(not(mnu_arch_probe))]
pub(crate) mod sha256;
pub mod context;
pub mod counter;
pub mod hypercall;
pub mod exception;
pub mod fp;
pub mod tls;
pub mod thread;
pub mod upcall;
#[cfg(not(mnu_arch_probe))]
pub mod port_io;
#[cfg(not(mnu_arch_probe))]
pub mod memory;

pub mod interrupts {
    use core::arch::asm;

    #[inline]
    pub fn are_enabled() -> bool {
        let flags: u64;
        // push と pop を対にし、RFLAGS を変更せず読む。
        unsafe {
            asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags));
        }
        flags & (1 << 9) != 0
    }

    #[inline]
    pub fn disable() {
        // カーネル特権で実行し、従来の x86_64 クレート同様にコンパイラーのメモリ障壁を維持する。
        unsafe {
            asm!("cli", options(nostack, preserves_flags));
        }
    }

    #[inline]
    pub fn enable() {
        // ローカル CPU の割り込みフラグはカーネルが管理する。
        unsafe {
            asm!("sti", options(nostack, preserves_flags));
        }
    }

    /// ローカル割り込みを禁止してアイドルに入る。STI は次の HLT まで割り込み配送を遅らせるため、保留中の起床通知で停止が解除される。
    #[inline]
    pub(crate) fn enable_and_wait() {
        // カーネルのアイドルループが IF を管理する。2 命令を同じブロックに置き、別の処理が挟まるのを防ぐ。
        unsafe {
            asm!("sti", "hlt", options(nostack, preserves_flags));
        }
    }
}

/// CPU 割り込みを待つ。マスクの管理は呼び出し元が行う。
#[inline]
pub fn wait_for_interrupt() {
    // 特権カーネルで実行し、呼び出し元が IF を管理する。
    unsafe {
        core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

#[inline]
pub fn stack_pointer() -> u64 {
    let value;
    // RSP の読み取りはスタック変更やメモリアクセスを伴わない。
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

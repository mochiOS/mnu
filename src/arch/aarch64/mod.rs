//! 特権カーネル用の AArch64 CPU 基本操作。コントローラ探索、IRQ 経路、例外ベクター設定は別に行う。

pub mod cpu;
pub mod smp;
pub mod context;
pub mod counter;
pub mod hypercall;
pub mod exception;
pub mod fp;
pub mod gic;
pub mod tls;
pub mod thread;
pub mod timer;
pub mod memory;
pub mod paging;
pub mod usermode;
pub mod upcall;
#[cfg(not(mnu_arch_probe))]
pub mod port_io;

pub mod interrupts {
    use core::arch::asm;

    /// 通常 IRQ が許可されているか（PSTATE.I == 0）。デバッグ、SError、FIQ のマスクは変えない。
    #[inline]
    pub fn are_enabled() -> bool {
        let daif: u64;
        // カーネルの特権レベルで DAIF を読む。
        unsafe {
            asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack, preserves_flags));
        }
        daif & (1 << 7) == 0
    }

    #[inline]
    pub fn disable() {
        // 現 CPU の IRQ マスクだけを変える。nomem を省き、境界を越えたメモリ操作の並べ替えを防ぐ。
        unsafe {
            asm!("msr daifset, #2", options(nostack, preserves_flags));
        }
    }

    #[inline]
    pub fn enable() {
        // 現 CPU の IRQ マスクだけを変更し、他の DAIF フィールド、特権、復帰状態を保つ。
        unsafe {
            asm!("msr daifclr, #2", options(nostack, preserves_flags));
        }
    }
}

/// 割り込みを待つ。不要な復帰もあるため処理の有無を再確認すること。IRQ 許可と起床通知の取りこぼし防止は呼び出し側が担う。
#[inline]
pub fn wait_for_interrupt() {
    // 特権カーネルでポインタを使わず WFI を実行する。
    unsafe {
        core::arch::asm!("wfi", options(nostack, preserves_flags));
    }
}

#[inline]
pub fn stack_pointer() -> u64 {
    let value;
    // SP の読み取りにスタック変更やメモリアクセスは伴わない。
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

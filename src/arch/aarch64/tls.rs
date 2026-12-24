//! EL1 の CPU 固有状態から独立した Variant-I ユーザースレッドポインタ。
use core::arch::asm;

/// # 安全条件
/// 選択スレッドの CPU で EL1 から実行する。base をそのユーザー空間で検証し、スケジュールを禁止すること。
pub unsafe fn write_user_base(base: u64) {
    // 現 CPU の EL0 向け TLS だけを更新する。TPIDR_EL1 と例外スタックにユーザー値を使わない。
    unsafe {
        asm!("msr tpidr_el0, {}", in(reg) base, options(nostack, preserves_flags));
    }
}

/// # 安全条件
/// 対象 CPU の EL1 で移動とコンテキスト変更を禁止して実行する。
pub unsafe fn read_user_base() -> u64 {
    let value;
    // TLS の読み取りはユーザー指定アドレスを参照しない。
    unsafe {
        asm!("mrs {}, tpidr_el0", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

//! ローカルのマスク可能割り込みを制御する。CPU 間のメモリ障壁としては使えない。

pub use super::selected::interrupts::{are_enabled, disable, enable};

/// 元の割り込み状態を保ち、ローカル割り込みを禁止してクロージャを実行する。入れ子は許すが、内部で割り込みを許可してはならない。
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

/// アイドルスレッドがローカル割り込みマスクを管理する。x86 では実行待ちキュー確認から停止に入るまで起床 IPI を保留する。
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

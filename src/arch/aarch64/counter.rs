//! ARM 仮想カウンター。EL2 がオフセットと EL1 のアクセスを提供する。実時刻の起点とタイマー IRQ 経路は別に扱う。
use crate::arch::counter::{ClockInfo, ClockSource};
use core::arch::asm;

pub fn frequency_hz() -> u64 {
    let value;
    // 起動時の取り決めにより EL1 から CNTFRQ_EL0 を読める。
    unsafe {
        asm!("mrs {}, cntfrq_el0", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

pub fn initialize() -> ClockInfo {
    let frequency_khz = u32::try_from(frequency_hz() / 1000)
        .ok()
        .filter(|value| *value != 0);
    ClockInfo {
        // 旧フラグは x86 命令専用。
        invariant_tsc: false,
        rdtscp: false,
        frequency_khz: frequency_khz.unwrap_or(0),
        source: if frequency_khz.is_some() {
            ClockSource::ArchitectedCounter
        } else {
            ClockSource::Unavailable
        },
    }
}

#[inline]
pub fn timestamp() -> u64 {
    let value;
    // EL1 で読み取りのみを行い、ISB で命令実行との順序を保証する。代替の時計や時刻は仮定しない。
    unsafe {
        asm!("isb", "mrs {}, cntvct_el0", out(reg) value, options(nostack, preserves_flags));
    }
    value
}

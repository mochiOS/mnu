//! 順序を保証した CPU カウンター。周波数の取得元を明示し、デバイスタイマーとユーザー時計の方針は別に扱う。

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ClockSource {
    Unavailable = 0,
    HypervisorVirtual = 1,
    CpuidCrystal = 2,
    ArchitectedCounter = 3,
}

impl ClockSource {
    pub(crate) fn from_raw(value: u8) -> Self {
        match value {
            1 => Self::HypervisorVirtual,
            2 => Self::CpuidCrystal,
            3 => Self::ArchitectedCounter,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockInfo {
    /// x86 命令の属性。ARM カウンターでは両方とも偽。
    pub invariant_tsc: bool,
    pub rdtscp: bool,
    /// 較正したカウンター周波数を kHz で示す。ゼロは較正不可。実時刻の起点やスケジューラの割り込み周波数とは別の値。
    pub frequency_khz: u32,
    pub source: ClockSource,
}

#[cfg(target_arch = "aarch64")]
pub use super::selected::counter::frequency_hz;
pub use super::selected::counter::{initialize, timestamp};

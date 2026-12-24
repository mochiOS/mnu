//! 起動時の UTC と経過ティックから実時刻を求める。

use super::{RealtimeError, get_ticks};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static REALTIME_VALID: AtomicBool = AtomicBool::new(false);
static REALTIME_BASE_SECONDS: AtomicU64 = AtomicU64::new(0);
static REALTIME_BASE_TICKS: AtomicU64 = AtomicU64::new(0);

/// 基準値を両方設定してから、他の CPU に時刻の読み取りを許可する。
pub fn initialize_realtime() -> Result<(), RealtimeError> {
    let seconds = boot_seconds()?;

    REALTIME_BASE_SECONDS.store(seconds, Ordering::Release);
    REALTIME_BASE_TICKS.store(get_ticks(), Ordering::Release);
    REALTIME_VALID.store(true, Ordering::Release);
    Ok(())
}

pub fn realtime() -> Result<(u64, u64), RealtimeError> {
    if !REALTIME_VALID.load(Ordering::Acquire) {
        return Err(RealtimeError::Unavailable);
    }

    let ticks_per_second = crate::interrupt::timer::ticks_per_second();
    if ticks_per_second == 0 {
        return Err(RealtimeError::Unavailable);
    }

    let elapsed = get_ticks().saturating_sub(REALTIME_BASE_TICKS.load(Ordering::Acquire));
    let seconds = REALTIME_BASE_SECONDS
        .load(Ordering::Acquire)
        .saturating_add(elapsed / ticks_per_second);
    let nanoseconds = (elapsed % ticks_per_second)
        .saturating_mul(crate::interrupt::timer::tick_ms())
        .saturating_mul(1_000_000);

    Ok((seconds, nanoseconds))
}

fn boot_seconds() -> Result<u64, RealtimeError> {
    if crate::hypervisor_guest::is_active() {
        return crate::hypervisor_guest::realtime_seconds().ok_or(RealtimeError::Unavailable);
    }

    if let Some(read_utc) = crate::platform::take_boot_realtime() {
        return read_utc().ok_or(RealtimeError::Unavailable);
    }

    let date = crate::cpu::rtc_utc().ok_or(RealtimeError::Unavailable)?;
    mnu_time_core::unix_seconds(date).map_err(|error| match error {
        mnu_time_core::Error::InvalidDate => RealtimeError::InvalidDate,
        mnu_time_core::Error::InvalidYear => RealtimeError::InvalidYear,
    })
}

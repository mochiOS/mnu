//! 時間関連システムコール

mod realtime;
pub use realtime::{initialize_realtime, realtime};

use super::types::SUCCESS;
use crate::interrupt::spinlock::SpinLock;
use crate::task::ThreadId;
use core::sync::atomic::{AtomicU64, Ordering};
use mnu_abi::status::Error;

const NO_DEADLINE: u64 = u64::MAX;

pub(super) struct DeadlineHint(AtomicU64);

impl DeadlineHint {
    pub const fn new() -> Self {
        Self(AtomicU64::new(NO_DEADLINE))
    }

    pub fn note(&self, deadline: u64) {
        self.0.fetch_min(deadline, Ordering::Release);
    }

    pub fn is_due(&self, now: u64) -> bool {
        now >= self.0.load(Ordering::Acquire)
    }

    /// キューのロックを保持したまま、走査で求めた最短期限を設定する。
    pub fn replace_after_scan(&self, deadline: u64) {
        self.0.store(deadline, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealtimeError {
    Unavailable,
    InvalidDate,
    InvalidYear,
}

#[derive(Clone, Copy)]
struct SleepEntry {
    tid: ThreadId,
    wake_tick: u64,
}

const MAX_SLEEPERS: usize = crate::task::ThreadQueue::MAX_THREADS;
static SLEEP_QUEUE: SpinLock<[Option<SleepEntry>; MAX_SLEEPERS]> =
    SpinLock::new([None; MAX_SLEEPERS]);
static NEXT_SLEEP_DEADLINE: DeadlineHint = DeadlineHint::new();

fn store_sleep_entry(slot: &mut Option<SleepEntry>, entry: SleepEntry) {
    *slot = Some(entry);
    NEXT_SLEEP_DEADLINE.note(entry.wake_tick);
}

fn register_sleep_entry(tid: ThreadId, wake_tick: u64) -> bool {
    let mut queue = SLEEP_QUEUE.lock();

    // 同じスレッドの期限を優先して更新し、重複登録を防ぐ。
    let index = queue
        .iter()
        .position(|slot| slot.is_some_and(|entry| entry.tid == tid))
        .or_else(|| queue.iter().position(Option::is_none));
    let Some(index) = index else {
        return false;
    };

    store_sleep_entry(&mut queue[index], SleepEntry { tid, wake_tick });
    true
}

pub(crate) fn arm_thread_deadline(tid: ThreadId, wake_tick: u64) -> bool {
    register_sleep_entry(tid, wake_tick)
}

pub(crate) fn disarm_thread_deadline(tid: ThreadId) {
    let mut queue = SLEEP_QUEUE.lock();

    for slot in queue
        .iter_mut()
        .filter(|slot| slot.is_some_and(|entry| entry.tid == tid))
    {
        *slot = None;
    }
}

pub fn wake_due_sleepers(now_tick: u64) {
    #[cfg(feature = "performance-instrumentation")]
    let started = crate::performance::timestamp();
    if !NEXT_SLEEP_DEADLINE.is_due(now_tick) {
        #[cfg(feature = "performance-instrumentation")]
        crate::performance::record_timer_queue_check(
            crate::performance::TimerQueueKind::Sleep,
            started,
            false,
            0,
        );
        return;
    }

    let wake_count = wake_due_sleepers_slow(now_tick);
    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = wake_count;
    #[cfg(feature = "performance-instrumentation")]
    crate::performance::record_timer_queue_check(
        crate::performance::TimerQueueKind::Sleep,
        started,
        true,
        wake_count,
    );
}

#[cold]
#[inline(never)]
fn wake_due_sleepers_slow(now_tick: u64) -> usize {
    let mut wake_list = [None; MAX_SLEEPERS];
    let wake_count = collect_due_sleepers(now_tick, &mut wake_list);

    // 起床処理がスレッドキューを取得する前に、休眠キューを解放しておく。
    for tid in wake_list.iter().take(wake_count).flatten() {
        crate::task::wake_registered_waiter(*tid);
    }

    wake_count
}

fn collect_due_sleepers(now_tick: u64, wake_list: &mut [Option<ThreadId>; MAX_SLEEPERS]) -> usize {
    let mut queue = SLEEP_QUEUE.lock();
    let mut next_deadline = NO_DEADLINE;
    let mut count = 0;

    // 休眠キューと起床リストは同じ容量で、各スロットから最大一件を取り出す。
    for slot in queue.iter_mut() {
        let Some(tid) = take_due_sleeper(slot, now_tick, &mut next_deadline) else {
            continue;
        };
        wake_list[count] = Some(tid);
        count += 1;
    }

    NEXT_SLEEP_DEADLINE.replace_after_scan(next_deadline);
    count
}

fn take_due_sleeper(slot: &mut Option<SleepEntry>, now: u64, next: &mut u64) -> Option<ThreadId> {
    let entry = (*slot)?;
    if entry.wake_tick > now {
        *next = (*next).min(entry.wake_tick);
        return None;
    }

    *slot = None;
    Some(entry.tid)
}

/// GetTicksシステムコール
///
/// カーネル起動からのティック数を取得
///
/// # 戻り値
/// ティック数
pub fn get_ticks() -> u64 {
    crate::interrupt::timer::get_ticks()
}

pub(crate) fn monotonic_nanoseconds() -> u64 {
    let ticks_per_second = crate::interrupt::timer::ticks_per_second();
    if ticks_per_second == 0 {
        return 0;
    }
    ((u128::from(get_ticks()) * 1_000_000_000u128) / u128::from(ticks_per_second))
        .min(u128::from(u64::MAX)) as u64
}

pub(crate) fn monotonic_deadline_tick(deadline_nanoseconds: u64) -> u64 {
    let ticks_per_second = crate::interrupt::timer::ticks_per_second();
    if ticks_per_second == 0 {
        return get_ticks();
    }
    let numerator = u128::from(deadline_nanoseconds) * u128::from(ticks_per_second);
    numerator
        .div_ceil(1_000_000_000u128)
        .min(u128::from(u64::MAX)) as u64
}

/// 保護対象の時刻を読み取らず、時計の分解能だけを返す。
pub fn clock_describe(clock: u64, info_ptr: u64, info_len: u64) -> u64 {
    if mnu_abi::ClockId::from_raw(clock).is_none()
        || info_len != core::mem::size_of::<mnu_abi::ClockInfo>() as u64
    {
        return Error::InvalidArgument.into_raw();
    }
    if info_ptr == 0 {
        return Error::InvalidAddress.into_raw();
    }
    // 実時刻の補間も実行時間の計測も、同じタイマーのティックを単位とする。
    let Some(quantum) = crate::interrupt::timer::tick_ms()
        .checked_mul(1_000_000)
        .filter(|quantum| *quantum != 0)
    else {
        return Error::NotReady.into_raw();
    };
    match crate::syscall::copy_to_user_native(info_ptr, &quantum.to_le_bytes()) {
        Ok(()) => SUCCESS,
        Err(error) => error.into_raw(),
    }
}

/// ClockInstant を読み取る。実時刻の取得には SystemTimeRead が必要。
/// POSIX の時計 ID と timespec の変換はユーザー空間で行う。
pub fn clock_read(clock: u64, instant_ptr: u64) -> u64 {
    let Some(clock) = mnu_abi::ClockId::from_raw(clock) else {
        return Error::InvalidArgument.into_raw();
    };
    if instant_ptr == 0
        || !crate::syscall::validate_user_ptr(
            instant_ptr,
            core::mem::size_of::<mnu_abi::ClockInstant>() as u64,
        )
    {
        return Error::InvalidAddress.into_raw();
    }

    if clock == mnu_abi::ClockId::Realtime
        && !crate::syscall::security::caller_has_any_capability(&[
            crate::capability::Capability::SystemTimeRead,
        ])
    {
        return Error::AccessDenied.into_raw();
    }

    let ticks_per_second = crate::interrupt::timer::ticks_per_second();
    if ticks_per_second == 0 {
        return Error::NotReady.into_raw();
    }

    let Some((seconds, nanoseconds)) = sample_clock(clock, ticks_per_second) else {
        return Error::NotReady.into_raw();
    };

    let mut bytes = [0u8; core::mem::size_of::<mnu_abi::ClockInstant>()];
    bytes[..8].copy_from_slice(&seconds.to_le_bytes());
    bytes[8..12].copy_from_slice(&(nanoseconds as u32).to_le_bytes());
    match crate::syscall::copy_to_user_native(instant_ptr, &bytes) {
        Ok(()) => SUCCESS,
        Err(error) => error.into_raw(),
    }
}

fn sample_clock(clock: mnu_abi::ClockId, ticks_per_second: u64) -> Option<(u64, u64)> {
    let ticks = match clock {
        mnu_abi::ClockId::Monotonic => get_ticks(),
        mnu_abi::ClockId::ThreadCpu => {
            crate::task::with_thread(crate::task::current_thread_id()?, |thread| {
                thread.cpu_ticks()
            })?
        }
        mnu_abi::ClockId::ProcessCpu => {
            crate::task::with_thread(crate::task::current_thread_id()?, |thread| {
                thread.process_cpu_ticks()
            })??
        }
        mnu_abi::ClockId::Realtime => return realtime().ok(),
    };

    let seconds = ticks / ticks_per_second;
    let nanoseconds = (ticks % ticks_per_second)
        .saturating_mul(crate::interrupt::timer::tick_ms())
        .saturating_mul(1_000_000);

    Some((seconds, nanoseconds))
}

/// SleepUntilシステムコール
///
/// 指定されたティック数まで待機する
///
/// # 引数
/// - `ticks`: 待機する絶対ティック数
///
/// # 戻り値
/// 互換層の errno に変換せず、カーネルのエラーを返す。
pub fn sleep_until(ticks: u64) -> Result<(), Error> {
    if get_ticks() >= ticks {
        return Ok(());
    }

    let current_tid = match crate::task::current_thread_id() {
        Some(tid) => tid,
        None => return Err(Error::NotReady),
    };

    crate::arch::interrupts::without_interrupts(|| {
        if !register_sleep_entry(current_tid, ticks) {
            return Err(Error::ResourceUnavailable);
        }
        // IPC や別の通知で期限前に起きた場合も再び待機する。
        // 実行可能なまま yield を繰り返すと時計を進める CPU を占有し得る。
        // 期限確認と休眠の間に届いた通知はキューのロック下で消費する。
        while get_ticks() < ticks {
            if crate::task::sleep_thread_unless_woken(current_tid) {
                crate::task::yield_now();
            }
        }
        disarm_thread_deadline(current_tid);
        Ok(())
    })
}

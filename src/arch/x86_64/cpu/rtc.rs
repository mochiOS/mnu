//! CMOS を介した実時計の読み取り。

use spin::Mutex;

static CMOS_LOCK: Mutex<()> = Mutex::new(());

#[inline]
fn cmos_read(reg: u8) -> u8 {
    use x86_64::instructions::port::Port;
    unsafe {
        let mut index = Port::<u8>::new(0x70);
        let mut data = Port::<u8>::new(0x71);
        index.write(0x80 | reg);
        data.read()
    }
}

#[inline]
fn bcd_to_bin(v: u8) -> u8 {
    (v & 0x0f) + ((v >> 4) * 10)
}

pub use mnu_time_core::UtcDateTime as RtcDateTime;

#[derive(Clone, Copy, PartialEq, Eq)]
struct RawRtcDateTime {
    second: u8,
    minute: u8,
    hour: u8,
    day: u8,
    month: u8,
    year: u8,
    century: u8,
    register_b: u8,
}

fn read_raw_rtc() -> RawRtcDateTime {
    RawRtcDateTime {
        second: cmos_read(0x00),
        minute: cmos_read(0x02),
        hour: cmos_read(0x04),
        day: cmos_read(0x07),
        month: cmos_read(0x08),
        year: cmos_read(0x09),
        century: cmos_read(0x32),
        register_b: cmos_read(0x0b),
    }
}

fn wait_for_rtc_update() -> bool {
    const POLL_LIMIT: usize = 1_000_000;

    (0..POLL_LIMIT).any(|_| rtc_ready())
}

fn rtc_ready() -> bool {
    if (cmos_read(0x0a) & 0x80) == 0 {
        return true;
    }

    core::hint::spin_loop();
    false
}

/// QEMU の実時計は UTC 設定。暦としての妥当性は時刻管理側で検査する。
pub fn rtc_utc() -> Option<RtcDateTime> {
    let _guard = CMOS_LOCK.lock();
    stable_snapshot().map(decode_snapshot)
}

fn stable_snapshot() -> Option<RawRtcDateTime> {
    let mut attempts = 4;

    // 更新待ちの時間切れは即座に失敗とし、読み取り値が異なる場合だけ再試行する。
    let mut snapshot = None;
    while attempts > 0 && snapshot.is_none() {
        let first = wait_for_rtc_update().then(read_raw_rtc)?;
        let second = wait_for_rtc_update().then(read_raw_rtc)?;
        snapshot = (first == second).then_some(first);
        attempts -= 1;
    }

    snapshot
}

fn decode_snapshot(mut raw: RawRtcDateTime) -> RtcDateTime {
    let binary = (raw.register_b & 0x04) != 0;
    let hour_24 = (raw.register_b & 0x02) != 0;
    let pm = (raw.hour & 0x80) != 0;
    raw.hour &= 0x7f;

    if !binary {
        raw.second = bcd_to_bin(raw.second);
        raw.minute = bcd_to_bin(raw.minute);
        raw.hour = bcd_to_bin(raw.hour);
        raw.day = bcd_to_bin(raw.day);
        raw.month = bcd_to_bin(raw.month);
        raw.year = bcd_to_bin(raw.year);
        raw.century = bcd_to_bin(raw.century);
    }
    if !hour_24 {
        raw.hour = (raw.hour % 12) + if pm { 12 } else { 0 };
    }

    let year = if (19..=99).contains(&raw.century) {
        u16::from(raw.century) * 100 + u16::from(raw.year)
    } else if raw.year >= 70 {
        1900 + u16::from(raw.year)
    } else {
        2000 + u16::from(raw.year)
    };

    RtcDateTime {
        year,
        month: raw.month,
        day: raw.day,
        hour: raw.hour,
        minute: raw.minute,
        second: raw.second,
    }
}

pub(super) fn rtc_entropy_u64() -> u64 {
    let _guard = CMOS_LOCK.lock();
    while (cmos_read(0x0A) & 0x80) != 0 {
        core::hint::spin_loop();
    }

    let mut sec = cmos_read(0x00);
    let mut min = cmos_read(0x02);
    let mut hour = cmos_read(0x04);
    let mut day = cmos_read(0x07);
    let mut mon = cmos_read(0x08);
    let mut year = cmos_read(0x09);
    let reg_b = cmos_read(0x0B);

    if (reg_b & 0x04) == 0 {
        sec = bcd_to_bin(sec);
        min = bcd_to_bin(min);
        hour = bcd_to_bin(hour & 0x7f);
        day = bcd_to_bin(day);
        mon = bcd_to_bin(mon);
        year = bcd_to_bin(year);
    }

    (sec as u64)
        | ((min as u64) << 8)
        | ((hour as u64) << 16)
        | ((day as u64) << 24)
        | ((mon as u64) << 32)
        | ((year as u64) << 40)
}

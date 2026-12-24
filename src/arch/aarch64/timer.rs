//! CPU 別の仮想タイマー。EL2 が PPI とオフセットを割り当てる。GIC の探索・経路と共有時刻は別に扱う。
use core::{arch::asm, marker::PhantomData};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidFrequency,
    InterruptsEnabled,
    WrongCpu,
    NotPending,
}

/// 全 vCPU が同じ起点から測るため、CPU の追加や割り込みの欠落で時計の進み方は変わらない。
#[derive(Clone, Copy)]
pub struct Clock {
    origin: u64,
    frequency: u64,
    rate: u64,
}

impl Clock {
    pub fn new(origin: u64, frequency: u64, rate: u64) -> Result<Self, Error> {
        if frequency == 0 || frequency > u64::from(u32::MAX) || rate == 0 || rate > frequency {
            return Err(Error::InvalidFrequency);
        }
        Ok(Self {
            origin,
            frequency,
            rate,
        })
    }

    pub fn ticks(self, now: u64) -> u64 {
        // リセットや逆行は現在の計測期間外として扱う。
        let elapsed = now.wrapping_sub(self.origin);
        if elapsed > i64::MAX as u64 {
            return 0;
        }
        ((u128::from(elapsed) * u128::from(self.rate)) / u128::from(self.frequency))
            .min(u128::from(u64::MAX)) as u64
    }
}

/// 許可済みの現 CPU 専用のレジスタアクセス権。他 CPU に移譲できない。
pub struct LocalTimer {
    period: u64,
    owner: u64,
    _local: PhantomData<*mut ()>,
}

impl LocalTimer {
    pub fn new(rate: u64) -> Result<Self, Error> {
        if crate::arch::interrupts::are_enabled() {
            return Err(Error::InterruptsEnabled);
        }
        let frequency = super::counter::frequency_hz();
        Clock::new(0, frequency, rate)?;
        Ok(Self {
            period: frequency / rate,
            owner: crate::percpu::hardware_id(),
            _local: PhantomData,
        })
    }

    fn check_cpu(&self) -> Result<(), Error> {
        if self.owner != crate::percpu::hardware_id() {
            return Err(Error::WrongCpu);
        }
        if crate::arch::interrupts::are_enabled() {
            return Err(Error::InterruptsEnabled);
        }
        Ok(())
    }

    pub fn start(&mut self) -> Result<(), Error> {
        self.check_cpu()?;
        let deadline = super::counter::timestamp().wrapping_add(self.period);
        // EL1 がこのタイマーを所有し、EL2 がカウンターとタイマーへのアクセスを許可している。IRQ 経路は別途設定する。
        unsafe {
            asm!("msr cntv_ctl_el0, xzr", "isb", "msr cntv_cval_el0, {}",
                "msr cntv_ctl_el0, {}", "isb",
                in(reg) deadline, in(reg) 1u64, options(nostack, preserves_flags));
        }
        Ok(())
    }

    /// 保留を解除し、前回期限を基準に再設定する。遅延時は周期単位で飛ばし、誤差の累積を防ぐ。
    pub fn handle(&mut self) -> Result<u64, Error> {
        self.check_cpu()?;
        let control: u64;
        let deadline: u64;
        unsafe {
            asm!("mrs {}, cntv_ctl_el0", out(reg) control, options(nomem, nostack, preserves_flags));
            asm!("mrs {}, cntv_cval_el0", out(reg) deadline, options(nomem, nostack, preserves_flags));
        }
        let now = super::counter::timestamp();
        let elapsed = now.wrapping_sub(deadline);
        if control & 7 != 5 || elapsed > i64::MAX as u64 {
            return Err(Error::NotPending);
        }
        let periods = elapsed / self.period + 1;
        let next = deadline.wrapping_add(periods * self.period);
        unsafe {
            asm!("msr cntv_cval_el0, {}", "isb", in(reg) next, options(nostack, preserves_flags));
        }
        Ok(now)
    }

    pub fn stop(&mut self) -> Result<(), Error> {
        self.check_cpu()?;
        unsafe {
            asm!(
                "msr cntv_ctl_el0, xzr",
                "isb",
                options(nostack, preserves_flags)
            )
        };
        Ok(())
    }
}

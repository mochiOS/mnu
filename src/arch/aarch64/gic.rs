//! GICv2 の CPU インターフェースと直接起動時のタイマー経路。起動側が物理資源を許可するか、EL2 が仮想インターフェースだけを提供する。
use crate::percpu::hardware_id;
use core::{
    arch::asm,
    marker::PhantomData,
    ptr::{read_volatile, write_volatile},
};
#[cfg(not(mnu_arch_probe))]
use spin::Once;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidRange,
    InterruptsEnabled,
    WrongCpu,
    RegisterRejected,
}

/// EL1 起動側が許可した物理 GICv2 資源。直接起動では仮想 IRQ を取得せずローカルタイマーを配送できる。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(not(mnu_arch_probe))]
pub struct NativeTimer {
    pub distributor: u64,
    pub cpu_interface: u64,
    pub interrupt: u32,
}

#[cfg(not(mnu_arch_probe))]
static NATIVE_TIMER: Once<NativeTimer> = Once::new();

/// # 安全条件
/// 非セキュアの起動 CPU が異なる 2 枚の 4 KiB MMIO ページと CPU 別 PPI を専有すること。
/// ファームウェア、他 CPU、ドライバーの同時設定を禁止し、カーネルに入る前に一度だけ登録する。
#[cfg(not(mnu_arch_probe))]
pub unsafe fn install_native_timer(timer: NativeTimer) -> Result<(), Error> {
    if [timer.distributor, timer.cpu_interface]
        .into_iter()
        .any(|base| base == 0 || base & 4095 != 0 || base >= 1 << 48)
        || timer.distributor == timer.cpu_interface
        || !(16..32).contains(&timer.interrupt)
    {
        return Err(Error::InvalidRange);
    }
    let mut installed = false;
    NATIVE_TIMER.call_once(|| {
        installed = true;
        timer
    });
    if !installed {
        return Err(Error::RegisterRejected);
    }
    Ok(())
}

#[cfg(not(mnu_arch_probe))]
pub(crate) fn native_timer() -> Option<NativeTimer> {
    NATIVE_TIMER.get().copied()
}

/// # 安全条件
/// base は Device/RW でマップされた許可済みの非セキュア Distributor を指すこと。IRQ をマスクし、起動 CPU が対象割り込みを専有する。
#[cfg(not(mnu_arch_probe))]
pub(crate) unsafe fn enable_timer_ppi(base: u64, interrupt: u32) -> Result<(), Error> {
    if crate::arch::interrupts::are_enabled() {
        return Err(Error::InterruptsEnabled);
    }
    // 全オフセットはマップ済みページ内の規定レジスタを指す。
    let read = |offset| unsafe { read_volatile((base + offset) as *const u32) };
    let write = |offset, value| unsafe { write_volatile((base + offset) as *mut u32, value) };
    let timer_bit = 1 << interrupt;
    let banks = (read(4) & 31) + 1;
    for bank in 0..u64::from(banks) {
        let enabled = read(0x100 + bank * 4);
        let active = read(0x300 + bank * 4);
        let foreign_mask = if bank == 0 {
            0xffff_0000 & !timer_bit
        } else {
            u32::MAX
        };
        if enabled & foreign_mask != 0 || active != 0 {
            return Err(Error::RegisterRejected);
        }
    }
    let config_bit = 2 << ((interrupt - 16) * 2);
    write(0x180, timer_bit);
    write(0xc04, read(0xc04) & !config_bit);
    let offset = 0x400 + u64::from(interrupt / 4) * 4;
    let shift = (interrupt % 4) * 8;
    write(offset, (read(offset) & !(0xff << shift)) | (0x80 << shift));
    // グループ対応時は非セキュア CTLR のビット 0 でグループ 1 を許可する。セキュリティ設定とファームウェア所有の割り込みを保つ。
    write(0, read(0) | 1);
    write(0x100, timer_bit);
    // CPU インターフェースの有効化より先に Distributor への書き込みを完了する。
    unsafe { asm!("dsb sy", "isb", options(nostack, preserves_flags)) };
    if read(0) & 1 == 0 || read(0x100) & timer_bit == 0 || read(0xc04) & config_bit != 0 {
        write(0x180, timer_bit);
        return Err(Error::RegisterRejected);
    }
    Ok(())
}

/// 現 CPU 専用にマップした GICC/GICV レジスタ群。他 CPU への移動、デバイス探索、物理割り込みの経路設定には使えない。
pub struct CpuInterface {
    base: u64,
    cpu: u64,
    _local: PhantomData<*mut ()>,
}

impl CpuInterface {
    /// # 安全条件
    /// 使用期間中は割り当て済みの CPU インターフェースを base に特権 RW/Device/XN でマップし、IRQ をマスクすること。
    /// Distributor や任意の RAM を指定してはならない。
    pub unsafe fn new(base: u64, size: u64) -> Result<Self, Error> {
        if base == 0
            || base & 4095 != 0
            || !matches!(size, 4096 | mnu_abi::arm64_interrupts::CPU_INTERFACE_SIZE)
            || !super::memory::VirtAddr::is_canonical(base)
            || base
                .checked_add(size - 1)
                .is_none_or(|end| !super::memory::VirtAddr::is_canonical(end))
        {
            return Err(Error::InvalidRange);
        }
        if crate::arch::interrupts::are_enabled() {
            return Err(Error::InterruptsEnabled);
        }
        Ok(Self {
            base,
            cpu: hardware_id(),
            _local: PhantomData,
        })
    }

    fn check_cpu(&self) -> Result<(), Error> {
        if hardware_id() != self.cpu {
            return Err(Error::WrongCpu);
        }
        if crate::arch::interrupts::are_enabled() {
            return Err(Error::InterruptsEnabled);
        }
        Ok(())
    }

    fn read(&self, offset: u64) -> u32 {
        // 保持中のレジスタ群内の規定オフセットを使う。
        unsafe { read_volatile((self.base + offset) as *const u32) }
    }

    fn write(&mut self, offset: u64, value: u32) {
        // 保持中のレジスタ群内の規定オフセットを使う。
        unsafe { write_volatile((self.base + offset) as *mut u32, value) };
    }

    /// 優先度降下と非アクティブ化を一括処理するモードで有効化する。仮想環境では Domain はグループ 0 の割り込みを受ける。
    /// 割り当てと物理経路は EL2 が管理する。
    pub fn enable(&mut self) -> Result<(), Error> {
        self.check_cpu()?;
        self.write(4, 0xff); // PMR
        self.write(8, 0); // BPR は実装された優先度ビット数に制限され得る。
        self.write(0, 1); // CTLR, EOImode=0
        unsafe { asm!("dsb sy", "isb", options(nostack, preserves_flags)) };
        if self.read(0) & ((1 << 9) | 1) != 1 {
            return Err(Error::RegisterRejected);
        }
        Ok(())
    }

    pub fn acknowledge(&mut self) -> Result<Option<Pending<'_>>, Error> {
        self.check_cpu()?;
        let acknowledgement = self.read(12);
        if acknowledgement & 1023 >= 1020 {
            // 特殊 ID や偽割り込みには EOIR を書かない。
            return Ok(None);
        }
        Ok(Some(Pending {
            interface: self,
            acknowledgement,
        }))
    }
}

/// SGI の送信 CPU ビットを含めて IAR 値を保持する。受け付けた CPU がスケジュール前に完了させること。
#[must_use = "complete the acknowledged interrupt before scheduling"]
pub struct Pending<'a> {
    interface: &'a mut CpuInterface,
    acknowledgement: u32,
}

impl Pending<'_> {
    pub fn interrupt(&self) -> u32 {
        self.acknowledgement & 1023
    }

    pub fn complete(self) -> Result<(), Error> {
        self.interface.check_cpu()?;
        // 非アクティブ化の前にデバイス、タイマー、共有メモリの操作を完了する。
        unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
        self.interface.write(16, self.acknowledgement);
        unsafe { asm!("dsb sy", "isb", options(nostack, preserves_flags)) };
        Ok(())
    }
}

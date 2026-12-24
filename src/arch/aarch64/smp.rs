//! 初期 CPU の受け入れ。副 vCPU 起動に必要な EL1 初期化と EL2 の起動経路は未対応。
use crate::BootInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidBootInfo,
    UnsupportedTopology,
}

/// 割り当て済みの単一 vCPU は x86 の CR3/APIC 引き継ぎ情報なしで起動する。複数 CPU は起動対応まで拒否する。
pub fn admit_boot_cpu(info: &BootInfo) -> Result<(), Error> {
    info.validate().map_err(|_| Error::InvalidBootInfo)?;
    if info.cpu_enabled != 1
        || info.cpu_id_count != 1
        || info.cpu_hardware_ids[0] != info.bsp_hardware_id
    {
        return Err(Error::UnsupportedTopology);
    }
    Ok(())
}

#[cfg(not(mnu_arch_probe))]
pub fn start_secondary_cpus() {
    let admission = crate::smp::boot_info()
        .ok_or(Error::InvalidBootInfo)
        .and_then(admit_boot_cpu);
    if let Err(error) = admission {
        crate::error!("Native CPU startup unavailable: {:?}", error);
        crate::arch::halt();
    }
    // 実際に稼働している CPU だけを記録する。
    crate::mem::tlb_shootdown::mark_current_cpu_online();
}

#[cfg(not(mnu_arch_probe))]
pub(crate) fn send_fixed_ipi(cpu: u32, vector: u8) -> bool {
    if cpu as usize != crate::percpu::current_cpu_id() {
        // CPU 起動と SGI 配送が使えるまで遠隔通知は失敗し、VM の権限取り消しにも伝播する。
        return false;
    }
    // 自 CPU への IPI は不要。GIC Distributor や任意のデバイス IRQ に頼らずローカル要求を処理する。
    match vector {
        crate::mem::tlb_shootdown::VECTOR => {
            crate::mem::tlb_shootdown::service_pending();
            true
        }
        crate::task::scheduler::WAKE_VECTOR => true, // この CPU は実行中。
        _ => false,
    }
}

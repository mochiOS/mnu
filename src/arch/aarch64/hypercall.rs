use super::super::hypercall::Transport;

pub const fn supported(transport: Transport) -> bool {
    matches!(transport, Transport::ArmEl2)
}

/// ARM は専用カウンターを使い、CPUID の仮想 TSC 情報を使わない。
pub fn virtual_tsc_frequency_khz() -> Option<u32> {
    None
}

/// x0 は呼び出し番号と結果、x1～x3 は引数。C の呼び出し側保存レジスタは破壊され得る。EL2 は呼び出し先保存状態を保つ。
///
/// # 安全条件
/// HVC #0 に対応したハイパーバイザーの下で EL1 で実行する。
pub unsafe fn invoke(transport: Transport, number: u64, arguments: [u64; 3]) -> Option<u64> {
    if !supported(transport) {
        return None;
    }
    let result;
    // 呼び出し側が EL2 の通信経路と EL1 の実行状態を保証する。
    unsafe {
        core::arch::asm!(
            "hvc #0",
            inlateout("x0") number => result,
            inlateout("x1") arguments[0] => _,
            inlateout("x2") arguments[1] => _,
            inlateout("x3") arguments[2] => _,
            clobber_abi("C"),
            options(nostack),
        );
    }
    Some(result)
}

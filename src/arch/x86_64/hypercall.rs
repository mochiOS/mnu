use super::super::hypercall::Transport;
use core::arch::asm;

pub const fn supported(transport: Transport) -> bool {
    matches!(transport, Transport::IntelVmx | Transport::AmdSvm)
}

/// 稼働中のハイパーバイザーから CPUID の較正情報を読む。ホストの実時刻は扱わない。
pub fn virtual_tsc_frequency_khz() -> Option<u32> {
    let value: u64;
    // x86_64 では CPUID が使える。LLVM が予約する RBX は保持する。
    unsafe {
        asm!(
            "mov {saved:r}, rbx",
            "cpuid",
            "xchg {saved:r}, rbx",
            saved = inout(reg) 0u64 => value,
            inout("eax") 0x4000_0001u32 => _,
            out("ecx") _, out("edx") _,
            options(nomem, nostack),
        );
    }
    u32::try_from(value).ok().filter(|value| *value != 0)
}

/// # 安全条件
/// 指定された VMX/SVM ハイパーコール経路が有効な状態で CPL0 から実行する。
pub unsafe fn invoke(transport: Transport, number: u64, arguments: [u64; 3]) -> Option<u64> {
    let result;
    // 呼び出し元が通信経路と特権レベルを保証している。
    unsafe {
        match transport {
            Transport::IntelVmx => asm!(
                "vmcall", inlateout("rax") number => result,
                inlateout("rdi") arguments[0] => _,
                inlateout("rsi") arguments[1] => _,
                inlateout("rdx") arguments[2] => _,
                clobber_abi("sysv64"), options(nostack),
            ),
            Transport::AmdSvm => asm!(
                "vmmcall", inlateout("rax") number => result,
                inlateout("rdi") arguments[0] => _,
                inlateout("rsi") arguments[1] => _,
                inlateout("rdx") arguments[2] => _,
                clobber_abi("sysv64"), options(nostack),
            ),
            Transport::ArmEl2 => return None,
        }
    }
    Some(result)
}

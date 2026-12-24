//! 現在のユーザースレッドポインタへの CPU 固有アクセス。
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

static FSGSBASE: AtomicBool = AtomicBool::new(false);

/// CPU 初期化中、CR4 による高速経路の有効化前に呼び出す。
pub fn detect_fsgsbase() {
    let supported = core::arch::x86_64::__cpuid_count(7, 0).ebx & 1 != 0;
    FSGSBASE.store(supported, Ordering::Release);
}

pub fn uses_fsgsbase() -> bool {
    FSGSBASE.load(Ordering::Acquire)
}

/// # 安全条件
/// mnu が初期化した CPU でカーネル特権で実行する。base は選択スレッドの検証済み TLS 正準アドレスであること。
pub unsafe fn write_user_base(base: u64) {
    if uses_fsgsbase() {
        // CPU 初期化で対応を確認し CR4.FSGSBASE を有効化している。
        unsafe {
            asm!("wrfsbase {}", in(reg) base, options(nostack, preserves_flags));
        }
    } else {
        // カーネル特権で IA32_FS_BASE が使える。
        unsafe {
            asm!("wrmsr", in("ecx") 0xC000_0100u32, in("eax") base as u32,
                in("edx") (base >> 32) as u32, options(nomem, nostack, preserves_flags));
        }
    }
}

/// # 安全条件
/// mnu が初期化した CPU で移動を禁止し、カーネル特権で実行する。
pub unsafe fn read_user_base() -> u64 {
    if uses_fsgsbase() {
        let value;
        // CPU ごとの初期化でこの命令を有効にしている。
        unsafe {
            asm!("rdfsbase {}", out(reg) value, options(nostack, preserves_flags));
        }
        value
    } else {
        let lo: u32;
        let hi: u32;
        // カーネル特権で IA32_FS_BASE を読み取るだけにする。
        unsafe {
            asm!("rdmsr", in("ecx") 0xC000_0100u32, out("eax") lo,
                out("edx") hi, options(nomem, nostack, preserves_flags));
        }
        (u64::from(hi) << 32) | u64::from(lo)
    }
}

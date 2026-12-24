//! EL1 の機能確認とローカルなアクセス保護。ボードのレジスタやデバイス探索に依存しない。ファームウェアの緩和処理は EL2 が仲介する。
use core::arch::asm;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU8, Ordering};

const LOCAL: u8 = 1;
const PAN: u8 = 2;
const RNDR: u8 = 4;
const READY: u8 = 8;
const WORKAROUND_1: u8 = 16;
const WORKAROUND_3: u8 = 32;
static FEATURES: [AtomicU8; crate::percpu::MAX_CPUS] =
    [const { AtomicU8::new(0) }; crate::percpu::MAX_CPUS];

const ARCH_FEATURES: u64 = 0x8000_0001;
const ARCH_WORKAROUND_1: u64 = 0x8000_8000;
const ARCH_WORKAROUND_3: u64 = 0x8000_3fff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InitError {
    InvalidContext,
    UnsupportedFloatingPoint,
    UnsupportedByteOrder,
    MissingReadIsolation,
    MissingFirmwareMitigation,
}

fn features() -> u8 {
    FEATURES[crate::percpu::current_cpu_id()].load(Ordering::Acquire)
}

fn pfr0() -> u64 {
    let value;
    // 確認済みの EL1 CPU だけが呼び出す。
    unsafe {
        asm!("mrs {}, id_aa64pfr0_el1", out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value
}

/// ベクター設定やユーザーメモリのコピー前に基本レジスタを確認する。この確認だけではスケジュールや EL0 遷移を許可しない。
pub(crate) fn prepare_local() -> Result<(), InitError> {
    let level: u64;
    let mut control: u64;
    let mmfr1: u64;
    let isar0: u64;
    unsafe {
        asm!("mrs {}, CurrentEL", out(reg) level, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, sctlr_el1", out(reg) control, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, id_aa64mmfr1_el1", out(reg) mmfr1, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags));
    }
    if level != 4 || crate::arch::interrupts::are_enabled() || control & 1 == 0 {
        return Err(InitError::InvalidContext);
    }
    if control & ((1 << 25) | (1 << 24)) != 0 {
        return Err(InitError::UnsupportedByteOrder);
    }
    let pfr = pfr0();
    if (pfr >> 16) & 15 > 1 || (pfr >> 20) & 15 > 1 {
        return Err(InitError::UnsupportedFloatingPoint);
    }
    let pan = matches!((mmfr1 >> 20) & 15, 1..=3);
    let mut access: u64;
    // 保存対象の FP/AdvSIMD だけを有効にする。スレッド ABI に含まれない SVE/SME はトラップさせる。
    unsafe {
        asm!("mrs {}, cpacr_el1", out(reg) access, options(nomem, nostack, preserves_flags));
        access = (access & !((3 << 16) | (3 << 24))) | (3 << 20);
        asm!("msr cpacr_el1, {}", "isb", in(reg) access, options(nostack, preserves_flags));
    }
    control |= (1 << 3) | (1 << 4); // EL1 と EL0 の SP 整列を検査する。
    control &= !((1 << 9) | (1 << 14) | (1 << 15) | (1 << 26));
    if pan {
        control &= !(1 << 23); // SPAN=0 で例外入口ごとに PAN を復元する。
    }
    unsafe {
        asm!("msr sctlr_el1, {}", "isb", in(reg) control, options(nostack, preserves_flags));
    }
    let flags = LOCAL | if pan { PAN } else { 0 } | if isar0 >> 60 == 1 { RNDR } else { 0 };
    FEATURES[crate::percpu::current_cpu_id()].store(flags, Ordering::Release);
    if pan {
        unsafe { set_pan(true) };
    }
    Ok(())
}

/// SMCCC の応答は符号付き 32 ビット。成功（0）と影響なし（1）だけを許可し、不明・未対応ならバリアを省略しない。
pub(crate) fn mitigation_calls(first: u64, third: u64) -> Option<u8> {
    fn required(status: u64, bit: u8) -> Option<u8> {
        match status as u32 as i32 {
            0 => Some(bit),
            1 => Some(0),
            _ => None,
        }
    }
    Some(required(first, WORKAROUND_1)? | required(third, WORKAROUND_3)?)
}

/// この CPU がファームウェアの緩和処理を必要とするかを判定する。
/// Cortex-A53 は CSV フィールド導入前でも Meltdown、Spectre-v2、Spectre-BHB の影響を受けない。
/// ボード名や応答の有無では識別せず、実装者、アーキテクチャ、部品番号を照合する。
/// 参照元は Arm TF-A speculative vulnerabilities v1.6 と Linux arm64 の cpufeature.c（kpti_safe_list）、proton-pack.c（spectre_bhb_safe_list）。
/// https://github.com/torvalds/linux/blob/master/arch/arm64/kernel/proton-pack.c
pub(crate) fn requires_firmware_mitigation(midr: u64, pfr0: u64) -> Result<bool, InitError> {
    if midr & 0xffff_ffff_ff0f_fff0 == 0x410f_d030 {
        return Ok(false);
    }
    // EL0 でも TTBR1 を維持する。読み取り分離のない他 CPU には KPTI が必要であり PXN だけでは代替できない。
    if (pfr0 >> 60) & 15 != 1 {
        return Err(InitError::MissingReadIsolation);
    }
    Ok(true)
}

#[cfg(not(mnu_arch_probe))]
pub fn init() {
    if let Err(error) = initialize() {
        crate::error!("ARM CPU admission failed: {:?}", error);
        crate::arch::halt();
    }
}

#[cfg(not(mnu_arch_probe))]
fn initialize() -> Result<(), InitError> {
    prepare_local()?;
    let midr: u64;
    // 確認済みの EL1 CPU が自身の識別情報を読む。
    unsafe {
        asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack, preserves_flags));
    }
    let calls = if requires_firmware_mitigation(midr, pfr0())? {
        if !crate::hypervisor_guest::is_active() {
            return Err(InitError::MissingFirmwareMitigation);
        }
        let first = smccc(ARCH_FEATURES, ARCH_WORKAROUND_1);
        let third = smccc(ARCH_FEATURES, ARCH_WORKAROUND_3);
        mitigation_calls(first, third).ok_or(InitError::MissingFirmwareMitigation)?
    } else {
        0
    };
    FEATURES[crate::percpu::current_cpu_id()].fetch_or(READY | calls, Ordering::AcqRel);
    branch_predictor_barrier();
    Ok(())
}

fn smccc(function: u64, argument: u64) -> u64 {
    // 初期化時に EL2 経路を確認する。ここには規定の SMCCC 機能確認と緩和呼び出しだけを渡す。
    unsafe {
        crate::arch::hypercall::invoke(
            crate::arch::hypercall::Transport::ArmEl2,
            function,
            [argument, 0, 0],
        )
        .unwrap_or(u64::MAX)
    }
}

pub fn hw_random_u64() -> Option<u64> {
    if features() & RNDR == 0 {
        return None;
    }
    for _ in 0..10 {
        let value;
        let ok: u64;
        // 現 CPU では RNDR が使える。失敗時のゼロ値に頼らず成功条件を読み、フラグの保存を仮定しない。
        unsafe {
            asm!("mrs {value}, S3_3_C2_C4_0", "cset {ok}, ne",
                value = out(reg) value, ok = out(reg) ok, options(nomem, nostack));
        }
        if ok != 0 {
            return Some(value);
        }
    }
    None
}

pub fn is_smap_enabled() -> bool {
    if features() & PAN == 0 {
        return false;
    }
    let value: u64;
    unsafe {
        asm!("mrs {}, S3_0_C4_C2_3", out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value & (1 << 22) != 0
}

unsafe fn set_pan(enabled: bool) {
    // 基本 Armv8 アセンブラでも使える符号を指定する。実行時に現 CPU の FEAT_PAN を確認する。
    if enabled {
        unsafe { asm!(".inst 0xd500419f", options(nostack, preserves_flags)) };
    } else {
        unsafe { asm!(".inst 0xd500409f", options(nostack, preserves_flags)) };
    }
}

/// # 安全条件
/// スケジュールを禁止し、割り込み再開前に直前のアクセス範囲を復元する。限定したユーザーデータのコピーには SmapSmepGuard を優先する。
pub unsafe fn disable_smap() {
    if features() & PAN != 0 {
        unsafe { set_pan(false) };
    }
}

/// # 安全条件
/// この CPU でユーザーメモリのコピーを継続していないこと。
pub unsafe fn enable_smap() {
    if features() & PAN != 0 {
        unsafe { set_pan(true) };
    }
}

/// 現 CPU でのみユーザーデータにアクセスし、特権実行禁止は維持する。ガードの生存中はスケジュールや実行権の譲渡をしない。
/// 入れ子でも PAN と IRQ を正確に復元し、タイマーによる移動を防ぐ。
pub struct SmapSmepGuard {
    pan: bool,
    interrupts: bool,
    owner: u64,
    _local: PhantomData<*mut ()>,
}

impl SmapSmepGuard {
    pub fn new() -> Self {
        let interrupts = crate::arch::interrupts::are_enabled();
        crate::arch::interrupts::disable();
        let guard = Self {
            pan: is_smap_enabled(),
            interrupts,
            owner: crate::percpu::hardware_id(),
            _local: PhantomData,
        };
        unsafe { disable_smap() };
        guard
    }
}

impl Drop for SmapSmepGuard {
    fn drop(&mut self) {
        if crate::arch::interrupts::are_enabled() || self.owner != crate::percpu::hardware_id() {
            crate::arch::halt();
        }
        if features() & PAN != 0 {
            unsafe { set_pan(self.pan) };
        }
        if self.interrupts {
            crate::arch::interrupts::enable();
        }
    }
}

pub fn speculation_barrier() {
    // 投機実行を止める。保護ドメイン切り替え時の予測器や履歴の消去は別途必要。
    unsafe { asm!("dsb nsh", "isb", options(nostack, preserves_flags)) };
}

pub fn branch_predictor_barrier() {
    let flags = features();
    if flags & READY == 0 || crate::arch::interrupts::are_enabled() {
        crate::arch::halt();
    }
    if flags & WORKAROUND_1 != 0 {
        let _ = smccc(ARCH_WORKAROUND_1, 0);
    }
    if flags & WORKAROUND_3 != 0 {
        let _ = smccc(ARCH_WORKAROUND_3, 0);
    }
    speculation_barrier();
}

pub fn reassert_runtime_hardening() {
    if features() & READY == 0 {
        crate::arch::halt();
    }
    unsafe { enable_smap() };
    let mut control: u64;
    // 最終マッピングでは実行コードは読み取り専用。書き込み可能なコードを恒等マップする起動中には呼ばない。
    unsafe {
        asm!("mrs {}, sctlr_el1", out(reg) control, options(nomem, nostack, preserves_flags));
        control |= (1 << 19) | (1 << 3) | (1 << 4); // WXN, SA, SA0.
        control &= !((1 << 9) | (1 << 14) | (1 << 15) | (1 << 26));
        if features() & PAN != 0 {
            control &= !(1 << 23);
        }
        asm!("msr sctlr_el1, {}", "isb", in(reg) control, options(nostack, preserves_flags));
    }
}

#[cfg(not(mnu_arch_probe))]
pub use mnu_time_core::UtcDateTime as RtcDateTime;

#[cfg(not(mnu_arch_probe))]
pub fn rtc_utc() -> Option<RtcDateTime> {
    // ARM には標準の実時刻 RTC がない。ボード固有ポートを仮定せずユーザーランドのドライバーやサービスから時刻を得る。
    None
}

#[cfg(not(mnu_arch_probe))]
#[path = "boot_entropy.rs"]
mod entropy;
#[cfg(not(mnu_arch_probe))]
pub use entropy::boot_entropy_u64;

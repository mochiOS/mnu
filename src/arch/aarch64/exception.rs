//! EL1 の例外機構。IRQ 配送、障害、システムコールの処理はカーネルの mnu_aarch64_exception_dispatch に委ねる。
//! ベクター設定前に FP/SIMD を有効化し、SVE/SME を無効化する。

use core::arch::{asm, global_asm};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExceptionKind {
    Synchronous,
    Irq,
    Fiq,
    SError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExceptionOrigin {
    CurrentSp0,
    CurrentSpx,
    LowerAArch64,
    LowerAArch32,
}

/// 明示的な再開で受け付ける AArch64 EL0 の基本状態。TLS と実行権限は別に管理する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct UserContext {
    pub registers: [u64; 31],
    pub stack_pointer: u64,
    pub instruction_pointer: u64,
    pub pstate: u64,
    pub fpcr: u64,
    pub fpsr: u64,
    pub simd: [u128; 32],
}

const _: () = {
    assert!(core::mem::size_of::<UserContext>() == 800);
    assert!(core::mem::offset_of!(UserContext, stack_pointer) == 248);
    assert!(core::mem::offset_of!(UserContext, instruction_pointer) == 256);
    assert!(core::mem::offset_of!(UserContext, pstate) == 264);
    assert!(core::mem::offset_of!(UserContext, fpcr) == 272);
    assert!(core::mem::offset_of!(UserContext, fpsr) == 280);
    assert!(core::mem::offset_of!(UserContext, simd) == 288);
};

impl UserContext {
    pub const fn empty() -> Self {
        Self {
            registers: [0; 31], stack_pointer: 0, instruction_pointer: 0,
            pstate: 0, fpcr: 0, fpsr: 0, simd: [0; 32],
        }
    }

    pub fn instruction_pointer(&self) -> u64 { self.instruction_pointer }
    pub fn stack_pointer(&self) -> u64 { self.stack_pointer }
    pub(crate) fn syscall_registers(&self) -> Self { *self }

    pub fn valid(&self) -> bool {
        const USER_END: u64 = 0x0000_7fff_ffff_ffff;
        const NZCV: u64 = 15 << 28;
        // Armv8 の基本 FP/SIMD のみ。CPU 機能の確認と状態保存に対応するまで拡張制御ビットを許可しない。
        const FPCR: u64 = (31 << 22) | (1 << 15) | (31 << 8);
        const FPSR: u64 = (1 << 27) | (1 << 7) | 31;
        self.instruction_pointer != 0
            && self.instruction_pointer <= USER_END
            && self.instruction_pointer & 3 == 0
            && self.stack_pointer >= 16
            && self.stack_pointer <= USER_END
            && self.stack_pointer & 15 == 0
            && self.pstate & !NZCV == 0
            && self.fpcr & !FPCR == 0
            && self.fpsr & !FPSR == 0
    }
}

pub type SyscallUserContext = UserContext;
pub type UserUpcallContext = UserContext;

/// カーネル所有のハードウェアフレーム。復帰時の特権とベクター情報は変更できない。
/// ユーザー指定のレジスタ変更は通常のシステムコール・アップコールの検証を通す。
#[repr(C, align(16))]
pub struct ExceptionFrame {
    registers: [u64; 31],
    user_sp: u64,
    pc: u64,
    pstate: u64,
    esr: u64,
    far: u64,
    fpcr: u64,
    fpsr: u64,
    simd: [u128; 32],
    origin: u64,
    kind: u64,
}

// AArch64 の SVC と IRQ で同一フレームを使う。別名によって x86 固有の IRET やエラーコード、別のスタック配置は追加しない。
pub type SavedSyscallFrame = ExceptionFrame;
pub type InterruptFrame = ExceptionFrame;

/// ステージ 1 のページ解決要求。外部障害、無効な FAR、キャッシュ操作トラップを要求時ページングと区別する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserAbort {
    pub address: u64,
    pub write: bool,
    pub execute: bool,
    pub protection: bool,
}

impl ExceptionFrame {
    pub fn user_abort(&self) -> Option<UserAbort> {
        if self.kind() != Some(ExceptionKind::Synchronous)
            || self.user_context().is_none()
            || !matches!(self.exception_class(), 0x20 | 0x24)
            || self.esr & ((1 << 10) | (1 << 8) | (1 << 7)) != 0
        {
            return None;
        }
        let status = self.esr & 0x3f;
        if !(4..=15).contains(&status) {
            return None;
        }
        let execute = self.exception_class() == 0x20;
        Some(UserAbort {
            address: self.far,
            write: !execute && self.esr & (1 << 6) != 0,
            execute,
            protection: status >= 12,
        })
    }

    /// EL0 の AArch64 SVC #0 だけを解釈する。別のトラップ、特権モード、他の即値は拒否する。
    pub fn syscall_request(&self) -> Option<(u64, [u64; 6])> {
        if self.kind() != Some(ExceptionKind::Synchronous)
            || self.origin() != Some(ExceptionOrigin::LowerAArch64)
            || !self.valid_return_mode()
            || self.exception_class() != 0x15
            || self.esr & 0xffff != 0
        {
            return None;
        }
        Some((self.registers[8], core::array::from_fn(|index| self.registers[index])))
    }

    pub fn set_syscall_result(&mut self, result: u64) -> bool {
        if self.syscall_request().is_none() {
            return false;
        }
        self.registers[0] = result;
        true
    }

    pub fn user_context(&self) -> Option<UserContext> {
        if self.origin() != Some(ExceptionOrigin::LowerAArch64) || !self.valid_return_mode() {
            return None;
        }
        Some(UserContext {
            registers: self.registers,
            stack_pointer: self.user_sp,
            instruction_pointer: self.pc,
            pstate: self.pstate,
            fpcr: self.fpcr,
            fpsr: self.fpsr,
            simd: self.simd,
        })
    }

    /// 保存レジスタを書き換える前に全 CPU 状態を検証する。アドレス空間の保持とコード・スタックの検証は VM が担う。
    /// ユーザー状態による EL1 フレームの置換、特権モード選択、割り込み禁止、TLS やベクターの変更を認めない。
    pub fn restore_user_context(&mut self, context: &UserContext) -> bool {
        if self.origin() != Some(ExceptionOrigin::LowerAArch64)
            || !self.valid_return_mode()
            || !context.valid()
        {
            return false;
        }
        self.registers = context.registers;
        self.user_sp = context.stack_pointer;
        self.pc = context.instruction_pointer;
        self.pstate = context.pstate;
        self.fpcr = context.fpcr;
        self.fpsr = context.fpsr;
        self.simd = context.simd;
        true
    }

    pub fn registers(&self) -> &[u64; 31] {
        &self.registers
    }

    pub fn registers_mut(&mut self) -> &mut [u64; 31] {
        &mut self.registers
    }

    pub fn user_stack_pointer(&self) -> u64 {
        self.user_sp
    }

    pub fn instruction_pointer(&self) -> u64 {
        self.pc
    }

    pub fn saved_state(&self) -> u64 {
        self.pstate
    }

    /// ESR の有効性は例外種別による。すべての IRQ では使えない。
    pub fn syndrome(&self) -> u64 {
        self.esr
    }

    pub fn exception_class(&self) -> u8 { ((self.esr >> 26) & 0x3f) as u8 }

    /// FAR を定義する例外クラスでのみ有効。
    pub fn fault_address(&self) -> u64 {
        self.far
    }

    pub fn fp_registers(&self) -> &[u128; 32] {
        &self.simd
    }

    pub fn fp_control(&self) -> u64 {
        self.fpcr
    }

    pub fn fp_status(&self) -> u64 {
        self.fpsr
    }

    pub fn kind(&self) -> Option<ExceptionKind> {
        match self.kind {
            0 => Some(ExceptionKind::Synchronous),
            1 => Some(ExceptionKind::Irq),
            2 => Some(ExceptionKind::Fiq),
            3 => Some(ExceptionKind::SError),
            _ => None,
        }
    }

    pub fn origin(&self) -> Option<ExceptionOrigin> {
        match self.origin {
            0 => Some(ExceptionOrigin::CurrentSp0),
            1 => Some(ExceptionOrigin::CurrentSpx),
            2 => Some(ExceptionOrigin::LowerAArch64),
            3 => Some(ExceptionOrigin::LowerAArch32),
            _ => None,
        }
    }

    /// 処理済みの A64 命令（BRK など）を飛ばす。SVC は既に次の PC を記録しているため進めない。
    pub fn advance_instruction(&mut self) -> bool {
        let Some(next) = self.pc.checked_add(4).filter(|pc| pc & 3 == 0) else {
            return false;
        };
        self.pc = next;
        true
    }

    fn valid_return_mode(&self) -> bool {
        // nRW（ビット 4）も含め、AArch32 と未対応のスタックモードを拒否する。
        match self.origin() {
            Some(ExceptionOrigin::CurrentSpx) => self.pstate & 0x1f == 5,
            Some(ExceptionOrigin::LowerAArch64) => self.pstate & 0x1f == 0,
            _ => false,
        }
    }
}

extern "C" {
    static mnu_aarch64_vectors: [u8; 2048];

    /// カーネルの例外処理側で実装する。ゼロなら再開し、それ以外は CPU を停止する。
    fn mnu_aarch64_exception_dispatch(frame: *mut ExceptionFrame) -> u64;
}

/// 現 CPU に共有の読み取り専用ベクターテーブルを設定する。
///
/// # 安全条件
/// 例外をマスクした EL1h で、整列した有効なカーネルスタックを使い FP/SIMD を有効にすること。
/// カーネルのハンドラーをリンクし、必要な CPU 固有状態とマッピングを準備しておく。
pub unsafe fn install_vectors() {
    let address = core::ptr::addr_of!(mnu_aarch64_vectors) as u64;
    unsafe {
        asm!("msr vbar_el1, {}", "isb", in(reg) address, options(nostack));
    }
}

// ベクター入口のみが整列済みの完全なカーネルフレームを渡して呼び出す。
#[unsafe(no_mangle)]
unsafe extern "C" fn mnu_aarch64_exception_entry(frame: *mut ExceptionFrame) -> u64 {
    let action = unsafe { mnu_aarch64_exception_dispatch(frame) };
    if action == 0 && unsafe { &*frame }.valid_return_mode() {
        0
    } else {
        1
    }
}

global_asm!(
    include_str!("exception.S"),
    frame_size = const core::mem::size_of::<ExceptionFrame>(),
    user_sp = const core::mem::offset_of!(ExceptionFrame, user_sp),
    pc = const core::mem::offset_of!(ExceptionFrame, pc),
    esr = const core::mem::offset_of!(ExceptionFrame, esr),
    fpcr = const core::mem::offset_of!(ExceptionFrame, fpcr),
    simd = const core::mem::offset_of!(ExceptionFrame, simd),
    origin = const core::mem::offset_of!(ExceptionFrame, origin),
    kind = const core::mem::offset_of!(ExceptionFrame, kind),
);

const _: () = {
    assert!(core::mem::offset_of!(ExceptionFrame, registers) == 0);
    assert!(core::mem::offset_of!(ExceptionFrame, user_sp) == 248);
    assert!(core::mem::offset_of!(ExceptionFrame, pc) == 256);
    assert!(core::mem::offset_of!(ExceptionFrame, pstate) == 264);
    assert!(core::mem::offset_of!(ExceptionFrame, far) == 280);
    assert!(core::mem::offset_of!(ExceptionFrame, fpsr) == 296);
    assert!(core::mem::offset_of!(ExceptionFrame, simd) == 304);
    assert!(core::mem::size_of::<ExceptionFrame>() == 832);
    assert!(core::mem::align_of::<ExceptionFrame>() == 16);
};

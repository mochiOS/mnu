//! AAPCS64 基本レジスタと FP/SIMD を使う EL1 のカーネル実行状態。
//! 例外入口でスケジュール前に呼び出し側保存レジスタを退避する。ここでは例外フレームの置換、アドレス空間の切り替え、TLS 設定を行わない。
//! 拡張状態の保存に対応するまで SVE/SME は無効にしておく。

#[cfg(any(target_feature = "sve", target_feature = "sme"))]
compile_error!("AArch64 kernel contexts do not yet preserve SVE/SME state");

#[derive(Debug, Clone, Copy)]
#[repr(C, align(16))]
pub struct Context {
    // x19～x29（FP を含む）の後に LR が続く。アセンブリのオフセットはカーネル内部のフレーム専用。
    callee_saved: [u64; 12],
    sp: u64,
    pc: u64,
    nzcv: u64,
    daif: u64,
    simd: [u128; 32],
    fpcr: u64,
    fpsr: u64,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    pub const fn new() -> Self {
        Self {
            callee_saved: [0; 12],
            sp: 0,
            pc: 0,
            nzcv: 0,
            daif: 0x3c0,
            simd: [0; 32],
            fpcr: 0,
            fpsr: 0,
        }
    }

    /// 終端フレームと 16 バイト境界の SP で EL1 入口を準備する。デバッグ、SError、FIQ はマスクし IRQ だけを指定に従わせる。
    ///
    /// # 安全条件
    /// stack_top は 16 バイト境界に置き、直下の 16 バイト以上を排他的に書き込めること。
    /// 両コードアドレスは有効なカーネル入口であり、切り替え前に FP/SIMD が使えること。
    pub unsafe fn for_kernel_entry(
        entry: u64,
        stack_top: u64,
        return_address: u64,
        interrupts_enabled: bool,
    ) -> Self {
        let mut context = Self::new();
        context.sp = stack_top - 16;
        context.pc = entry;
        context.callee_saved[10] = context.sp; // x29 は終端フレームを指す。
        context.callee_saved[11] = return_address; // x30 は入口の戻り先を指す。
        context.daif = if interrupts_enabled { 0x340 } else { 0x3c0 };
        unsafe {
            (context.sp as *mut u64).write(0);
            ((context.sp + 8) as *mut u64).write(return_address);
        }
        context
    }

    pub fn stack_pointer(&self) -> u64 {
        self.sp
    }

    pub fn instruction_pointer(&self) -> u64 {
        self.pc
    }
}

const _: () = {
    assert!(core::mem::offset_of!(Context, callee_saved) == 0);
    assert!(core::mem::offset_of!(Context, sp) == 96);
    assert!(core::mem::offset_of!(Context, pc) == 104);
    assert!(core::mem::offset_of!(Context, nzcv) == 112);
    assert!(core::mem::offset_of!(Context, daif) == 120);
    assert!(core::mem::offset_of!(Context, simd) == 128);
    assert!(core::mem::offset_of!(Context, fpcr) == 640);
    assert!(core::mem::offset_of!(Context, fpsr) == 648);
    assert!(core::mem::size_of::<Context>() == 656);
    assert!(core::mem::align_of::<Context>() == 16);
};

/// この CPU のカーネル実行状態を保存して別の状態を再開する。
/// プリエンプトされた例外フレームのため、AAPCS64 の最低要件を超えて全 FP/SIMD レジスタを 128 ビットずつ保存する。
///
/// # 安全条件
/// 両コンテキストとスタックは、現アドレス空間にマップされた整列済みの専有カーネルメモリに置き、ユーザー入力を含めない。FP/SIMD は有効にする。
/// outgoing_marker は次のスレッドの選択前に公開した、この CPU の有効かつ整列済みの AtomicU64 を指すこと。
/// 旧状態の保存とスタックの使用が終わり、Release でクリアするまで呼び出し元が所有する。
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn switch_context(
    old_context: *mut Context,
    new_context: *const Context,
    outgoing_marker: *mut u64,
) {
    core::arch::naked_asm!(
        "mrs x9, daif",
        "msr daifset, #2",
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "stp x29, x30, [x0, #80]",
        "mov x10, sp",
        "stp x10, x30, [x0, #96]",
        "mrs x10, nzcv",
        "stp x10, x9, [x0, #112]",
        "stp q0, q1, [x0, #128]",
        "stp q2, q3, [x0, #160]",
        "stp q4, q5, [x0, #192]",
        "stp q6, q7, [x0, #224]",
        "stp q8, q9, [x0, #256]",
        "stp q10, q11, [x0, #288]",
        "stp q12, q13, [x0, #320]",
        "stp q14, q15, [x0, #352]",
        "stp q16, q17, [x0, #384]",
        "stp q18, q19, [x0, #416]",
        "stp q20, q21, [x0, #448]",
        "stp q22, q23, [x0, #480]",
        "stp q24, q25, [x0, #512]",
        "stp q26, q27, [x0, #544]",
        "stp q28, q29, [x0, #576]",
        "stp q30, q31, [x0, #608]",
        "mrs x10, fpcr",
        "str x10, [x0, #640]",
        "mrs x10, fpsr",
        "str x10, [x0, #648]",
        "ldp q0, q1, [x1, #128]",
        "ldp q2, q3, [x1, #160]",
        "ldp q4, q5, [x1, #192]",
        "ldp q6, q7, [x1, #224]",
        "ldp q8, q9, [x1, #256]",
        "ldp q10, q11, [x1, #288]",
        "ldp q12, q13, [x1, #320]",
        "ldp q14, q15, [x1, #352]",
        "ldp q16, q17, [x1, #384]",
        "ldp q18, q19, [x1, #416]",
        "ldp q20, q21, [x1, #448]",
        "ldp q22, q23, [x1, #480]",
        "ldp q24, q25, [x1, #512]",
        "ldp q26, q27, [x1, #544]",
        "ldp q28, q29, [x1, #576]",
        "ldp q30, q31, [x1, #608]",
        "ldr x10, [x1, #640]",
        "msr fpcr, x10",
        "ldr x10, [x1, #648]",
        "msr fpsr, x10",
        "ldp x19, x20, [x1, #0]",
        "ldp x21, x22, [x1, #16]",
        "ldp x23, x24, [x1, #32]",
        "ldp x25, x26, [x1, #48]",
        "ldp x27, x28, [x1, #64]",
        "ldp x29, x30, [x1, #80]",
        "ldp x11, x16, [x1, #96]",
        "ldp x9, x10, [x1, #112]",
        "mov sp, x11",
        // Release 後は旧コンテキストとスタックに触れない。
        "stlr xzr, [x2]",
        "msr nzcv, x9",
        "msr daif, x10",
        "br x16",
    );
}

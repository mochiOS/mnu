//! System V AMD64 ABI のカーネル切り替えフレームと x87/SSE 状態。スケジュール、アドレス空間選択、CPU 所有権は task が担う。

const FXSAVE_AREA_SIZE: usize = 512;

#[derive(Clone, Copy)]
#[repr(C, align(16))]
pub(crate) struct FxSaveArea {
    bytes: [u8; FXSAVE_AREA_SIZE],
}

impl FxSaveArea {
    pub(crate) const fn initial() -> Self {
        let mut bytes = [0u8; FXSAVE_AREA_SIZE];
        // FNINIT と LDMXCSR が使う Intel 規定の初期状態。
        bytes[0] = 0x7f;
        bytes[1] = 0x03;
        bytes[24] = 0x80;
        bytes[25] = 0x1f;
        Self { bytes }
    }

    /// ユーザーコードに入る前に現スレッドの x87/SSE 状態を保存する。
    pub(crate) fn save_current(&mut self) {
        unsafe {
            core::arch::asm!(
                "fxsave64 [{}]",
                in(reg) self as *mut Self,
                options(nostack, preserves_flags),
            );
        }
    }

    /// カーネル所有の状態を復元する。ユーザーポインタを受け取らないため、IPC から不正な MXCSR が FXRSTOR に届かない。
    pub(crate) fn restore_current(&self) {
        unsafe {
            core::arch::asm!(
                "fxrstor64 [{}]",
                in(reg) self as *const Self,
                clobber_abi("C"),
                options(nostack, preserves_flags, readonly),
            );
        }
    }

    pub(crate) fn with_user_bytes(&self, bytes: [u8; FXSAVE_AREA_SIZE]) -> Option<Self> {
        // CPU から取得したマスクだけを使う。
        let mask = u32::from_le_bytes(self.bytes[28..32].try_into().ok()?);
        let mask = if mask == 0 { 0xffbf } else { mask };
        let mxcsr = u32::from_le_bytes(bytes[24..28].try_into().ok()?);
        if mxcsr & !mask != 0 {
            return None;
        }
        let mut state = Self { bytes };
        state.bytes[28..32].copy_from_slice(&mask.to_le_bytes());
        state.bytes = state.snapshot_bytes();
        Some(state)
    }

    pub(crate) fn snapshot_bytes(&self) -> [u8; FXSAVE_AREA_SIZE] {
        let mut bytes = self.bytes;
        // FXSAVE が変更しない予約バイトは、将来バッファ全体をゼロ初期化しなくなっても公開しない。
        bytes[5] = 0;
        for slot in 0..8 {
            bytes[32 + slot * 16 + 10..32 + slot * 16 + 16].fill(0);
        }
        bytes[416..].fill(0);
        bytes
    }
}

impl core::fmt::Debug for FxSaveArea {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("FxSaveArea(..)")
    }
}

/// CPU コンテキスト（callee-saved とFPU/SIMD状態を保存）
#[derive(Debug, Clone, Copy)]
#[repr(C, align(16))]
pub struct Context {
    pub rsp: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rdi: u64, // 切り替えフレームが保持する初回の入口引数
    pub rsi: u64, // 切り替えフレームが保持する初回の入口引数
    /// 命令ポインタ（戻り先アドレス）
    pub rip: u64,
    pub rflags: u64,
    fx_state: FxSaveArea,
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    /// このアーキテクチャのスタックと復帰 ABI に従いカーネル入口を準備する。
    ///
    /// # 安全条件
    /// stack_top は 16 バイト境界にあり、直下の戻り先スロットに書き込めること。
    /// 切り替えまで呼び出し側がスタックを専有し、entry と return_address は有効なカーネルコードを指すこと。
    pub unsafe fn for_kernel_entry(
        entry: u64,
        stack_top: u64,
        return_address: u64,
        interrupts_enabled: bool,
    ) -> Self {
        let mut context = Self::new();
        context.rsp = stack_top - 8;
        context.rbp = stack_top;
        context.rip = entry;
        context.rflags = 0x2 | if interrupts_enabled { 0x200 } else { 0 };
        unsafe { (context.rsp as *mut u64).write(return_address) };
        context
    }

    pub fn stack_pointer(&self) -> u64 {
        self.rsp
    }

    pub fn instruction_pointer(&self) -> u64 {
        self.rip
    }

    pub const fn new() -> Self {
        Self {
            rsp: 0,
            rbp: 0,
            rbx: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rdi: 0,
            rsi: 0,
            rip: 0,
            rflags: 0,
            fx_state: FxSaveArea::initial(),
        }
    }
}

const _: () = assert!(core::mem::offset_of!(Context, fx_state) == 0x60);
const _: () = assert!(core::mem::align_of::<Context>() == 16);
const _: () = assert!(core::mem::size_of::<Context>() == 0x260);

/// 現在のスレッドから次のスレッドへコンテキストを切り替える
///
/// Context構造体のレイアウト:
/// オフセット 0x00 から 8 バイトごとに rsp、rbp、rbx、r12、r13、r14、r15、rdi、rsi、rip、rflags を置く。
/// オフセット 0x60 から 16 バイト境界の FXSAVE 領域（512 バイト）が続く。
///
/// # 安全条件
/// `old_context`/`new_context` は有効な `Context` 領域を指し、呼び出し規約に従って
/// コンテキスト切替可能な状態である必要がある。
/// outgoing_marker は、スレッドキューのロック下で次のスレッドを公開する前に公開した、この CPU の整列済みで有効な AtomicU64 を指すこと。
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "sysv64" fn switch_context(
    old_context: *mut Context,
    new_context: *const Context,
    outgoing_marker: *mut u64,
) {
    core::arch::naked_asm!(
        "cli",
        // 現在の状態を保存する。戻り先は [rsp] にある。
        "lea rax, [rsp + 0x08]",
        // x86_64-unknown-none の System V AMD64 ABI に従う。
        // 第1引数 (old_context) = rdi
        // 第2引数 (new_context) = rsi
        "mov [rdi + 0x00], rax", // rsp
        "mov [rdi + 0x08], rbp", // rbp
        "mov [rdi + 0x10], rbx", // rbx
        "mov [rdi + 0x18], r12", // r12
        "mov [rdi + 0x20], r13", // r13
        "mov [rdi + 0x28], r14", // r14
        "mov [rdi + 0x30], r15", // r15
        "mov [rdi + 0x38], rdi", // rdi
        "mov [rdi + 0x40], rsi", // rsi
        // 戻り先アドレス（call命令でスタックにpushされている）を保存
        "mov rax, [rsp]",
        "mov [rdi + 0x48], rax", // rip
        // RFLAGSを保存
        "pushfq",
        "pop rax",
        "mov [rdi + 0x50], rax", // rflags
        // ユーザー描画処理の浮動小数点・SIMD 値をプリエンプションの前後で維持するため FXSAVE と FXRSTOR が必要。
        "fxsave64 [rdi + 0x60]",
        // 新しいコンテキストを復元
        "fxrstor64 [rsi + 0x60]",
        "mov rax, [rsi + 0x48]", // 新しいrip
        "mov r11, [rsi + 0x50]", // 新しいrflags
        "mov rbx, [rsi + 0x10]", // rbx
        "mov r12, [rsi + 0x18]", // r12
        "mov r13, [rsi + 0x20]", // r13
        "mov r14, [rsi + 0x28]", // r14
        "mov r15, [rsi + 0x30]", // r15
        "mov rdi, [rsi + 0x38]", // rdi
        "mov rbp, [rsi + 0x08]", // rbp
        "mov rsp, [rsi + 0x00]", // rsp (rsiを最後に使う)
        // RDX は SysV の第 3 引数。旧状態の保存が終わり旧スタックの利用を終えたこの時点でのみ完了を公開する。
        "xor ecx, ecx",
        "xchg [rdx], rcx",
        "mov rsi, [rsi + 0x40]", // rsi (rspセット後、rsiを上書きしてOK)
        // RFLAGSを復元
        "push r11",
        "popfq",
        "jmp rax",
    );
}

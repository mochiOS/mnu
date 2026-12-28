//! IDT (Interrupt Descriptor Table) 管理
//!
//! IDTの初期化と例外ハンドラの定義

mod diagnostics;
use diagnostics::dump_invalid_opcode_diagnostics;

use super::user_stack::try_grow_user_stack;
use crate::{debug, error, mem::gdt, syscall, warn};
use spin::Once;
use x86_64::structures::gdt::SegmentSelector;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame};
use x86_64::{PhysAddr, PrivilegeLevel};

#[repr(align(4096))]
struct PageAligned<T>(T);

static IDT: PageAligned<Once<InterruptDescriptorTable>> = PageAligned(Once::new());

macro_rules! irq_handler {
    ($name:ident, $irq:expr, $vector:expr) => {
        extern "x86-interrupt" fn $name(mut stack_frame: InterruptStackFrame) {
            let entered_from_user = enter_from_user(&stack_frame);
            normalize_user_iret_frame(&mut stack_frame);
            crate::interrupt::dispatch::dispatch($irq);
            super::send_eoi($vector);
            leave_to_user(entered_from_user);
        }
    };
}

irq_handler!(irq2_interrupt_handler, 2, 34);
irq_handler!(irq3_interrupt_handler, 3, 35);
irq_handler!(irq4_interrupt_handler, 4, 36);
irq_handler!(irq5_interrupt_handler, 5, 37);
irq_handler!(irq6_interrupt_handler, 6, 38);
irq_handler!(irq7_interrupt_handler, 7, 39);
irq_handler!(irq8_interrupt_handler, 8, 40);
irq_handler!(irq9_interrupt_handler, 9, 41);
irq_handler!(irq10_interrupt_handler, 10, 42);
irq_handler!(irq11_interrupt_handler, 11, 43);
irq_handler!(irq13_interrupt_handler, 13, 45);
irq_handler!(irq14_interrupt_handler, 14, 46);
irq_handler!(irq15_interrupt_handler, 15, 47);

#[inline]
fn enter_from_user(stack_frame: &InterruptStackFrame) -> bool {
    crate::syscall::syscall_entry::kpti_enter_for_trap(
        stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3,
    )
}

#[inline]
fn leave_to_user(entered_from_user: bool) {
    crate::syscall::syscall_entry::kpti_leave_after_trap(entered_from_user);
}

fn normalize_user_iret_frame(stack_frame: &mut InterruptStackFrame) {
    if stack_frame.code_segment.rpl() != PrivilegeLevel::Ring3 {
        return;
    }

    let user_cs = SegmentSelector(crate::mem::gdt::user_code_selector() | 0x3);
    let user_ss = SegmentSelector(crate::mem::gdt::user_data_selector() | 0x3);
    unsafe {
        stack_frame.as_mut().update(|frame| {
            frame.code_segment = user_cs;
            frame.stack_segment = user_ss;
        });
    }
}

/// IDTを初期化
pub fn init() {
    debug!("Initializing IDT...");

    let idt = IDT.0.call_once(build_idt);
    idt.load();

    // IDTが正しくロードされたか確認
    use x86_64::instructions::tables::sidt;
    let idtr = sidt();
    debug!(
        "IDT loaded: base={:p}, limit={}",
        idtr.base.as_ptr::<u8>(),
        idtr.limit
    );
}

/// 共通の割り込み記述子テーブルを初回だけ構築する。
fn build_idt() -> InterruptDescriptorTable {
    let mut idt = InterruptDescriptorTable::new();
    install_exceptions(&mut idt);
    install_pic_handlers(&mut idt);
    install_system_vectors(&mut idt);
    idt
}

fn install_exceptions(idt: &mut InterruptDescriptorTable) {
    // CPU例外ハンドラ
    idt.divide_error.set_handler_fn(divide_error_handler);
    idt.debug.set_handler_fn(debug_handler);
    idt.non_maskable_interrupt.set_handler_fn(nmi_handler);
    idt.breakpoint.set_handler_fn(breakpoint_handler);
    idt.overflow.set_handler_fn(overflow_handler);
    idt.bound_range_exceeded
        .set_handler_fn(bound_range_exceeded_handler);
    idt.invalid_opcode.set_handler_fn(invalid_opcode_handler);
    idt.device_not_available
        .set_handler_fn(device_not_available_handler);

    // ダブルフォルトハンドラ（専用スタック使用）
    unsafe {
        idt.double_fault
            .set_handler_fn(double_fault_handler)
            .set_stack_index(gdt::DOUBLE_FAULT_IST_INDEX);
    }

    idt.invalid_tss.set_handler_fn(invalid_tss_handler);
    idt.segment_not_present
        .set_handler_fn(segment_not_present_handler);
    idt.stack_segment_fault
        .set_handler_fn(stack_segment_fault_handler);
    idt.general_protection_fault
        .set_handler_fn(general_protection_fault_handler);
    unsafe {
        // Rust の割り込み ABI では汎用レジスタが隠れるため、入口のアセンブリで
        // 全汎用レジスタを保存し、IRET の前に CPU のエラーコードを取り除く。
        idt.page_fault
            .set_handler_addr(crate::arch::memory::VirtAddr::new(
                super::page_fault::entry as *const () as u64,
            ));
    }
    idt.x87_floating_point
        .set_handler_fn(x87_floating_point_handler);
    idt.alignment_check.set_handler_fn(alignment_check_handler);
    idt.machine_check.set_handler_fn(machine_check_handler);
    idt.simd_floating_point
        .set_handler_fn(simd_floating_point_handler);
    idt.virtualization.set_handler_fn(virtualization_handler);
}

fn install_pic_handlers(idt: &mut InterruptDescriptorTable) {
    // ハードウェア割り込みハンドラ（32-47番）
    unsafe {
        idt[32].set_handler_addr(crate::arch::memory::VirtAddr::new(
            super::timer::timer_interrupt_handler as *const () as u64,
        ));
    }
    idt[33].set_handler_fn(keyboard_interrupt_handler); // キーボード IRQ1（C-2 修正）
    idt[44].set_handler_fn(mouse_interrupt_handler); // マウス IRQ12（PS/2 AUX）

    // それ以外のハードウェア割り込みはとりあえずスタブ
    idt[34].set_handler_fn(irq2_interrupt_handler);
    idt[35].set_handler_fn(irq3_interrupt_handler);
    idt[36].set_handler_fn(irq4_interrupt_handler);
    idt[37].set_handler_fn(irq5_interrupt_handler);
    idt[38].set_handler_fn(irq6_interrupt_handler);
    idt[39].set_handler_fn(irq7_interrupt_handler);
    idt[40].set_handler_fn(irq8_interrupt_handler);
    idt[41].set_handler_fn(irq9_interrupt_handler);
    idt[42].set_handler_fn(irq10_interrupt_handler);
    idt[43].set_handler_fn(irq11_interrupt_handler);
    idt[45].set_handler_fn(irq13_interrupt_handler);
    idt[46].set_handler_fn(irq14_interrupt_handler);
    idt[47].set_handler_fn(irq15_interrupt_handler);
}

fn install_system_vectors(idt: &mut InterruptDescriptorTable) {
    // システムコール割り込み (0x80)
    // naked functionなので、手動で設定
    unsafe {
        let handler_addr = syscall::syscall_interrupt_handler as *const () as u64;
        idt[0x80]
            .set_handler_addr(crate::arch::memory::VirtAddr::new(handler_addr))
            .set_privilege_level(PrivilegeLevel::Ring3);
    }

    // 48-255番も念のため設定（未使用の割り込みベクタ）
    for i in 48..=255 {
        if i == 0x80 {
            continue;
        }
        idt[i].set_handler_fn(generic_interrupt_handler);
    }
    unsafe {
        idt[48].set_handler_addr(crate::arch::memory::VirtAddr::new(
            super::timer::local_timer_interrupt_handler as *const () as u64,
        ));
    }
    idt[crate::mem::tlb_shootdown::VECTOR].set_handler_fn(tlb_shootdown_handler);
    idt[crate::task::scheduler::WAKE_VECTOR].set_handler_fn(cpu_wake_handler);
}

extern "x86-interrupt" fn tlb_shootdown_handler(mut stack_frame: InterruptStackFrame) {
    let entered_from_user = enter_from_user(&stack_frame);
    normalize_user_iret_frame(&mut stack_frame);
    crate::mem::tlb_shootdown::service_pending();
    crate::smp::local_apic_eoi();
    leave_to_user(entered_from_user);
}

extern "x86-interrupt" fn cpu_wake_handler(mut stack_frame: InterruptStackFrame) {
    let entered_from_user = enter_from_user(&stack_frame);
    normalize_user_iret_frame(&mut stack_frame);
    crate::smp::local_apic_eoi();
    crate::task::scheduler::reschedule_on_wake(
        stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3,
    );
    leave_to_user(entered_from_user);
}

fn terminate_user_exception(
    frame: &InterruptStackFrame,
    vector: u32,
    error_code: u64,
    address: u64,
    cause: u32,
) -> ! {
    if let Some(id) = crate::task::current_thread_id() {
        crate::task::with_thread_mut(id, |thread| {
            thread.note_exception(crate::util::process_diagnostics::Exception {
                timestamp_ns: crate::syscall::time::monotonic_nanoseconds(),
                vector,
                cause,
                error_code,
                address,
                instruction: frame.instruction_pointer.as_u64(),
                stack_pointer: frame.stack_pointer.as_u64(),
            })
        });
    }
    crate::task::scheduler::exit_current_process(u64::MAX)
}

extern "x86-interrupt" fn divide_error_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: DIVIDE ERROR ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 0, 0, 0, 0);
    } else {
        halt_cpu();
    }
}

/// デバッグ例外ハンドラ
///
/// デバッグ例外は、ブレークポイントやシングルステップなどのデバッグイベントで発生する
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn debug_handler(stack_frame: InterruptStackFrame) {
    let entered_from_user = enter_from_user(&stack_frame);
    debug!("EXCEPTION: DEBUG");
    debug!("{:#?}", stack_frame);
    leave_to_user(entered_from_user);
}

/// NMI (Non-Maskable Interrupt) ハンドラ
///
/// NMIはマスクできない割り込みで、通常はハードウェアの障害や緊急事態を知らせるために使用される
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn nmi_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    error!("EXCEPTION: NON-MASKABLE INTERRUPT");
    warn!("{:#?}", stack_frame);
    halt_cpu();
}

/// ブレークポイント例外ハンドラ
///
/// ブレークポイント例外は、INT3命令によって発生する。デバッグ目的で使用する
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn breakpoint_handler(stack_frame: InterruptStackFrame) {
    let entered_from_user = enter_from_user(&stack_frame);
    warn!("EXCEPTION: BREAKPOINT");
    debug!("{:#?}", stack_frame);
    leave_to_user(entered_from_user);
}

/// オーバーフロー例外ハンドラ
///
/// オーバーフロー例外は、INTO命令によって発生する。算術演算の結果がオーバーフローした場合に使用される
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn overflow_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: OVERFLOW ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 4, 0, 0, 0);
    } else {
        halt_cpu();
    }
}

/// BOUND RANGE EXCEEDED例外ハンドラ
///
/// BOUND RANGE EXCEEDED例外は、BOUND命令によって発生する。配列の範囲外アクセスなどで使用される
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn bound_range_exceeded_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: BOUND RANGE EXCEEDED ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 5, 0, 0, 0);
    } else {
        halt_cpu();
    }
}

/// 無効命令例外ハンドラ
///
/// 無効命令例外は、CPUが認識できない命令が実行されたときに発生する。ユーザーモードで発生した場合はプロセスを終了させ、カーネルモードで発生した場合はシステム全体を停止する
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn invalid_opcode_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    // ユーザーモードかチェック（code_segmentのRPLビットを確認）
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;

    error!(
        "EXCEPTION: INVALID OPCODE ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    if is_user_mode {
        error!("User-mode invalid opcode diagnostics are redacted in this path");
    } else {
        dump_invalid_opcode_diagnostics(&stack_frame);
    }

    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 6, 0, 0, 0);
    } else {
        halt_cpu();
    }
}

/// デバイス利用不可例外ハンドラ
///
/// デバイス利用不可例外は、FPUやSIMD命令を使用しようとしたときに、対応するデバイスが利用できない場合に発生する。通常はFPUの初期化が必要な場合に発生することが多い
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn device_not_available_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: DEVICE NOT AVAILABLE ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 7, 0, 0, 0);
    } else {
        halt_cpu();
    }
}

/// ダブルフォルト例外ハンドラ
///
/// ダブルフォルトは、例外が発生した際にさらに例外が発生した場合に発生する。通常はスタックオーバーフローや重大なシステムエラーが原因で発生することが多い。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
/// - `error_code`: ダブルフォルトのエラーコード（通常は0だが、特定の条件下で値が設定されることがある）
extern "x86-interrupt" fn double_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) -> ! {
    error!("EXCEPTION: DOUBLE FAULT");
    error!("Error code: {:#x}", error_code);
    error!("{:#?}", stack_frame);
    halt_forever();
}

/// TSS無効例外ハンドラ
///
/// TSS無効例外は、タスクスイッチングや特定のスタック操作が行われた際に、TSSが無効である場合に発生する。通常はTSSの設定ミスや不正なタスクスイッチングが原因で発生することが多い。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
/// - `error_code`: TSS無効例外のエラーコード（通常は0だが、特定の条件下で値が設定されることがある）
extern "x86-interrupt" fn invalid_tss_handler(stack_frame: InterruptStackFrame, error_code: u64) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: INVALID TSS ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("Error code: {:#x}", error_code);
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 10, error_code, 0, 0);
    } else {
        halt_cpu();
    }
}

/// セグメント不存在例外ハンドラ
///
/// セグメント不存在例外は、セグメントレジスタが無効なセグメントを指している場合に発生する。通常はGDTやLDTの設定ミスが原因で発生することが多い。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
/// - `error_code`: セグメント不存在例外のエラーコード（通常は0だが、特定の条件下で値が設定されることがある）
extern "x86-interrupt" fn segment_not_present_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: SEGMENT NOT PRESENT ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("Error code: {:#x}", error_code);
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 11, error_code, 0, 0);
    } else {
        halt_cpu();
    }
}

/// スタックセグメントフォルト例外ハンドラ
///
/// スタックセグメントフォルトは、スタックセグメントにアクセスしようとした際に、スタックセグメントが無効である場合に発生する。通常はスタックオーバーフローや不正なスタック操作が原因で発生することが多い。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
/// - `error_code`: スタックセグメントフォルトのエラーコード（通常は0だが、特定の条件下で値が設定されることがある）
extern "x86-interrupt" fn stack_segment_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;

    error!(
        "EXCEPTION: STACK SEGMENT FAULT ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("Error code: {:#x}", error_code);
    warn!("{:#?}", stack_frame);

    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 12, error_code, 0, 0);
    } else {
        halt_cpu();
    }
}

/// 一般保護例外ハンドラ
///
/// 一般保護例外は、セグメント違反やアクセス違反などの保護違反が発生した場合に発生する。ユーザーモードで発生した場合はプロセスを終了させ、カーネルモードで発生した場合はシステム全体を停止する。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
/// - `error_code`: 一般保護例外のエラーコード（エラーコードのビットフィールドには、外部割り込みか、どのテーブルからの例外かなどの情報が含まれる）
extern "x86-interrupt" fn general_protection_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;

    error!(
        "EXCEPTION: GENERAL PROTECTION FAULT ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("Error code: {:#x}", error_code);

    // エラーコードの詳細を解析
    let external = (error_code & 0x1) != 0;
    let table = (error_code >> 1) & 0x3;
    let index = (error_code >> 3) & 0x1FFF;

    error!(
        "  External: {}, Table: {} ({}), Index: {}",
        external,
        table,
        match table {
            0 => "GDT",
            1 => "IDT",
            2 | 3 => "LDT",
            _ => "Unknown",
        },
        index
    );

    warn!("{:#?}", stack_frame);

    if is_user_mode {
        // 無効命令例外と同様に、ユーザーのレジスタ値でカーネルの CR3 経由の
        // 物理メモリを任意に読み取れないようにする。
        error!("User-mode protection diagnostics are redacted in this path");
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 13, error_code, 0, 0);
    } else {
        halt_cpu();
    }
}

fn translate_current_user_fault(expected_root: u64, address: u64) -> Option<u64> {
    let pid = crate::syscall::security::current_process_id()?;
    crate::task::with_process(pid, |process| {
        if process.page_table() != Some(expected_root) {
            return None;
        }
        // 変換が完了するまでルートと下位のページテーブルを保持する。
        // ログの整形には物理フレームへの参照を渡さない。
        crate::mem::paging::virt_to_phys_in_table(expected_root, address)
    })
    .flatten()
}

/// ページフォルト例外ハンドラ
///
/// ページフォルトは、仮想メモリ管理に関連する例外で、アクセス違反やページの不在などが原因で発生する。ユーザーモードで発生した場合はプロセスを終了させ、カーネルモードで発生した場合はシステム全体を停止する。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
/// - `error_code`: ページフォルトのエラーコード（エラーコードのビットフィールドには、ページが存在しないか、書き込みアクセスか、ユーザーモードかなどの情報が含まれる）
pub(super) fn page_fault_handler(
    mut stack_frame: InterruptStackFrame,
    error_code: x86_64::structures::idt::PageFaultErrorCode,
    registers: &mut crate::cpu::context::PageFaultFrame,
    entered_from_user: bool,
) {
    #[cfg(feature = "performance-instrumentation")]
    let _allocation_scope = crate::performance::AllocationScope::enter(
        crate::performance::AllocationSubsystem::PageFault,
    );
    crate::performance::increment(crate::performance::CounterMetric::PageFaults, 1);
    use crate::arch::memory::VirtAddr;
    use x86_64::registers::control::Cr2;

    let faulting_addr = Cr2::read().unwrap_or(VirtAddr::new(0));
    let is_user_mode = error_code.contains(x86_64::structures::idt::PageFaultErrorCode::USER_MODE);
    normalize_user_iret_frame(&mut stack_frame);
    if is_user_mode {
        registers.iret.cs = crate::mem::gdt::user_code_selector() as u64 | 3;
        registers.iret.ss = crate::mem::gdt::user_data_selector() as u64 | 3;
    }
    // 通常の要求時ページ割り当てでは with_process_vm がルートを取得する。
    // 別途取得するのは COW と最終診断だけで、COW の解決に失敗した場合も同じルートを使う。
    let user_page_table = core::cell::LazyCell::new(|| {
        crate::task::current_thread_id()
            .and_then(|tid| crate::task::with_thread(tid, |thread| thread.process_id()))
            .and_then(|pid| {
                crate::task::with_process(pid, |process| process.page_table()).flatten()
            })
    });

    let mut copy_on_write_failed = false;
    let cow_table = if is_user_mode
        && error_code.contains(x86_64::structures::idt::PageFaultErrorCode::PROTECTION_VIOLATION)
        && error_code.contains(x86_64::structures::idt::PageFaultErrorCode::CAUSED_BY_WRITE)
    {
        *user_page_table
    } else {
        None
    };

    if let Some(table) = cow_table {
        match crate::syscall::process::resolve_user_copy_on_write(table, faulting_addr.as_u64()) {
            Ok(true) => {
                leave_to_user(entered_from_user);
                return;
            }
            Ok(false) => {}
            Err(crate::Kernel::Memory(crate::result::Memory::Busy)) => {
                crate::task::yield_now();
                leave_to_user(entered_from_user);
                return;
            }
            Err(error) => {
                warn!("copy-on-write fault resolution failed: {:?}", error);
                copy_on_write_failed = true;
            }
        }
    }

    let mut fault_cause = mnu_abi::MemoryFaultCause::Unresolved;
    if is_user_mode && !copy_on_write_failed {
        match crate::syscall::process::handle_user_memory_fault(
            faulting_addr.as_u64(),
            error_code.contains(x86_64::structures::idt::PageFaultErrorCode::CAUSED_BY_WRITE),
            error_code.contains(x86_64::structures::idt::PageFaultErrorCode::INSTRUCTION_FETCH),
            !error_code.contains(x86_64::structures::idt::PageFaultErrorCode::PROTECTION_VIOLATION),
        ) {
            Ok(()) => {
                leave_to_user(entered_from_user);
                return;
            }
            Err(fault) if fault.is_retryable() => {
                // 解決処理は仮想メモリとキャッシュのガードをすべて解放済み。
                // 所有者の更新が終わるまで待ち、レジスタの変更やユーザーへの通知を行わずに元の命令を再試行する。
                crate::task::yield_now();
                leave_to_user(entered_from_user);
                return;
            }
            Err(fault) => fault_cause = fault.cause(),
        }
    }

    if is_user_mode {
        let protection =
            error_code.contains(x86_64::structures::idt::PageFaultErrorCode::PROTECTION_VIOLATION);
        if (!protection && try_grow_user_stack(faulting_addr.as_u64()))
            || crate::syscall::prepare_user_exception(
                registers,
                faulting_addr.as_u64(),
                fault_cause,
            )
        {
            leave_to_user(entered_from_user);
            return;
        }
    }

    error!(
        "EXCEPTION: PAGE FAULT ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("Accessed address: {:#x}", faulting_addr.as_u64());
    error!("Error code: {:?}", error_code);
    error!(
        "  Present: {}, Write: {}, User: {}, Reserved: {}, Instruction: {}",
        error_code.contains(x86_64::structures::idt::PageFaultErrorCode::PROTECTION_VIOLATION),
        error_code.contains(x86_64::structures::idt::PageFaultErrorCode::CAUSED_BY_WRITE),
        is_user_mode,
        error_code.contains(x86_64::structures::idt::PageFaultErrorCode::MALFORMED_TABLE),
        error_code.contains(x86_64::structures::idt::PageFaultErrorCode::INSTRUCTION_FETCH)
    );

    let translated = if is_user_mode {
        (*user_page_table)
            .and_then(|table| translate_current_user_fault(table, faulting_addr.as_u64()))
            .map(PhysAddr::new)
    } else {
        crate::mem::paging::translate_addr(faulting_addr)
    };
    if let Some(phys) = translated {
        error!(
            "  Virtual {:#x} is mapped to physical {:#x}",
            faulting_addr.as_u64(),
            phys.as_u64()
        );
    } else {
        error!("  Virtual {:#x} is NOT mapped", faulting_addr.as_u64());
    }

    if is_user_mode {
        error!("  Memory fault cause: {:?}", fault_cause);
        log_faulting_user(&stack_frame);

        error!("Terminating faulting user process");
        debug!("{:#?}", stack_frame);
        terminate_user_exception(
            &stack_frame,
            14,
            error_code.bits(),
            faulting_addr.as_u64(),
            fault_cause as u32,
        );
    } else {
        // カーネルモードでのページフォルト: システム全体を停止
        error!("FATAL: Page fault in kernel mode!");
        error!("{:#?}", stack_frame);
        error!("Please report this to https://github.com/mochiOS/mnu/issues with the log above.");
        halt_cpu();
    }
}

/// x87浮動小数点例外ハンドラ
///
/// x87浮動小数点例外は、x87 FPU命令の実行中にエラーが発生した場合に発生する。通常はFPUの状態が不正な場合や、無効な操作が行われた場合に発生することが多い。
/// ユーザーモードで発生した場合はプロセスを終了させ、カーネルモードで発生した場合はシステム全体を停止する。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn x87_floating_point_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: X87 FLOATING POINT ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 16, 0, 0, 0);
    } else {
        halt_cpu();
    }
}

/// アライメントチェック例外ハンドラ
///
/// アライメントチェック例外は、特定のデータアクセスが適切にアライメントされていない場合に発生する。通常は、CPUが要求するアライメント要件を満たさないメモリアクセスが原因で発生することが多い。
/// ユーザーモードで発生した場合はプロセスを終了させ、カーネルモードで発生した場合はシステム全体を停止する。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
/// - `error_code`: アライメントチェック例外のエラーコード（エラーコードのビットフィールドには、ユーザーモードか、外部割り込みかなどの情報が含まれる）
extern "x86-interrupt" fn alignment_check_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: ALIGNMENT CHECK ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("Error code: {:#x}", error_code);
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 17, error_code, 0, 0);
    } else {
        halt_cpu();
    }
}

/// マシンチェック例外ハンドラ
///
/// マシンチェック例外は、ハードウェアの障害や重大なエラーが発生した場合に発生する。通常はCPUやメモリの障害、電源の問題などが原因で発生することが多い。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn machine_check_handler(stack_frame: InterruptStackFrame) -> ! {
    error!("EXCEPTION: MACHINE CHECK");
    error!("{:#?}", stack_frame);
    halt_forever();
}

/// SIMD浮動小数点例外ハンドラ
/// SIMD浮動小数点例外は、SIMD命令の実行中にエラーが発生した場合に発生する。通常は、SIMDレジスタの状態が不正な場合や、無効な操作が行われた場合に発生することが多い。
/// ユーザーモードで発生した場合はプロセスを終了させ、カーネルモードで発生した場合はシステム全体を停止する。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn simd_floating_point_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: SIMD FLOATING POINT ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 19, 0, 0, 0);
    } else {
        halt_cpu();
    }
}

/// 仮想化例外ハンドラ
/// 仮想化例外は、仮想化機能を使用している環境で、仮想化関連のエラーが発生した場合に発生する。通常は、仮想化機能の設定ミスや、仮想化環境でサポートされていない操作が原因で発生することが多い。
/// ユーザーモードで発生した場合はプロセスを終了させ、カーネルモードで発生した場合はシステム全体を停止する。
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
extern "x86-interrupt" fn virtualization_handler(stack_frame: InterruptStackFrame) {
    let _entered_from_user = enter_from_user(&stack_frame);
    let is_user_mode = stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3;
    error!(
        "EXCEPTION: VIRTUALIZATION ({})",
        if is_user_mode {
            "USER MODE"
        } else {
            "KERNEL MODE"
        }
    );
    error!("{:#?}", stack_frame);
    if is_user_mode {
        error!("Terminating faulting user process");
        terminate_user_exception(&stack_frame, 20, 0, 0, 0);
    } else {
        halt_cpu();
    }
}

/// キーボード割り込みハンドラ (IRQ1 / ベクタ 33)
///
/// IRQ1 をIDTに登録せずに放置するとキーストロークのたびに #GP が発生し
/// OS全体が停止する (C-2修正)。このハンドラはスキャンコードを読み捨て EOI を送る。
extern "x86-interrupt" fn keyboard_interrupt_handler(mut stack_frame: InterruptStackFrame) {
    let entered_from_user = enter_from_user(&stack_frame);
    normalize_user_iret_frame(&mut stack_frame);
    // マスターPICにEOIを送信 (IRQ1はマスターPICが担当)
    unsafe {
        super::pic::PIC_MASTER.end_of_interrupt();
    }
    leave_to_user(entered_from_user);
}

/// マウス割り込みハンドラ (IRQ12 / ベクタ 44)
extern "x86-interrupt" fn mouse_interrupt_handler(mut stack_frame: InterruptStackFrame) {
    let entered_from_user = enter_from_user(&stack_frame);
    normalize_user_iret_frame(&mut stack_frame);
    // IRQ12 はスレーブPIC配下なので、スレーブ→マスターの順でEOIを送る
    super::send_eoi(44);
    leave_to_user(entered_from_user);
}

/// 一般的な割り込みハンドラ（スタブ）
///
/// 一般的なハードウェア割り込み（例: キーボード、マウス、ネットワークカードなど）を処理するためのスタブハンドラ
/// とりあえず、割り込みが発生したことをログに出力し、EOIを送信するだけの簡単な実装
///
/// ## 引数
/// - `stack_frame`: 割り込み発生時のCPU状態を表す構造体
///
/// このハンドラは、将来的に各デバイスに対応した具体的な処理を実装するためのプレースホルダとして使用される予定
extern "x86-interrupt" fn generic_interrupt_handler(mut stack_frame: InterruptStackFrame) {
    let entered_from_user = enter_from_user(&stack_frame);
    normalize_user_iret_frame(&mut stack_frame);
    debug!("INTERRUPT: GENERIC");
    // マスターPICのみにEOIを送信する (LOW-01)
    // このハンドラはどのIRQから呼ばれるか不明のため、IRQ 0-7 (マスターのみ) を想定して
    // スレーブPICへの不正なEOI送信によるスプリアス割り込みを防ぐ。
    // IRQ 8-15 が必要なデバイスは専用ハンドラで両PICにEOIを送る。
    unsafe {
        super::pic::PIC_MASTER.end_of_interrupt();
    }
    leave_to_user(entered_from_user);
}

/// CPU割り込みを無効化してシステムを停止
fn halt_cpu() {
    crate::arch::interrupts::disable();
    loop {
        crate::arch::wait_for_interrupt();
    }
}

/// CPU割り込みを無効化してシステムを停止（戻らない）
fn halt_forever() -> ! {
    crate::arch::interrupts::disable();
    loop {
        crate::arch::wait_for_interrupt();
    }
}

fn log_faulting_user(stack_frame: &InterruptStackFrame) {
    let Some(tid) = crate::task::current_thread_id() else {
        return;
    };
    let Some((pid, pending)) = crate::task::with_thread(tid, |thread| {
        (thread.process_id(), thread.pending_exception())
    }) else {
        return;
    };
    // メモリ枯渇時にも出力できるよう、表のロックを重ねず固定長の名前だけコピーする。
    let snapshot = crate::task::with_process(pid, |process| process.name_snapshot());
    let name = snapshot
        .as_ref()
        .and_then(|(bytes, len)| core::str::from_utf8(bytes.get(..*len)?).ok())
        .unwrap_or("<unknown>");
    if let Some(first) = pending {
        error!(
            "Interrupted user exception: pid={:?}, tid={:?}, vector={}, cause={}, address={:#x}, rip={:#x}, rsp={:#x}",
            pid, tid, first.vector, first.cause, first.address, first.instruction, first.stack_pointer
        );
    }
    error!(
        "Faulting user context: pid={:?}, tid={:?}, process='{}', rip={:#x}, rsp={:#x}",
        pid,
        tid,
        name,
        stack_frame.instruction_pointer.as_u64(),
        stack_frame.stack_pointer.as_u64()
    );
}

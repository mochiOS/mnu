//! AArch64 の SVC 入口と EL1/EL0 のアドレス空間選択。
use crate::arch::exception::ExceptionFrame;

/// SVC は例外初期化で設定した VBAR_EL1 を使う。特権 CPU 固有ポインタは起動情報から設定済み。
pub fn init_syscall_current_cpu() {
    crate::percpu::init_current_cpu(crate::arch::stack_pointer());
    verify_kernel_page_table_before_rust();
}

pub fn init_syscall() {
    init_syscall_current_cpu();
}

pub fn update_kernel_rsp(stack: u64) {
    if stack == 0 || stack & 15 != 0 {
        crate::arch::halt();
    }
    crate::percpu::set_syscall_kernel_rsp(stack);
}

/// 所有する EL1 例外スタックを保持し、最後の EL0 遷移で SP_EL1 に設定する。カーネルの実行継続中は現 SP を維持する。
pub fn install_kernel_stack(stack: u64) {
    update_kernel_rsp(stack);
}

/// 特権ルート TTBR1 はプロセスの TTBR0 から独立している。CR3 型の切り替えは不要だが、想定外のルートは拒否する。
pub fn verify_kernel_page_table_before_rust() {
    let expected = crate::percpu::kernel_page_table_root();
    let active = crate::arch::memory::active_kernel_root()
        .start_address()
        .as_u64();
    if !crate::percpu::kernel_page_table_ready() || active != expected {
        crate::arch::halt();
    }
}

pub fn switch_to_kernel_page_table() -> u64 {
    verify_kernel_page_table_before_rust();
    0
}

/// 現スレッドの EL1 スタックに完全なカーネル所有フレームを保持した状態でのみ呼ぶ。ERET まで IRQ をマスクする。
/// 拒否した呼び出し元と即値は通常の例外処理に委ねる。
pub(crate) fn handle_svc(frame: &mut ExceptionFrame) -> bool {
    let Some((number, arguments)) = frame.syscall_request() else {
        return false;
    };
    let Some(id) = retain_user_trap(frame) else {
        return false;
    };
    let result = crate::syscall::entry_dispatch::dispatch_from_user(number, arguments);
    // 待機中にスタックや TTBR0 が変わる場合がある。メタデータとアップコールには実際に EL1 スタックを再開したスレッドを使う。
    crate::arch::interrupts::disable();
    if !frame.set_syscall_result(result) {
        crate::task::scheduler::exit_current_process(u64::MAX);
    }
    crate::syscall::upcall::prepare_syscall_return(frame);
    finish_user_trap(frame, id)
}

/// 同期トラップで待機やスケジュールを行う前に EL0 のレジスタと TLS を保持する。
pub(crate) fn retain_user_trap(frame: &ExceptionFrame) -> Option<crate::task::ThreadId> {
    crate::arch::interrupts::disable();
    crate::percpu::install_current_cpu_state();
    verify_kernel_page_table_before_rust();
    let context = frame.user_context()?;
    let tls = unsafe { crate::arch::tls::read_user_base() };
    let id = crate::task::current_thread_id()?;
    if !context.valid() || tls > 0x0000_7fff_ffff_ffff {
        crate::task::scheduler::exit_current_process(u64::MAX);
    }
    if crate::task::with_thread_mut(id, |thread| {
        thread.set_syscall_user_context(context);
        thread.set_fs_base(tls);
    })
    .is_none()
    {
        return None;
    }

    Some(id)
}

/// 待機し得るトラップの後で現スレッドの TTBR0 と TLS に戻る。
pub(crate) fn finish_user_trap(frame: &ExceptionFrame, id: crate::task::ThreadId) -> bool {
    crate::arch::interrupts::disable();
    if crate::task::current_thread_id() != Some(id) {
        crate::arch::halt();
    }
    if !frame.user_context().is_some_and(|context| context.valid()) {
        crate::task::scheduler::exit_current_process(u64::MAX);
    }
    let Some(root) = crate::syscall::syscall_entry::current_thread_user_page_table() else {
        crate::task::scheduler::exit_current_process(u64::MAX);
    };
    let Some(tls) = crate::task::with_thread(id, |thread| thread.fs_base()) else {
        crate::task::scheduler::exit_current_process(u64::MAX);
    };
    if root == 0 || root & 4095 != 0 || tls > 0x0000_7fff_ffff_ffff {
        crate::task::scheduler::exit_current_process(u64::MAX);
    }
    verify_kernel_page_table_before_rust();
    crate::cpu::reassert_runtime_hardening();
    crate::mem::paging::switch_page_table(root);
    unsafe { crate::arch::tls::write_user_base(tls) };
    true
}

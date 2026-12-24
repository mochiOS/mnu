use crate::task::ids::ThreadId;
use crate::task::thread::THREAD_QUEUE;

pub use crate::arch::context::{switch_context, Context};
pub(super) use crate::arch::fp::State as FloatingPointState;

/// CPUごとの初回スイッチ用ダミーコンテキスト（保存値は参照されない）。
static mut INITIAL_DUMMY_CONTEXTS: [Context; crate::percpu::MAX_CPUS] =
    [const { Context::new() }; crate::percpu::MAX_CPUS];

fn initial_dummy_context() -> *mut Context {
    let cpu = crate::percpu::current_cpu_id();
    unsafe { core::ptr::addr_of_mut!(INITIAL_DUMMY_CONTEXTS[cpu]) }
}

/// 別スレッドへ切替（通常呼び出し経路）
///
/// # 安全性
/// 呼び出し側は `next_id` が有効な実行可能スレッドであることを保証する必要がある。
pub unsafe fn switch_to_thread(current_id: Option<ThreadId>, next_id: ThreadId) {
    let queue = THREAD_QUEUE.lock();
    let next_slot = match queue.slot_index(next_id) {
        Some(slot) => slot,
        None => return,
    };
    drop(queue);
    switch_to_thread_with_slots(current_id, next_id, next_slot);
}

/// 別スレッドへ切替（通常呼び出し経路）
///
/// # 安全性
/// 呼び出し側は `next_id` が有効な実行可能スレッドであることを保証する必要がある。
pub unsafe fn switch_to_thread_with_slots(
    current_id: Option<ThreadId>,
    next_id: ThreadId,
    next_slot: usize,
) {
    // コンテキストスイッチ中は割り込みを禁止する
    // ロック解放からコンテキストスイッチまでの間に割り込みが入ると不整合が起きる可能性があるため
    crate::arch::interrupts::disable();
    let mut queue = THREAD_QUEUE.lock();

    let (old_ctx_ptr, current_process_id) = if let Some(id) = current_id {
        let Some(thread) = queue.get_mut(id) else {
            return;
        };
        if !thread.is_kernel_stack_guard_intact() {
            let bottom = thread.kernel_stack_bottom();
            let top = thread.kernel_stack_top();
            drop(queue);
            terminate_corrupted_thread(id, bottom, top);
            return;
        }
        (
            thread.context_mut() as *mut Context,
            Some(thread.process_id()),
        )
    } else {
        // 初回は保存したコンテキストを再利用しない。
        (initial_dummy_context(), None)
    };

    // 次のスレッドのコンテキストへのポインタとカーネルスタックトップを取得
    let resolved_next_slot = if queue
        .get_slot(next_slot)
        .is_some_and(|thread| thread.id() == next_id)
    {
        Some(next_slot)
    } else {
        queue.slot_index(next_id)
    };
    let Some(thread) = resolved_next_slot.and_then(|slot| queue.get_slot(slot)) else {
        return;
    };
    if thread.state() == super::ThreadState::Terminated {
        return;
    }

    let new_context_ptr = thread.context() as *const Context;
    let next_kstack_top = thread.kernel_stack_top();
    let saved_rsp = thread.context().stack_pointer();
    if saved_rsp < thread.kernel_stack_bottom() || saved_rsp >= next_kstack_top {
        crate::error!(
            "Refusing invalid kernel context: tid={:?} pid={:?} thread='{}' rip={:#x} rsp={:#x} kstack=[{:#x}..{:#x}]",
            next_id,
            thread.process_id(),
            thread.name(),
            thread.context().instruction_pointer(),
            saved_rsp,
            thread.kernel_stack_bottom(),
            next_kstack_top,
        );
        drop(queue);
        halt_invalid_context();
    }
    let next_process_id = thread.process_id();
    let next_fs_base = thread.fs_base();
    let _next_in_syscall = thread.in_syscall();

    let outgoing_marker =
        crate::percpu::begin_thread_switch(current_id.map(|id| id.as_u64()).unwrap_or(0));
    // キューが両コンテキストを所有する間に切り替え先への CPU 参照を公開する。
    // 他の CPU が選択から引き渡しまでの間に参照を見落として削除するのを防ぐ。
    crate::task::set_current_thread(Some(next_id), resolved_next_slot);
    drop(queue);
    crate::syscall::syscall_entry::switch_to_kernel_page_table();

    // CPU 状態を公開する前に割り込みとシステムコールの入口で使うスタックを選ぶ。
    crate::syscall::syscall_entry::install_kernel_stack(next_kstack_top);
    // SYSCALL 入口の swapgs により IA32_KERNEL_GS_BASE がユーザー値へ一時退避されるため、
    // ブロッキング syscall 中に他スレッドへ切り替える前に per-CPU GS ベースへ戻しておく。
    crate::percpu::install_current_cpu_state();
    let predictor_domain_changed = current_process_id != Some(next_process_id);
    if predictor_domain_changed {
        crate::cpu::branch_predictor_barrier();
    }
    crate::cpu::reassert_runtime_hardening();

    // 次のスレッドの FS ベースを復元 (TLS)
    unsafe {
        crate::arch::tls::write_user_base(next_fs_base);
    }

    // switch_context はカーネル管理領域上の Context とカーネルスタックを読む。
    // ユーザー CR3 に切り替えてから実行すると、KPTI で外した kernel heap 参照が
    // kernel-mode page fault になるため、実際の user CR3 への切替は iretq 直前に行う。
    switch_context(old_ctx_ptr, new_context_ptr, outgoing_marker);
}

fn terminate_corrupted_thread(id: ThreadId, bottom: u64, top: u64) {
    crate::error!(
        "Kernel stack guard corrupted: tid={:?}, kstack=[{:#x}..{:#x})",
        id,
        bottom,
        top
    );
    crate::audit::log(
        crate::audit::AuditEventKind::Quarantine,
        "context switch detected kernel stack corruption",
    );
    crate::task::terminate_thread(id);
}

fn halt_invalid_context() -> ! {
    crate::arch::interrupts::disable();
    loop {
        crate::arch::wait_for_interrupt();
    }
}

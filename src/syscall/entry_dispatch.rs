//! CPU の呼び出し ABI に依存しない、ネイティブ呼び出しの寿命管理。

pub(super) fn dispatch_from_user(num: u64, args: [u64; 6]) -> u64 {
    let current_tid = crate::task::current_thread_id();
    let current_slot = crate::task::current_thread_slot();

    if let Some(slot) = current_slot {
        crate::task::with_thread_at_slot_mut(slot, |t| t.set_in_syscall(true));
    } else if let Some(tid) = current_tid {
        crate::task::with_thread_mut(tid, |t| t.set_in_syscall(true));
    }

    let ret = super::dispatch(num, args[0], args[1], args[2], args[3], args[4], args[5]);
    // 別 CPU からの起床は処理中のカーネルに割り込めない。
    // 切替中もシステムコールを実行中として扱い、同じ CPU で処理を再開する。
    if crate::task::scheduler::remote_wake_pending()
        && current_tid.is_some_and(|id| {
            crate::task::with_thread(id, |thread| {
                thread.state() == crate::task::ThreadState::Running && thread.in_syscall()
            }) == Some(true)
        })
    {
        crate::task::schedule_and_switch();
    }

    // 切替中の終了要求に備え、終了確認とシステムコール完了を同じキューロックで保護する。
    // タスク終了前にロックを解放する。
    let finish = |thread: &mut crate::task::Thread| {
        if thread.state() == crate::task::ThreadState::Terminated {
            return true;
        }
        thread.set_in_syscall(false);
        false
    };
    let terminated = if let Some(slot) = current_slot {
        crate::task::with_thread_at_slot_mut(slot, finish)
    } else {
        current_tid.and_then(|id| crate::task::with_thread_mut(id, finish))
    };
    if terminated == Some(true) {
        crate::task::exit_current_task(0);
    }

    ret
}

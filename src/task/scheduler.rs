mod time_slice;

use crate::interrupt::spinlock::SpinLock;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Once;

use self::time_slice::time_slice_ticks_for_thread;
use super::context::switch_to_thread_with_slots;
use super::ids::{ThreadId, ThreadState};
use super::thread::{
    THREAD_QUEUE, current_thread_id, current_thread_slot, remove_thread, set_current_thread,
    set_thread_state, set_thread_state_at_slot, with_thread, with_thread_at_slot_mut,
    with_thread_mut,
};

/// CPUごとのタイムスライス
struct Scheduler {
    time_slice: u64,
    current_slice: u64,
}

impl Scheduler {
    fn new() -> Self {
        Self {
            time_slice: crate::config::kernel().scheduler.default_time_slice_ticks(),
            current_slice: 0,
        }
    }

    fn set_time_slice(&mut self, slice: u64) {
        self.time_slice = slice.max(1);
    }

    fn tick(&mut self) -> bool {
        if !is_scheduler_enabled() {
            return false;
        }

        self.current_slice += 1;
        if self.current_slice >= self.time_slice {
            self.reset_slice();
            true
        } else {
            false
        }
    }

    fn reset_slice(&mut self) {
        self.current_slice = 0;
    }
}

// 他のCPUのタイマー割り込みと同じキャッシュラインを更新しない。
#[repr(align(64))]
struct CpuScheduler(Once<SpinLock<Scheduler>>);

static SCHEDULERS: [CpuScheduler; crate::percpu::MAX_CPUS] =
    [const { CpuScheduler(Once::new()) }; crate::percpu::MAX_CPUS];
static SCHEDULER_ENABLED: AtomicBool = AtomicBool::new(false);

fn scheduler() -> &'static SpinLock<Scheduler> {
    SCHEDULERS[crate::percpu::current_cpu_id()]
        .0
        .call_once(|| SpinLock::new(Scheduler::new()))
}

/// スケジューラを初期化
pub fn init_scheduler() {
    SCHEDULER_ENABLED.store(true, Ordering::Release);
}

/// スケジューラが有効かどうか
pub fn is_scheduler_enabled() -> bool {
    SCHEDULER_ENABLED.load(Ordering::Acquire)
}

/// タイマー割り込み時に呼ばれる（タイマー割り込みハンドラから呼び出す）
///
/// # 戻り値
/// スケジューリングが必要な場合はtrue
pub fn scheduler_tick(user_mode: bool) -> bool {
    #[cfg(feature = "performance-instrumentation")]
    let _allocation_scope = crate::performance::AllocationScope::enter(
        crate::performance::AllocationSubsystem::Scheduler,
    );
    crate::task::reclaim_current_cpu_kernel_stack();
    let account_tick = |thread: &mut super::thread::Thread| {
        thread.note_cpu_tick(user_mode);
        thread.in_syscall()
    };
    let in_syscall = if let Some(slot) = current_thread_slot() {
        with_thread_at_slot_mut(slot, account_tick)
    } else {
        current_thread_id().and_then(|id| with_thread_mut(id, account_tick))
    };
    if in_syscall == Some(true) {
        return false;
    }

    let should_schedule = scheduler().lock().tick();
    // 起床通知では時間枠を使い切っていない。カーネルの臨界区間やシステムコールを中断しない。
    if !should_schedule && !(user_mode && wake_pending()) {
        return false;
    }

    let preempt = |thread: &mut super::thread::Thread| {
        thread.note_timer_preemption(user_mode);
        if should_schedule {
            thread.note_slice_exhausted();
        }
    };
    if let Some(slot) = current_thread_slot() {
        let _ = with_thread_at_slot_mut(slot, preempt);
    } else if let Some(tid) = current_thread_id() {
        let _ = with_thread_mut(tid, preempt);
    }
    true
}

/// 他の CPU からの起床通知でユーザー処理を切り替える。時計や消費時間は進めない。
/// カーネル処理の切り替えは通常の安全な時点まで待つ。
#[cfg(target_arch = "x86_64")]
pub(crate) fn reschedule_on_wake(user_mode: bool) {
    if !user_mode || !wake_pending() || !is_scheduler_enabled() {
        return;
    }
    let Some(id) = current_thread_id() else {
        return;
    };
    let preempt = with_thread_mut(id, |thread| {
        if thread.in_syscall() || thread.state() != ThreadState::Running {
            return false;
        }
        thread.note_timer_preemption(true);
        true
    });
    if preempt == Some(true) {
        schedule_and_switch();
    }
}

/// 次に実行すべきスレッドIDとスロットを取得
#[inline]
fn schedule_with_slot() -> Option<(ThreadId, usize)> {
    #[cfg(feature = "performance-instrumentation")]
    let started = crate::performance::timestamp();
    let selected = select_next_thread();
    #[cfg(feature = "performance-instrumentation")]
    crate::performance::record_latency(
        crate::performance::LatencyMetric::SchedulerRunQueue,
        started,
    );
    selected
}

// THREAD_QUEUE のロック中に更新する。次のスレッドを選ぶまで、
// 自 CPU の通知で他の CPU からの要求を消さない。
static WAKE_PENDING: [core::sync::atomic::AtomicU8; crate::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU8::new(0) }; crate::percpu::MAX_CPUS];

const LOCAL_WAKE: u8 = 1;
const REMOTE_WAKE: u8 = 2;

fn wake_pending() -> bool {
    WAKE_PENDING[crate::percpu::current_cpu_id()].load(core::sync::atomic::Ordering::Relaxed) != 0
}

pub(crate) fn remote_wake_pending() -> bool {
    WAKE_PENDING[crate::percpu::current_cpu_id()].load(core::sync::atomic::Ordering::Relaxed)
        == REMOTE_WAKE
}

fn record_wake(owner: usize) {
    let pending = &WAKE_PENDING[owner];
    if owner != crate::percpu::current_cpu_id() {
        pending.store(REMOTE_WAKE, core::sync::atomic::Ordering::Relaxed);
    } else if pending.load(core::sync::atomic::Ordering::Relaxed) == 0 {
        pending.store(LOCAL_WAKE, core::sync::atomic::Ordering::Relaxed);
    }
}

fn running_slot(queue: &super::thread::ThreadQueue, id: ThreadId) -> Option<usize> {
    current_thread_slot()
        .filter(|&slot| queue.get_slot(slot).is_some_and(|thread| thread.id() == id))
        .or_else(|| queue.slot_index(id))
}

fn select_next_thread() -> Option<(ThreadId, usize)> {
    let mut queue = THREAD_QUEUE.lock();

    let cpu = crate::percpu::current_cpu_id();
    WAKE_PENDING[cpu].store(0, core::sync::atomic::Ordering::Relaxed);
    let current = current_thread_id();
    let current_slot = current.and_then(|id| running_slot(&queue, id));

    // 現在のスレッドの状態を Running から Ready に戻す
    let running = current_slot.filter(|&slot| {
        queue
            .get_slot(slot)
            .is_some_and(|thread| thread.state() == ThreadState::Running)
    });
    if let Some(slot) = running {
        queue.set_state_at_slot(slot, ThreadState::Ready);
    }

    // 次の Ready スレッドを探す
    let next_slot = queue.next_ready_slot_for_cpu_after(current_slot, cpu)?;
    let thread = queue.get_slot_mut(next_slot)?;
    #[cfg(feature = "performance-instrumentation")]
    let wakeup_started = thread.take_wakeup_started_cycles();

    if cpu != 0 && thread.cpu_affinity().is_none() {
        crate::debug!(
            "SMP CPU {} claimed thread {:?} '{}' rsp={:#x} rip={:#x}",
            cpu,
            thread.id(),
            thread.name(),
            thread.context().stack_pointer(),
            thread.context().instruction_pointer(),
        );
    }

    thread.note_dispatch(cpu);
    let next_id = thread.id();
    let next_pid = thread.process_id();
    let interactive_score = thread.interactive_score();
    let cpu_burst_score = thread.cpu_burst_score();

    // 見つけた次のスレッドを Running 状態に設定
    queue.set_state_at_slot(next_slot, ThreadState::Running);

    // ハンドルの破棄や終了通知ではプロセスをロックしたままスレッドを起こす。
    // 逆順のロックによる CPU 間のデッドロックを避けるため、選択と状態遷移を終えたら
    // 必要な情報だけを残し、プロセス表に触れる前にキューのロックを外す。
    drop(queue);

    let (process_priority, is_foreground) = crate::task::with_process(next_pid, |process| {
        (process.priority(), process.is_foreground())
    })
    .unwrap_or((0, false));
    let next_time_slice = time_slice_ticks_for_thread(
        is_foreground,
        process_priority,
        interactive_score,
        cpu_burst_score,
    );

    #[cfg(feature = "performance-instrumentation")]
    if let Some(started) = wakeup_started {
        crate::performance::record_latency(
            crate::performance::LatencyMetric::SchedulerWakeup,
            started,
        );
    }
    let mut scheduler = scheduler().lock();
    scheduler.set_time_slice(next_time_slice);
    scheduler.reset_slice();

    Some((next_id, next_slot))
}

/// 現在のスレッドを明示的にCPUを手放す（yield）
///
/// スケジューラを呼び出して次のスレッドに切り替える
pub fn yield_now() {
    // 入出力待ちや一時的な障害の間も、保留中の仮想メモリ操作の取り消しを進める。
    // ロック取得を試すだけで、待機や IPC は行わない。
    crate::mem::extent_transaction::flush();
    if !is_scheduler_enabled() {
        return;
    }

    // スケジューリングと切り替えは割り込み禁止区間で実行し、
    // 状態更新と実際の切替の間に割り込みが入る競合窓を防ぐ。
    crate::arch::interrupts::without_interrupts(switch_after_yield);
}

fn switch_after_yield() {
    let Some((next_id, next_slot)) = schedule_with_slot() else {
        return;
    };

    let current = current_thread_id();
    if Some(next_id) == current {
        return;
    }

    unsafe { switch_to_thread_with_slots(current, next_id, next_slot) };
}

/// スレッドをブロック状態にする
///
/// 現在のスレッドをBlocked状態にして、次のスレッドにスケジューリング
pub fn block_current_thread() {
    let Some(current_id) = current_thread_id() else {
        return;
    };

    let _ = with_thread_mut(current_id, |thread| thread.note_voluntary_yield());
    if let Some(slot) = current_thread_slot() {
        set_thread_state_at_slot(slot, ThreadState::Blocked);
    } else {
        set_thread_state(current_id, ThreadState::Blocked);
    }

    yield_now();
}

/// スレッドをスリープ状態にする
///
/// 指定されたスレッドをSleeping状態にする
pub fn sleep_thread(id: ThreadId) {
    if Some(id) == current_thread_id() {
        let _ = with_thread_mut(id, |thread| thread.note_voluntary_yield());
    }
    set_thread_state(id, ThreadState::Sleeping);
}

/// スレッドを起床させる
///
/// Sleeping/Blocked状態のスレッドをReady状態にする。
/// Ready状態の場合は pending_wakeup フラグを立てて競合を防ぐ。
pub fn wake_thread(id: ThreadId) {
    wake_waiter(id, false);
}

/// カーネルの待ち行列に登録されたスレッドを起こす。
///
/// 登録直後はまだ実行中のことがある。休眠に入るまでの通知を保持し、
/// sleep_thread_unless_woken が通知を取りこぼさないようにする。
pub fn wake_registered_waiter(id: ThreadId) {
    wake_waiter(id, true);
}

/// 待機中の別の CPU を起こす。タイマーを進めず、カーネル処理も中断しない。
/// 割り込みから戻ると待機ループが実行可能なスレッドを再確認する。
pub(crate) const WAKE_VECTOR: u8 = 50;

/// 状態、起床通知、実行可能ビットを同じロックで更新する。
/// 実行中のスレッドを再び実行可能にしたり、状態確認中に通知を失ったりしないため。
fn wake_waiter(id: ThreadId, latch_running: bool) {
    let mut queue = THREAD_QUEUE.lock();
    let Some(slot) = queue.slot_index(id) else {
        return;
    };
    let Some(thread) = queue.get_slot_mut(slot) else {
        return;
    };
    let wake_cpu = match thread.state() {
        ThreadState::Sleeping | ThreadState::Blocked => {
            thread.note_interactive_wakeup();
            let cpu = thread.cpu_affinity();
            record_runnable_wake(cpu.filter(|_| !thread.is_scheduling_suspended()));
            queue.set_state_at_slot(slot, ThreadState::Ready);
            cpu
        }
        ThreadState::Ready => {
            thread.set_pending_wakeup();
            None
        }
        ThreadState::Running if latch_running => {
            thread.set_pending_wakeup();
            None
        }
        _ => None,
    };
    // 起床先の CPU もスレッドの選択に同じロックを使う。解放してから IPI を送る。
    drop(queue);
    if let Some(cpu) = wake_cpu.filter(|&cpu| cpu != crate::percpu::current_cpu_id()) {
        let _ = crate::smp::send_fixed_ipi(cpu as u32, WAKE_VECTOR);
    }
}

fn record_runnable_wake(cpu: Option<usize>) {
    if let Some(owner) = cpu {
        record_wake(owner);
    }
}

/// 現在のスレッドをスリープ状態にする。
///
/// pending_wakeup フラグが立っていれば眠らずに即座に返す（競合回避）。
/// # 戻り値
/// `true` なら実行を譲る。`false` なら通知済みなので待機条件を再確認する。
pub fn sleep_thread_unless_woken(id: ThreadId) -> bool {
    // wake_waiter と同じロックの下で、通知の消費か休眠への遷移を行う。
    let mut queue = THREAD_QUEUE.lock();
    let Some(slot) = running_slot(&queue, id) else {
        return true;
    };
    let Some(thread) = queue.get_slot_mut(slot) else {
        return true;
    };
    if thread.take_pending_wakeup() {
        return thread.is_scheduling_suspended() || thread.state() == ThreadState::Terminated;
    }
    if Some(id) == current_thread_id() {
        thread.note_voluntary_yield();
    }
    queue.set_state_at_slot(slot, ThreadState::Sleeping);
    true
}

/// スレッドを終了させる
///
/// 指定されたスレッドをTerminated状態にして削除
pub fn terminate_thread(id: ThreadId) {
    let cpu_referenced = super::thread::mark_thread_terminated(id);
    let running_elsewhere = Some(id) != current_thread_id() && cpu_referenced == Some(true);

    if Some(id) == current_thread_id() {
        crate::syscall::address_wait::remove_waiter(id);
        // 終了したスレッドがこのシステムコールに復帰することはない。
        let kernel_stack = unsafe { remove_thread(id) }
            .map(|thread| thread.kernel_stack_base())
            .unwrap_or(0);
        crate::task::retire_current_kernel_stack(kernel_stack);
        set_current_thread(None, None);
        yield_now();
        crate::arch::interrupts::disable();
        loop {
            crate::arch::wait_for_interrupt();
        }
    }

    if running_elsewhere {
        crate::warn!(
            "retaining remotely running terminated thread {:?} until CPU handoff",
            id
        );
        return;
    }
    crate::syscall::address_wait::remove_waiter(id);
    // 終了済みのため再選択されず、他の CPU も実行していないことを確認済み。
    if let Some(thread) = unsafe { remove_thread(id) } {
        crate::task::free_kernel_stack(thread.kernel_stack_base());
    }
}

pub(crate) struct ImageQuiescence {
    held: [Option<ThreadId>; super::thread::ThreadQueue::MAX_THREADS],
}

/// 呼び出し側はイメージ切り替えを排他し、プロセスや仮想メモリのロックは持たない。
/// キューで新たな実行を止め、各 CPU の切り替え完了を待つ。
/// メモリ管理の臨界区間で CPU を強制停止しない。
pub(crate) fn quiesce_image_siblings(
    process: super::ProcessId,
    owner: ThreadId,
) -> ImageQuiescence {
    let held = THREAD_QUEUE.lock().hold_image_siblings(process, owner);
    let guard = ImageQuiescence { held };
    while guard
        .held
        .iter()
        .flatten()
        .any(|id| crate::percpu::thread_is_cpu_referenced(id.as_u64()))
    {
        yield_now();
    }
    guard
}

impl Drop for ImageQuiescence {
    fn drop(&mut self) {
        let mut queue = THREAD_QUEUE.lock();
        for &id in self.held.iter().flatten() {
            queue.release_image_hold(id);
        }
    }
}

/// 呼び出し側はイメージ切り替えを排他し、失敗しうる準備を完了している。
/// 全兄弟スレッドのスタックと実行状態の切り替えが終わるまで旧アドレス空間を保持する。
pub(crate) fn retire_image_siblings(process: super::ProcessId, owner: ThreadId) {
    retire_process_threads(process, Some(owner));
}

/// イメージ切り替えの排他か STOPPING 状態でスレッドの新規作成を防ぐ。
/// 他の CPU がスタックや実行状態を参照する間はマッピングの解放も終了の公開も行わない。
pub(crate) fn retire_process_threads(process: super::ProcessId, owner: Option<ThreadId>) {
    // イメージの準備が完了した後に、失敗しうるメモリ確保を行わない。
    let mut siblings = [None; super::thread::ThreadQueue::MAX_THREADS];
    let mut count = 0;
    crate::task::for_each_thread(|thread| {
        if thread.process_id() == process && Some(thread.id()) != owner {
            siblings[count] = Some(thread.id());
            count += 1;
        }
    });
    for &sibling in siblings.iter().flatten() {
        terminate_thread(sibling);
    }

    while !reap_siblings(&mut siblings[..count]) {
        yield_now();
    }
}

fn reap_siblings(siblings: &mut [Option<ThreadId>]) -> bool {
    for slot in siblings.iter_mut() {
        reap_sibling(slot);
    }

    siblings.iter().all(Option::is_none)
}

fn reap_sibling(slot: &mut Option<ThreadId>) {
    let Some(id) = *slot else {
        return;
    };

    if let Some(thread) = super::thread::remove_quiescent_terminated_thread(id) {
        crate::syscall::address_wait::remove_waiter(id);
        crate::task::free_kernel_stack(thread.kernel_stack_base());
        *slot = None;
    } else if crate::task::with_thread(id, |_| ()).is_none() {
        *slot = None;
    }
}

/// 現在のタスクを終了させる（exitシステムコール用）
///
/// 現在のスレッドをTerminated状態にして削除し、次のスレッドにスケジューリング
pub fn exit_current_task(exit_code: u64) -> ! {
    if let Some(current_id) = current_thread_id() {
        finish_current_thread(current_id, exit_code);
    }

    halt_scheduler("scheduler observed no more user threads");
}

fn finish_current_thread(current_id: ThreadId, exit_code: u64) {
    crate::debug!("Exiting thread {:?} with code {}", current_id, exit_code);
    if let Some(pid) = super::thread::begin_thread_exit(current_id) {
        finish_process(pid, current_id, exit_code);
    }

    // 次のスレッドを選ぶ前に、終了したスレッドを実行対象から外す。
    set_thread_state(current_id, ThreadState::Terminated);
    set_current_thread(None, None);

    crate::arch::interrupts::without_interrupts(|| switch_after_exit(current_id));

    // 切り替え先がない場合だけここに戻る。終了したスレッドは再開しない。
    crate::syscall::address_wait::remove_waiter(current_id);
    if let Some(thread) = unsafe { remove_thread(current_id) } {
        crate::task::retire_current_kernel_stack(thread.kernel_stack_base());
    }
}

fn finish_process(pid: super::ProcessId, current_id: ThreadId, exit_code: u64) {
    retire_process_threads(pid, Some(current_id));

    if let Err(error) = crate::task::release_process_borrowed_mappings(pid) {
        crate::warn!(
            "Borrowed mapping cleanup deferred for {:?}: {:#x}",
            pid,
            error
        );
    }

    crate::task::mark_process_exited(pid, exit_code);
}

fn switch_after_exit(current_id: ThreadId) {
    let Some((next_id, next_slot)) = schedule_with_slot() else {
        return;
    };
    crate::debug!("Switching from exited thread to {:?}", next_id);

    crate::syscall::address_wait::remove_waiter(current_id);
    let kstack_base = with_thread(current_id, |t| t.kernel_stack_base()).unwrap_or(0);

    // 終了した実行状態は保存しない。切り替えが完了するまでスタックの再利用を遅らせる。
    unsafe { remove_thread(current_id) };
    crate::task::retire_current_kernel_stack(kstack_base);
    unsafe { switch_to_thread_with_slots(None, next_id, next_slot) };

    halt_scheduler("scheduler switch_to_thread returned unexpectedly after exit");
}

fn halt_scheduler(reason: &str) -> ! {
    crate::audit::log(crate::audit::AuditEventKind::Fault, reason);
    crate::arch::interrupts::disable();

    loop {
        crate::arch::wait_for_interrupt();
    }
}

/// スケジューリングしてコンテキストスイッチを実行
///
/// タイマー割り込みハンドラから呼び出される
pub fn schedule_and_switch() -> bool {
    #[cfg(feature = "performance-instrumentation")]
    let _allocation_scope = crate::performance::AllocationScope::enter(
        crate::performance::AllocationSubsystem::Scheduler,
    );
    if !is_scheduler_enabled() {
        return false;
    }

    crate::arch::interrupts::without_interrupts(switch_if_needed)
}

fn switch_if_needed() -> bool {
    let current = current_thread_id();
    let Some((next_id, next_slot)) = schedule_with_slot() else {
        return false;
    };

    if Some(next_id) == current {
        return false;
    }

    unsafe { switch_to_thread_with_slots(current, next_id, next_slot) };
    true
}

/// スケジューラを開始して最初のスレッドに切り替える。
pub fn start_scheduling() -> ! {
    let Some(first_id) = super::thread::peek_next_thread() else {
        halt_scheduler("start_scheduling found no threads to schedule");
    };

    crate::arch::interrupts::without_interrupts(|| start_first_thread(first_id));
    halt_scheduler("start_scheduling switch_to_thread returned unexpectedly");
}

fn start_first_thread(id: ThreadId) {
    set_thread_state(id, ThreadState::Running);
    with_thread(id, |thread| {
        crate::info!(
            "Starting first thread: {} (id={:?})",
            thread.name(),
            thread.id()
        );
    });

    set_first_time_slice(id);

    // 切り替え先でキューを使えるように、スロットの取得後にロックを外す。
    let slot = THREAD_QUEUE.lock().slot_index(id);
    let Some(slot) = slot else {
        halt_scheduler("start_scheduling could not resolve first thread slot");
    };

    unsafe { switch_to_thread_with_slots(None, id, slot) };
}

fn set_first_time_slice(id: ThreadId) {
    let scores = with_thread(id, |thread| {
        (
            thread.process_id(),
            thread.interactive_score(),
            thread.cpu_burst_score(),
        )
    });
    let Some((pid, interactive_score, cpu_burst_score)) = scores else {
        return;
    };

    let (priority, foreground) =
        crate::task::with_process(pid, |process| (process.priority(), process.is_foreground()))
            .unwrap_or((0, false));

    let ticks =
        time_slice_ticks_for_thread(foreground, priority, interactive_score, cpu_burst_score);
    scheduler().lock().set_time_slice(ticks);
}

/// 現在のプロセス全体を終了させる。
///
/// `ProcessExit` と致命的な例外は、呼び出し元スレッドだけでなく
/// 同一プロセスの全スレッドを終了させる。
/// スレッド単体の終了には `ThreadExit` を使う。
pub fn exit_current_process(exit_code: u64) -> ! {
    let Some(current_id) = current_thread_id() else {
        exit_current_task(exit_code);
    };

    let object = with_thread(current_id, |thread| thread.process_id())
        .and_then(|pid| crate::task::with_process(pid, |process| process.process_object()));

    if let Some(object) = object.filter(|object| object.begin_termination()) {
        finish_process(object.id(), current_id, exit_code);
    }

    exit_current_task(exit_code)
}

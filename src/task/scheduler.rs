use crate::interrupt::spinlock::SpinLock;
use spin::Once;

use super::context::switch_to_thread_with_slots;
use super::ids::{SchedulingClass, ThreadId, ThreadState};
use super::thread::{
    current_thread_id, current_thread_slot, remove_thread, set_current_thread, set_thread_state,
    set_thread_state_at_slot, with_thread, with_thread_at_slot_mut,
    with_thread_mut, THREAD_QUEUE,
};

/// スレッドのスケジューリング状態
struct Scheduler {
    enabled: bool,
    time_slice: [u64; crate::percpu::MAX_CPUS],
    current_slice: [u64; crate::percpu::MAX_CPUS],
}

impl Scheduler {
    fn new() -> Self {
        let default_time_slice = crate::config::kernel().scheduler.default_time_slice_ticks();
        Self {
            enabled: false,
            time_slice: [default_time_slice; crate::percpu::MAX_CPUS],
            current_slice: [0; crate::percpu::MAX_CPUS],
        }
    }

    fn enable(&mut self) {
        self.enabled = true;
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn set_time_slice(&mut self, slice: u64) {
        self.time_slice[crate::percpu::current_cpu_id()] = slice.max(1);
    }

    fn tick(&mut self) -> bool {
        if !self.enabled {
            return false;
        }

        let cpu = crate::percpu::current_cpu_id();
        self.current_slice[cpu] += 1;
        if self.current_slice[cpu] >= self.time_slice[cpu] {
            self.current_slice[cpu] = 0;
            true
        } else {
            false
        }
    }

    fn reset_slice(&mut self) {
        self.current_slice[crate::percpu::current_cpu_id()] = 0;
    }
}

fn classify_thread(
    is_foreground: bool,
    process_priority: u8,
    interactive_score: u8,
    cpu_burst_score: u8,
) -> SchedulingClass {
    let scheduler = crate::config::kernel().scheduler;
    if is_foreground {
        SchedulingClass::Interactive
    } else if process_priority >= scheduler.low_priority_threshold {
        SchedulingClass::Background
    } else if cpu_burst_score >= 4 || process_priority >= scheduler.cpu_bias_priority_threshold {
        SchedulingClass::CpuBound
    } else if interactive_score >= 2 || process_priority <= scheduler.interactive_priority_threshold
    {
        SchedulingClass::Interactive
    } else {
        SchedulingClass::Normal
    }
}

fn class_time_slice_ticks(
    class: SchedulingClass,
    is_foreground: bool,
    interactive_score: u8,
    process_priority: u8,
) -> u64 {
    let scheduler = crate::config::kernel().scheduler;
    match class {
        SchedulingClass::Interactive => {
            if is_foreground || interactive_score >= 6 || process_priority <= 7 {
                scheduler.interactive_min_ticks()
            } else if interactive_score >= 4 || process_priority <= 15 {
                scheduler.interactive_mid_ticks()
            } else {
                scheduler.interactive_max_ticks()
            }
        }
        SchedulingClass::Normal => scheduler.normal_ticks(),
        SchedulingClass::CpuBound => scheduler.cpu_bound_ticks(),
        SchedulingClass::Background => {
            scheduler.background_ticks()
                + ((process_priority.saturating_sub(scheduler.low_priority_threshold)) / 16) as u64
        }
    }
}

fn time_slice_ticks_for_thread(
    is_foreground: bool,
    process_priority: u8,
    interactive_score: u8,
    cpu_burst_score: u8,
) -> u64 {
    let class = classify_thread(
        is_foreground,
        process_priority,
        interactive_score,
        cpu_burst_score,
    );
    class_time_slice_ticks(class, is_foreground, interactive_score, process_priority)
}

static SCHEDULER: Once<SpinLock<Scheduler>> = Once::new();

fn scheduler() -> &'static SpinLock<Scheduler> {
    SCHEDULER.call_once(|| SpinLock::new(Scheduler::new()))
}

/// スケジューラを初期化
pub fn init_scheduler() {
    scheduler().lock().enable();
}

/// スケジューラが有効かどうか
pub fn is_scheduler_enabled() -> bool {
    scheduler().lock().is_enabled()
}

/// タイマー割り込み時に呼ばれる（タイマー割り込みハンドラから呼び出す）
///
/// # Returns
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
    // A wake is not an exhausted slice. Only shorten user work, never a
    // kernel critical section or a syscall interrupted by the timer.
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

/// A remote wake can shorten user work without advancing the clock or
/// charging another tick. Kernel continuations keep the normal safe points.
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

// Set and cleared under THREAD_QUEUE. A local wake must not mask a
// remote request before this CPU has made a scheduling decision.
static WAKE_PENDING: [core::sync::atomic::AtomicU8; crate::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU8::new(0) }; crate::percpu::MAX_CPUS];

const LOCAL_WAKE: u8 = 1;
const REMOTE_WAKE: u8 = 2;

fn wake_pending() -> bool {
    WAKE_PENDING[crate::percpu::current_cpu_id()].load(core::sync::atomic::Ordering::Relaxed) != 0
}

pub(crate) fn remote_wake_pending() -> bool {
    WAKE_PENDING[crate::percpu::current_cpu_id()].load(core::sync::atomic::Ordering::Relaxed) == REMOTE_WAKE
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
    if let Some(slot) = current_slot {
        if queue
            .get_slot(slot)
            .is_some_and(|thread| thread.state() == ThreadState::Running)
        {
            queue.set_state_at_slot(slot, ThreadState::Ready);
        }
    }

    // 次の Ready スレッドを探す
    let next_slot = queue.next_ready_slot_for_cpu_after(current_slot, cpu)?;
    #[cfg(feature = "performance-instrumentation")]
    let mut wakeup_started = None;
    let (next_id, next_pid, interactive_score, cpu_burst_score) =
        queue.get_slot_mut(next_slot).map(|thread| {
            #[cfg(feature = "performance-instrumentation")]
            {
                wakeup_started = thread.take_wakeup_started_cycles();
            }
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
            (
                thread.id(),
                thread.process_id(),
                thread.interactive_score(),
                thread.cpu_burst_score(),
            )
        })?;

    // 見つけた次のスレッドを Running 状態に設定
    queue.set_state_at_slot(next_slot, ThreadState::Running);

    // Handle teardown and exit notifications can wake a thread while holding
    // process state. Never take the process-table lock with THREAD_QUEUE held:
    // the reverse process -> wake -> queue edge would deadlock across CPUs.
    // Selection/state transitions are complete; retain only copied metadata.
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
    // Waiting backing I/O and transient faults must also make deferred VM
    // cancellation progress. Flush only tries the VM lock and never waits/IPC.
    crate::mem::extent_transaction::flush();
    if !is_scheduler_enabled() {
        return;
    }

    // スケジューリングと切り替えは割り込み禁止区間で実行し、
    // 状態更新と実際の切替の間に割り込みが入る競合窓を防ぐ。
    crate::arch::interrupts::without_interrupts(|| {
        if let Some((next_id, next_slot)) = schedule_with_slot() {
            let current = current_thread_id();
            // 次のスレッドが現在のスレッドと異なる場合のみ切り替え
            if Some(next_id) != current {
                unsafe {
                    switch_to_thread_with_slots(current, next_id, next_slot);
                }
            }
        }
    });
}

/// スレッドをブロック状態にする
///
/// 現在のスレッドをBlocked状態にして、次のスレッドにスケジューリング
pub fn block_current_thread() {
    if let Some(current_id) = current_thread_id() {
        let _ = with_thread_mut(current_id, |thread| thread.note_voluntary_yield());
        if let Some(slot) = current_thread_slot() {
            set_thread_state_at_slot(slot, ThreadState::Blocked);
        } else {
            set_thread_state(current_id, ThreadState::Blocked);
        }

        // 次のスレッドにスケジューリング
        yield_now();
    }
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

/// Wake a thread that has registered itself with a kernel wait queue.
///
/// A registered waiter can still be Running in the short interval before it
/// transitions to Sleeping. Latch that wakeup so `sleep_thread_unless_woken`
/// cannot miss a notification delivered in that interval.
pub fn wake_registered_waiter(id: ThreadId) {
    wake_waiter(id, true);
}

/// Wake an idle remote CPU without advancing its timer or preempting kernel
/// work. Its idle loop rechecks the ready queue after the interrupt returns.
pub(crate) const WAKE_VECTOR: u8 = 50;

/// State, wake latch, and ready bitmap must change under the same queue lock.
/// Otherwise a concurrently selected thread could be marked Ready while it
/// is already running, or lose a wakeup between the state check and latch.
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
            if let Some(owner) = cpu {
                if !thread.is_scheduling_suspended() {
                    record_wake(owner);
                }
            }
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
    // Never send an IPI while holding the thread queue: the awakened CPU
    // needs the same lock before it can select its now-ready thread.
    drop(queue);
    if let Some(cpu) = wake_cpu {
        if cpu != crate::percpu::current_cpu_id() {
            let _ = crate::smp::send_fixed_ipi(cpu as u32, WAKE_VECTOR);
        }
    }
}

/// 現在のスレッドをスリープ状態にする。
///
/// pending_wakeup フラグが立っていれば眠らずに即座に返す（競合回避）。
/// # Returns
/// `true` なら実行を譲る。`false` なら通知済みなので待機条件を再確認する。
pub fn sleep_thread_unless_woken(id: ThreadId) -> bool {
    // Consume a wake or enter Sleeping under the same lock as wake_waiter.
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
        // SAFETY: current-thread termination never resumes this syscall.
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
    // SAFETY: termination excludes dispatch, and the CPU reference check above
    // proved no remote CPU still executes this thread.
    if let Some(thread) = unsafe { remove_thread(id) } {
        crate::task::free_kernel_stack(thread.kernel_stack_base());
    }
}

pub(crate) struct ImageQuiescence {
    held: [Option<ThreadId>; super::thread::ThreadQueue::MAX_THREADS],
}

/// The caller owns the image-transition gate, but holds no process/VM lock.
/// Queue exclusion stops new dispatch; CPU handoff markers prove that outgoing
/// contexts have also stopped. Do not freeze arbitrary CPUs inside kernel
/// allocator/VM critical sections: wait for normal scheduler handoff instead.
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

/// The caller owns the image-transition gate and has completed all fallible
/// image preparation. Do not release the old VM until every sibling has left
/// its CPU, including an outgoing stack/context handoff.
pub(crate) fn retire_image_siblings(process: super::ProcessId, owner: ThreadId) {
    retire_process_threads(process, Some(owner));
}

/// Creation must be excluded by the image gate or the process STOPPING state.
/// Never release mappings or publish process exit until remote CPU references,
/// including outgoing stack/context handoffs, have disappeared.
pub(crate) fn retire_process_threads(process: super::ProcessId, owner: Option<ThreadId>) {
    // No allocation may fail after image preparation has completed.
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
    loop {
        for slot in &mut siblings {
            let Some(id) = *slot else {
                continue;
            };
            if let Some(thread) = super::thread::remove_quiescent_terminated_thread(id) {
                crate::syscall::address_wait::remove_waiter(id);
                crate::task::free_kernel_stack(thread.kernel_stack_base());
                *slot = None;
            } else if crate::task::with_thread(id, |_| ()).is_none() {
                *slot = None;
            }
        }
        if siblings.iter().all(Option::is_none) {
            return;
        }
        yield_now();
    }
}

/// 現在のタスクを終了させる（exitシステムコール用）
///
/// 現在のスレッドをTerminated状態にして削除し、次のスレッドにスケジューリング
pub fn exit_current_task(exit_code: u64) -> ! {
    if let Some(current_id) = current_thread_id() {
        crate::debug!("Exiting thread {:?} with code {}", current_id, exit_code);
        if let Some(pid) = super::thread::begin_thread_exit(current_id) {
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

        set_thread_state(current_id, ThreadState::Terminated);

        // 現在のスレッドをクリア（先にクリアしないとschedule()が正しく動作しない）
        set_current_thread(None, None);

        crate::arch::interrupts::without_interrupts(|| {
            // 次のスレッドにスケジューリング（戻ってこない）
            if let Some((next_id, next_slot)) = schedule_with_slot() {
                crate::debug!("Switching from exited thread to {:?}", next_id);

                // スレッドをキューから削除（コンテキストスイッチ前に削除）
                crate::syscall::address_wait::remove_waiter(current_id);
                let kstack_base = with_thread(current_id, |t| t.kernel_stack_base()).unwrap_or(0);
                // SAFETY: this final exit path cannot resume the old context;
                // the switch below has no old context to save.
                unsafe { remove_thread(current_id) };

                // 実際の切替が終わるまでは現在のstackを再利用しない。
                crate::task::retire_current_kernel_stack(kstack_base);

                // コンテキストスイッチを実行（終了したスレッドのコンテキストは保存しない）
                // old_context_ptr = None を渡すことで、現在のコンテキストを保存せずに次のスレッドにジャンプ
                unsafe {
                    switch_to_thread_with_slots(None, next_id, next_slot);
                }

                crate::audit::log(
                    crate::audit::AuditEventKind::Fault,
                    "scheduler switch_to_thread returned unexpectedly after exit",
                );
                crate::arch::interrupts::disable();
                loop {
                    crate::arch::wait_for_interrupt();
                }
            }
        });

        // スレッドをキューから削除
        crate::syscall::address_wait::remove_waiter(current_id);
        // SAFETY: the terminated current thread falls through only to halt.
        if let Some(thread) = unsafe { remove_thread(current_id) } {
            crate::task::retire_current_kernel_stack(thread.kernel_stack_base());
        }
    }

    // スレッドがない場合は永久にhaltして待機
    crate::audit::log(
        crate::audit::AuditEventKind::Fault,
        "scheduler observed no more user threads",
    );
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

    crate::arch::interrupts::without_interrupts(|| {
        let current = current_thread_id();

        // 次のスレッドを選択
        if let Some((next_id, next_slot)) = schedule_with_slot() {
            // 次のスレッドが現在のスレッドと異なる場合のみ切り替え
            if Some(next_id) != current {
                unsafe {
                    switch_to_thread_with_slots(current, next_id, next_slot);
                }
                return true;
            }
        }
        false
    })
}

/// 最初のスレッドを起動
///
/// スケジューラを開始して最初のスレッドにジャンプ
pub fn start_scheduling() -> ! {
    // 最初のスレッドを選択
    if let Some(first_id) = super::thread::peek_next_thread() {
        crate::arch::interrupts::without_interrupts(|| {
            // 最初のスレッドを Running 状態に設定
            set_thread_state(first_id, ThreadState::Running);

            with_thread(first_id, |thread| {
                crate::info!(
                    "Starting first thread: {} (id={:?})",
                    thread.name(),
                    thread.id()
                );
            });

            // 最初のスレッドへ switch_to_thread でジャンプ（戻ってこない）
            // user/kernel どちらも switch_context 経由で正しく動作する
            unsafe {
                if let Some((pid, interactive_score, cpu_burst_score)) =
                    with_thread(first_id, |thread| {
                        (
                            thread.process_id(),
                            thread.interactive_score(),
                            thread.cpu_burst_score(),
                        )
                    })
                {
                    let (process_priority, is_foreground) =
                        crate::task::with_process(pid, |process| {
                            (process.priority(), process.is_foreground())
                        })
                        .unwrap_or((0, false));

                    let first_slice = time_slice_ticks_for_thread(
                        is_foreground,
                        process_priority,
                        interactive_score,
                        cpu_burst_score,
                    );

                    scheduler().lock().set_time_slice(first_slice);
                } else {
                }

                let first_slot = {
                    let queue = THREAD_QUEUE.lock();
                    queue.slot_index(first_id)
                };

                match first_slot {
                    Some(first_slot) => {
                        switch_to_thread_with_slots(None, first_id, first_slot);
                    }
                    None => {
                        crate::audit::log(
                            crate::audit::AuditEventKind::Fault,
                            "start_scheduling could not resolve first thread slot",
                        );

                        crate::arch::interrupts::disable();

                        loop {
                            crate::arch::wait_for_interrupt();
                        }
                    }
                }
            }
        });

        crate::audit::log(
            crate::audit::AuditEventKind::Fault,
            "start_scheduling switch_to_thread returned unexpectedly",
        );

        crate::arch::interrupts::disable();

        loop {
            crate::arch::wait_for_interrupt();
        }
    } else {
        crate::audit::log(
            crate::audit::AuditEventKind::Fault,
            "start_scheduling found no threads to schedule",
        );

        crate::arch::interrupts::disable();

        loop {
            crate::arch::wait_for_interrupt();
        }
    }
}

/// 現在のプロセス全体を終了させる。
///
/// `ProcessExit` と致命的な例外は、呼び出し元スレッドだけでなく
/// 同一プロセスの全スレッドを終了させる。
/// スレッド単体の終了には `ThreadExit` を使う。
pub fn exit_current_process(exit_code: u64) -> ! {
    if let Some(current_id) = current_thread_id() {
        let object = with_thread(current_id, |thread| thread.process_id())
            .and_then(|pid| crate::task::with_process(pid, |process| process.process_object()));
        if let Some(object) = object.filter(|object| object.begin_termination()) {
            let pid = object.id();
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
    }
    exit_current_task(exit_code)
}

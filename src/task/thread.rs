use super::context::Context;
use super::ids::{ProcessId, ThreadId, ThreadState};
pub use crate::cpu::context::{SyscallUserContext, UserUpcallContext};
use crate::interrupt::spinlock::SpinLock;

mod stack;
pub use stack::{
    allocate_kernel_stack, free_kernel_stack, kernel_stack_high_water_bytes,
    kernel_stack_table_in_use, reclaim_current_cpu_kernel_stack, retire_current_kernel_stack,
    PreparedKernelStack,
};
pub(crate) use stack::{allocate_kernel_stack_in_table, prepare_kernel_stack_user_table};

const THREAD_UPCALL_QUEUE_CAPACITY: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadUpcallDelivery {
    pub entry: u64,
    pub stack_top: u64,
    pub payload: u64,
    pub token: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadUpcallError {
    InvalidContext,
    Active,
    QueueFull,
    InvalidToken,
}

#[derive(Clone, Copy)]
struct ThreadUpcallState {
    entry: u64,
    stack_top: u64,
    exceptions: bool,
    defer_word: u64,
    pending: [u64; THREAD_UPCALL_QUEUE_CAPACITY],
    pending_head: usize,
    pending_len: usize,
    next_token: u64,
    active_token: u64,
    saved_context: Option<UserUpcallContext>,
    saved_fp_state: super::context::FloatingPointState,
    restore_pending: bool,
    exception_diagnostic: Option<crate::util::process_diagnostics::Exception>,
}

impl ThreadUpcallState {
    const fn new() -> Self {
        Self {
            entry: 0,
            stack_top: 0,
            exceptions: false,
            defer_word: 0,
            pending: [0; THREAD_UPCALL_QUEUE_CAPACITY],
            pending_head: 0,
            pending_len: 0,
            next_token: 1,
            active_token: 0,
            saved_context: None,
            saved_fp_state: super::context::FloatingPointState::initial(),
            restore_pending: false,
            exception_diagnostic: None,
        }
    }

    fn install(
        &mut self,
        entry: u64,
        stack_top: u64,
        exceptions: bool,
    ) -> Result<(), ThreadUpcallError> {
        if self.active_token != 0 || self.restore_pending {
            return Err(ThreadUpcallError::Active);
        }
        self.entry = entry;
        self.stack_top = stack_top;
        self.exceptions = exceptions;
        Ok(())
    }

    fn enqueue(&mut self, payload: u64) -> Result<(), ThreadUpcallError> {
        if self.pending_len == THREAD_UPCALL_QUEUE_CAPACITY {
            return Err(ThreadUpcallError::QueueFull);
        }
        let tail = (self.pending_head + self.pending_len) % THREAD_UPCALL_QUEUE_CAPACITY;
        self.pending[tail] = payload;
        self.pending_len += 1;
        Ok(())
    }

    fn begin(&mut self, context: UserUpcallContext) -> Option<ThreadUpcallDelivery> {
        if self.pending_len == 0 {
            return None;
        }
        let payload = self.pending[self.pending_head];
        let delivery = self.begin_event(context, payload)?;
        self.pending_head = (self.pending_head + 1) % THREAD_UPCALL_QUEUE_CAPACITY;
        self.pending_len -= 1;
        Some(delivery)
    }

    fn begin_exception(
        &mut self,
        context: UserUpcallContext,
        vector: u64,
    ) -> Option<ThreadUpcallDelivery> {
        if !self.exceptions {
            return None;
        }
        self.begin_event(context, vector)
    }

    fn begin_event(
        &mut self,
        context: UserUpcallContext,
        payload: u64,
    ) -> Option<ThreadUpcallDelivery> {
        if self.entry == 0 || self.stack_top == 0 || self.active_token != 0 || self.restore_pending
        {
            return None;
        }
        let token = self.next_token.max(1);
        self.next_token = token.wrapping_add(1).max(1);
        self.active_token = token;
        self.saved_context = Some(context);
        self.saved_fp_state.capture(&context);
        self.restore_pending = false;
        Some(ThreadUpcallDelivery {
            entry: self.entry,
            stack_top: self.stack_top,
            payload,
            token,
        })
    }

    fn snapshot(&self, token: u64) -> Result<(UserUpcallContext, [u8; 512]), ThreadUpcallError> {
        if token == 0 || token != self.active_token || self.restore_pending {
            return Err(ThreadUpcallError::InvalidToken);
        }
        let context = self.saved_context.ok_or(ThreadUpcallError::InvalidToken)?;
        Ok((context, self.saved_fp_state.snapshot_bytes()))
    }

    fn request_return(&mut self, token: u64) -> Result<(), ThreadUpcallError> {
        if token == 0 || token != self.active_token || self.saved_context.is_none() {
            return Err(ThreadUpcallError::InvalidToken);
        }
        self.restore_pending = true;
        Ok(())
    }

    fn request_return_context(
        &mut self,
        token: u64,
        context: UserUpcallContext,
        fp_state: [u8; 512],
    ) -> Result<(), ThreadUpcallError> {
        if token == 0
            || token != self.active_token
            || self.saved_context.is_none()
            || self.restore_pending
        {
            return Err(ThreadUpcallError::InvalidToken);
        }
        let fp_state = self
            .saved_fp_state
            .with_user_context(&context, fp_state)
            .ok_or(ThreadUpcallError::InvalidContext)?;
        self.saved_context = Some(context);
        self.saved_fp_state = fp_state;
        self.restore_pending = true;
        Ok(())
    }

    fn take_restored_context(&mut self) -> Option<UserUpcallContext> {
        if !self.restore_pending {
            return None;
        }
        let context = self.saved_context.take()?;
        self.restore_pending = false;
        self.active_token = 0;
        self.exception_diagnostic = None;
        Some(self.saved_fp_state.restore_context(context))
    }

    fn request_context_restore(
        &mut self,
        context: UserUpcallContext,
        bytes: [u8; 512],
    ) -> Result<(), ThreadUpcallError> {
        // 独立した実行再開時に、配送中の通知を破棄したり、
        // 別の通知の使い切りトークンで復帰を許したりしない。
        if self.active_token != 0 || self.restore_pending {
            return Err(ThreadUpcallError::Active);
        }
        let mut current = super::context::FloatingPointState::initial();
        current.capture(&context);
        let selected = current
            .with_user_context(&context, bytes)
            .ok_or(ThreadUpcallError::InvalidContext)?;
        self.saved_context = Some(context);
        self.saved_fp_state = selected;
        self.restore_pending = true;
        Ok(())
    }
}

/// スレッド終了時に呼ばれるハンドラ
/// この関数から戻ることはない
extern "C" fn thread_exit_handler() -> ! {
    crate::audit::log(
        crate::audit::AuditEventKind::Fault,
        "thread returned into thread_exit_handler",
    );
    crate::task::exit_current_task(0)
}

// ユーザーモードへジャンプするトランポリン関数を設定
extern "C" fn usermode_entry_trampoline() -> ! {
    // 初回実行時にスレッド固有のエントリーポイントとスタックを使う。
    let Some(tid) = current_thread_id() else {
        crate::warn!("usermode_entry_trampoline: No current thread");
        crate::audit::log(
            crate::audit::AuditEventKind::Fault,
            "usermode_entry_trampoline without current thread",
        );
        crate::task::exit_current_task(mnu_abi::status::Error::NotReady.into_raw());
    };

    let Some((entry, stack)) =
        with_thread(tid, |thread| (thread.user_entry(), thread.user_stack()))
    else {
        crate::warn!("usermode_entry_trampoline: Thread not found");
        crate::audit::log(
            crate::audit::AuditEventKind::Fault,
            "usermode_entry_trampoline missing thread metadata",
        );
        crate::task::exit_current_task(mnu_abi::status::Error::NotFound.into_raw());
    };

    crate::debug!(
        "Jumping to usermode: entry={:#x}, stack={:#x}",
        entry,
        stack
    );
    unsafe {
        let arg0 = with_thread(tid, |thread| thread.user_arg0()).unwrap_or(0);
        crate::task::jump_to_usermode(entry, stack, arg0);
    }
}

extern "C" fn user_resume_trampoline() -> ! {
    let Some(tid) = current_thread_id() else {
        crate::warn!("user_resume_trampoline: No current thread");
        crate::audit::log(
            crate::audit::AuditEventKind::Fault,
            "user_resume_trampoline without current thread",
        );
        crate::task::exit_current_task(mnu_abi::status::Error::NotReady.into_raw());
    };

    let Some((user_context, rax, fs_base)) = with_thread(tid, |thread| {
        (
            thread.syscall_user_context(),
            thread.user_resume_rax,
            thread.fs_base(),
        )
    }) else {
        crate::warn!("user_resume_trampoline: Thread not found");
        crate::audit::log(
            crate::audit::AuditEventKind::Fault,
            "user_resume_trampoline missing thread metadata",
        );
        crate::task::exit_current_task(mnu_abi::status::Error::NotFound.into_raw());
    };

    unsafe {
        crate::task::usermode::resume_usermode(user_context, rax, fs_base);
    }
}

/// スレッド構造体
///
/// プロセス内で実行される軽量な実行単位。
/// 同じプロセス内のスレッドはメモリ空間を共有する。
pub struct Thread {
    /// スレッドID
    id: ThreadId,
    /// 所属するプロセスID
    process_id: ProcessId,
    /// プロセス表をロックせずにタイマー割り込みで更新できる共有の実行統計。
    process_object: Option<alloc::sync::Arc<super::process::ProcessObject>>,
    /// スレッド名 (固定長バッファ)
    name: [u8; 32],
    /// 有効な名前の長さ
    name_len: usize,
    /// 現在の状態
    state: ThreadState,
    /// 待機状態を変えずにスケジュール対象から外す。
    scheduling_suspended: bool,
    /// プロセスの一時停止とは独立した、仮想メモリのイメージ取得中の実行保留。
    image_held: bool,
    /// 通常の実行可能な処理がないときは CPU ごとのアイドルループだけを実行する。
    idle: bool,
    /// 実行と起床通知で優先する CPU。
    cpu_affinity: Option<usize>,
    cpu_pinned: bool,
    user_preempted: bool,
    /// CPUコンテキスト
    context: Context,
    /// カーネルスタックの開始アドレス
    kernel_stack: u64,
    /// カーネルスタックのサイズ
    kernel_stack_size: usize,
    /// ユーザーモードエントリポイント（0の場合はカーネルモードスレッド）
    user_entry: u64,
    /// ユーザースタックトップ（0の場合はカーネルモードスレッド）
    user_stack: u64,
    /// ユーザーモード初期引数（thread_create 用）
    user_arg0: u64,
    /// 保存したユーザー文脈への復帰時に設定する RAX。
    user_resume_rax: u64,
    /// TLS用 FS ベースレジスタ (arch_prctl ARCH_SET_FS で設定)
    fs_base: u64,
    /// 現在システムコールコンテキスト中かどうか
    in_syscall: bool,
    /// KPTI 復帰用のユーザーCR3
    syscall_user_cr3: u64,
    /// 直近の SYSCALL 入口で保存したユーザー文脈
    syscall_user_context: SyscallUserContext,
    last_syscall: Option<(u64, [u64; 6])>,
    operations: alloc::vec::Vec<super::operation::Owned>,
    /// IPC受信などで眠る前に起床要求が来たことを示すフラグ
    pending_wakeup: bool,
    /// 低遅延IPCの待機/受信状態
    /// スレッドやスロットの寿命とは独立した、イメージごとの IPC 識別情報。
    ipc_generation: u64,
    upcall: ThreadUpcallState,
    /// 直近の対話的な待機/起床の傾向
    interactive_score: u8,
    /// 直近の量子使い切りの傾向
    cpu_burst_score: u8,
    /// このスレッドが実行状態だったタイマーティックの累計。
    cpu_ticks: u64,
    #[cfg(feature = "performance-instrumentation")]
    /// SleepingまたはBlockedからReadyになった時刻
    wakeup_started_cycles: u64,
}

// 実行可能なスロットごとに 1 ビットを使う。プロセスごとのスレッド上限とは独立している。
type ReadyBitmap = u128;

impl Thread {
    /// 新しいスレッドを作成
    ///
    /// # 引数
    /// * `process_id` - 所属するプロセスID
    /// * `name` - スレッド名
    /// * `entry_point` - スレッドのエントリーポイント関数
    /// * `kernel_stack` - カーネルスタックのアドレス
    /// * `kernel_stack_size` - カーネルスタックのサイズ
    pub fn new(
        process_id: ProcessId,
        name: &str,
        entry_point: fn() -> !,
        kernel_stack: u64,
        kernel_stack_size: usize,
    ) -> Self {
        let mut name_buf = [0u8; 32];
        let bytes = name.as_bytes();
        let len = core::cmp::min(bytes.len(), 32);
        name_buf[..len].copy_from_slice(&bytes[..len]);

        let stack_top = (kernel_stack + kernel_stack_size as u64) & !0xF;
        // 安全性：呼び出し側が専有するカーネルスタックを渡しており、
        // 二つの関数アドレスはいずれもカーネルのエントリーポイント。
        let context = unsafe {
            Context::for_kernel_entry(
                entry_point as usize as u64,
                stack_top,
                thread_exit_handler as *const () as u64,
                true,
            )
        };

        crate::debug!(
            "Creating thread '{}': stack={:#x}, size={:#x}, rsp={:#x}, rip={:#x}",
            name,
            kernel_stack,
            kernel_stack_size,
            context.stack_pointer(),
            context.instruction_pointer()
        );

        Self {
            id: ThreadId::new(),
            process_id,
            process_object: None,
            name: name_buf,
            name_len: len,
            state: ThreadState::Ready,
            scheduling_suspended: false,
            image_held: false,
            idle: false,
            cpu_affinity: None,
            cpu_pinned: false,
            user_preempted: false,
            context,
            kernel_stack,
            kernel_stack_size,
            user_entry: 0,
            user_stack: 0,
            user_arg0: 0,
            user_resume_rax: 0,
            fs_base: 0,
            in_syscall: false,
            syscall_user_cr3: 0,
            syscall_user_context: SyscallUserContext::empty(),
            last_syscall: None,
            operations: alloc::vec::Vec::new(),
            pending_wakeup: false,
            ipc_generation: super::ipc_generation::initial(),
            upcall: ThreadUpcallState::new(),
            interactive_score: 0,
            cpu_burst_score: 0,
            cpu_ticks: 0,
            #[cfg(feature = "performance-instrumentation")]
            wakeup_started_cycles: 0,
        }
    }

    /// 新しいユーザーモードスレッドを作成
    ///
    /// # 引数
    /// * `process_id` - 所属するプロセスID
    /// * `name` - スレッド名
    /// * `user_entry` - ユーザーモードのエントリーポイント
    /// * `user_stack` - ユーザースタックのトップアドレス
    /// * `kernel_stack` - カーネルスタックのアドレス
    /// * `kernel_stack_size` - カーネルスタックのサイズ
    pub fn new_usermode(
        process_id: ProcessId,
        name: &str,
        user_entry: u64,
        user_stack: u64,
        user_arg0: u64,
        kernel_stack: u64,
        kernel_stack_size: usize,
    ) -> Self {
        let mut name_buf = [0u8; 32];
        let bytes = name.as_bytes();
        let len = core::cmp::min(bytes.len(), 32);
        name_buf[..len].copy_from_slice(&bytes[..len]);

        // カーネルスタックを設定（ユーザーモードからシステムコール時に使用）
        let stack_top = (kernel_stack + kernel_stack_size as u64) & !0xF;

        // ユーザー空間への移行途中に割り込みが入らないよう、トランポリンまで進む。
        // 割り込みはアーキテクチャ固有のユーザー復帰処理で有効にする。
        let context = unsafe {
            Context::for_kernel_entry(
                usermode_entry_trampoline as *const () as u64,
                stack_top,
                thread_exit_handler as *const () as u64,
                false,
            )
        };

        crate::debug!(
            "Creating usermode thread '{}': user_entry={:#x}, user_stack={:#x}",
            name,
            user_entry,
            user_stack
        );
        crate::debug!(
            "[THREAD] new_usermode name='{}' rip={:#x} rsp={:#x} user_entry={:#x} user_stack={:#x}",
            name,
            context.instruction_pointer(),
            context.stack_pointer(),
            user_entry,
            user_stack
        );

        Self {
            id: ThreadId::new(),
            process_id,
            process_object: None,
            name: name_buf,
            name_len: len,
            state: ThreadState::Ready,
            scheduling_suspended: false,
            image_held: false,
            idle: false,
            cpu_affinity: None,
            cpu_pinned: false,
            user_preempted: false,
            context,
            kernel_stack,
            kernel_stack_size,
            user_entry,
            user_stack,
            user_arg0,
            user_resume_rax: 0,
            fs_base: 0,
            in_syscall: false,
            syscall_user_cr3: 0,
            syscall_user_context: SyscallUserContext::empty(),
            last_syscall: None,
            operations: alloc::vec::Vec::new(),
            pending_wakeup: false,
            ipc_generation: super::ipc_generation::initial(),
            upcall: ThreadUpcallState::new(),
            interactive_score: 0,
            cpu_burst_score: 0,
            cpu_ticks: 0,
            #[cfg(feature = "performance-instrumentation")]
            wakeup_started_cycles: 0,
        }
    }

    /// ユーザーモードエントリポイントを取得
    pub fn user_entry(&self) -> u64 {
        self.user_entry
    }

    /// ユーザースタックを取得
    pub fn user_stack(&self) -> u64 {
        self.user_stack
    }

    pub fn user_arg0(&self) -> u64 {
        self.user_arg0
    }

    /// TLS FSベースを取得
    pub fn fs_base(&self) -> u64 {
        self.fs_base
    }

    /// 保存したユーザー文脈と明示的な RAX 値からスレッドを作成する。
    pub fn new_user_resume(
        process_id: ProcessId,
        user_context: SyscallUserContext,
        user_resume_rax: u64,
        fs_base: u64,
        kernel_stack: u64,
        kernel_stack_size: usize,
    ) -> Self {
        let stack_top = (kernel_stack + kernel_stack_size as u64) & !0xF;
        let context = unsafe {
            Context::for_kernel_entry(
                user_resume_trampoline as *const () as u64,
                stack_top,
                thread_exit_handler as *const () as u64,
                true,
            )
        };

        Self {
            id: ThreadId::new(),
            process_id,
            process_object: None,
            name: [
                b'r', b'e', b's', b'u', b'm', b'e', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            name_len: 6,
            state: ThreadState::Ready,
            scheduling_suspended: false,
            image_held: false,
            idle: false,
            cpu_affinity: None,
            cpu_pinned: false,
            user_preempted: false,
            context,
            kernel_stack,
            kernel_stack_size,
            user_entry: user_context.instruction_pointer(),
            user_stack: user_context.stack_pointer(),
            user_arg0: 0,
            user_resume_rax,
            fs_base,
            in_syscall: false,
            syscall_user_cr3: 0,
            syscall_user_context: user_context,
            last_syscall: None,
            operations: alloc::vec::Vec::new(),
            pending_wakeup: false,
            ipc_generation: super::ipc_generation::initial(),
            upcall: ThreadUpcallState::new(),
            interactive_score: 0,
            cpu_burst_score: 0,
            cpu_ticks: 0,
            #[cfg(feature = "performance-instrumentation")]
            wakeup_started_cycles: 0,
        }
    }

    /// TLS FSベースを設定
    pub fn set_fs_base(&mut self, base: u64) {
        self.fs_base = base;
    }

    /// システムコールコンテキスト中かどうか
    pub fn in_syscall(&self) -> bool {
        self.in_syscall
    }

    pub fn cpu_ticks(&self) -> u64 {
        self.cpu_ticks
    }

    pub fn note_cpu_tick(&mut self, user_mode: bool) {
        self.cpu_ticks = self.cpu_ticks.saturating_add(1);
        if let Some(process) = &self.process_object {
            process.note_cpu_tick(user_mode);
        }
    }

    pub fn process_cpu_ticks(&self) -> Option<u64> {
        self.process_object
            .as_ref()
            .map(|process| process.cpu_ticks())
    }

    pub fn set_in_syscall(&mut self, in_syscall: bool) {
        self.in_syscall = in_syscall;
    }

    pub fn syscall_user_cr3(&self) -> u64 {
        self.syscall_user_cr3
    }

    pub fn set_syscall_user_cr3(&mut self, cr3: u64) {
        self.syscall_user_cr3 = cr3;
    }

    pub fn syscall_user_context(&self) -> SyscallUserContext {
        self.syscall_user_context
    }

    pub fn set_syscall_user_context(&mut self, context: SyscallUserContext) {
        self.syscall_user_context = context;
    }

    /// 起床要求フラグを立てる（眠る前に wake が呼ばれた場合の競合回避）
    pub fn set_pending_wakeup(&mut self) {
        self.pending_wakeup = true;
    }

    /// 起床要求フラグを取り出して消去する。true なら眠る必要はない。
    pub fn take_pending_wakeup(&mut self) -> bool {
        let v = self.pending_wakeup;
        self.pending_wakeup = false;
        v
    }

    pub fn install_upcall(
        &mut self,
        entry: u64,
        stack_top: u64,
        exceptions: bool,
        defer_word: u64,
    ) -> Result<(), ThreadUpcallError> {
        self.upcall.install(entry, stack_top, exceptions)?;
        self.upcall.defer_word = defer_word;
        Ok(())
    }

    /// ユーザー空間を置き換える際は、イメージ固有のアドレス、待機中の通知、保存した復帰情報を破棄する。
    /// 古いトークンで新しいイメージに復帰できないよう、トークンの連番は維持する。
    pub fn clear_upcall_for_image_replace(&mut self) {
        self.upcall = ThreadUpcallState {
            next_token: self.upcall.next_token,
            ..ThreadUpcallState::new()
        };
    }

    pub fn enqueue_upcall(&mut self, payload: u64) -> Result<(), ThreadUpcallError> {
        self.upcall.enqueue(payload)
    }

    /// ユーザーモードへの復帰時に待機中の汎用アップコールを配送できるか判定する。
    pub fn has_deliverable_upcall(&self) -> bool {
        self.upcall.entry != 0
            && self.upcall.stack_top != 0
            && self.upcall.pending_len != 0
            && self.upcall.active_token == 0
    }

    pub fn pending_upcall_defer_word(&self) -> Option<u64> {
        self.has_deliverable_upcall()
            .then_some(self.upcall.defer_word)
    }

    pub fn begin_upcall(&mut self, context: UserUpcallContext) -> Option<ThreadUpcallDelivery> {
        self.upcall.begin(context)
    }

    pub fn request_upcall_return(&mut self, token: u64) -> Result<(), ThreadUpcallError> {
        self.upcall.request_return(token)
    }

    pub fn upcall_snapshot(
        &self,
        token: u64,
    ) -> Result<(UserUpcallContext, [u8; 512]), ThreadUpcallError> {
        self.upcall.snapshot(token)
    }

    pub fn request_upcall_return_context(
        &mut self,
        token: u64,
        context: UserUpcallContext,
        fx_state: [u8; 512],
    ) -> Result<(), ThreadUpcallError> {
        self.upcall.request_return_context(token, context, fx_state)
    }

    pub fn begin_exception_upcall(
        &mut self,
        context: UserUpcallContext,
        vector: u64,
    ) -> Option<ThreadUpcallDelivery> {
        self.upcall.begin_exception(context, vector)
    }

    pub fn note_exception(&mut self, exception: crate::util::process_diagnostics::Exception) {
        self.upcall.exception_diagnostic = Some(exception);
    }

    /// 例外処理中に再度フォルトした場合も、先行する診断情報を消費せず参照する。
    pub(crate) fn pending_exception(&self) -> Option<crate::util::process_diagnostics::Exception> {
        self.upcall.exception_diagnostic
    }

    pub fn take_exception(&mut self) -> Option<crate::util::process_diagnostics::Exception> {
        self.upcall.exception_diagnostic.take()
    }

    pub fn take_restored_upcall_context(&mut self) -> Option<UserUpcallContext> {
        self.upcall.take_restored_context()
    }

    pub fn request_context_restore(
        &mut self,
        context: UserUpcallContext,
        fx_state: [u8; 512],
    ) -> Result<(), ThreadUpcallError> {
        self.upcall.request_context_restore(context, fx_state)
    }

    pub fn interactive_score(&self) -> u8 {
        self.interactive_score
    }

    pub fn cpu_burst_score(&self) -> u8 {
        self.cpu_burst_score
    }

    pub fn note_interactive_wakeup(&mut self) {
        self.interactive_score = self.interactive_score.saturating_add(2).min(8);
        self.cpu_burst_score = self.cpu_burst_score.saturating_sub(1);
        #[cfg(feature = "performance-instrumentation")]
        {
            self.wakeup_started_cycles = crate::performance::timestamp().max(1);
        }
    }

    #[cfg(feature = "performance-instrumentation")]
    pub fn take_wakeup_started_cycles(&mut self) -> Option<u64> {
        let started = self.wakeup_started_cycles;
        self.wakeup_started_cycles = 0;
        (started != 0).then_some(started)
    }

    pub fn note_voluntary_yield(&mut self) {
        self.interactive_score = self.interactive_score.saturating_add(1).min(8);
        self.cpu_burst_score = self.cpu_burst_score.saturating_sub(1);
    }

    pub fn note_slice_exhausted(&mut self) {
        self.cpu_burst_score = self.cpu_burst_score.saturating_add(1).min(8);
        self.interactive_score = self.interactive_score.saturating_sub(1);
    }

    /// スレッドIDを取得
    pub fn id(&self) -> ThreadId {
        self.id
    }

    /// 所属するプロセスIDを取得
    pub fn process_id(&self) -> ProcessId {
        self.process_id
    }

    /// スレッド名を取得
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("???")
    }

    /// スレッドの状態を取得
    pub fn state(&self) -> ThreadState {
        self.state
    }

    /// スレッドの状態を設定
    pub fn set_state(&mut self, state: ThreadState) {
        self.state = state;
    }

    pub fn suspend(&mut self) -> bool {
        if self.scheduling_suspended || self.state == ThreadState::Terminated {
            return false;
        }
        self.scheduling_suspended = true;
        true
    }

    pub fn resume(&mut self) -> bool {
        if !self.scheduling_suspended {
            return false;
        }
        self.scheduling_suspended = false;
        true
    }

    pub fn is_scheduling_suspended(&self) -> bool {
        self.scheduling_suspended || self.image_held
    }

    pub(crate) fn mark_idle(&mut self) {
        self.idle = true;
    }

    pub fn cpu_affinity(&self) -> Option<usize> {
        self.cpu_affinity
    }

    pub fn set_cpu_affinity(&mut self, cpu: Option<usize>) {
        self.cpu_affinity = cpu;
        self.cpu_pinned = cpu.is_some();
    }

    pub(super) fn note_dispatch(&mut self, cpu: usize) {
        self.cpu_affinity = Some(cpu);
        self.user_preempted = false;
    }

    pub(super) fn note_timer_preemption(&mut self, user_mode: bool) {
        self.user_preempted = user_mode;
    }

    fn can_migrate(&self) -> bool {
        self.user_preempted
            && !self.cpu_pinned
            && !self.idle
            && self.user_entry != 0
            && !self.in_syscall
            && !self.is_scheduling_suspended()
            && self.state == ThreadState::Ready
    }

    /// コンテキストへの可変参照を取得
    pub fn context_mut(&mut self) -> &mut Context {
        &mut self.context
    }

    /// コンテキストへの参照を取得
    pub fn context(&self) -> &Context {
        &self.context
    }

    pub fn kernel_stack_top(&self) -> u64 {
        (self.kernel_stack + self.kernel_stack_size as u64) & !0xF
    }

    pub fn kernel_stack_bottom(&self) -> u64 {
        self.kernel_stack
    }

    /// カーネルスタックのベースアドレス（フリーリスト返却用）
    pub fn kernel_stack_base(&self) -> u64 {
        self.kernel_stack
    }
}

impl core::fmt::Debug for Thread {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Thread")
            .field("id", &self.id)
            .field("process_id", &self.process_id)
            .field("name", &self.name)
            .field("state", &self.state)
            .field("kernel_stack", &format_args!("{:#x}", self.kernel_stack))
            .field("kernel_stack_size", &self.kernel_stack_size)
            .finish()
    }
}

/// スレッドキュー
///
/// 実行可能なスレッドを管理するキュー
pub struct ThreadQueue {
    /// スレッドの配列（最大容量）
    threads: [Option<Thread>; Self::MAX_THREADS],
    /// スロット世代番号（スロット再利用時に増加）
    slot_generations: [u64; Self::MAX_THREADS],
    /// Ready 状態のスレッドを表すビットマップ
    ready_bitmap: ReadyBitmap,
    /// ラウンドロビンの開始位置
    rr_cursor: usize,
    /// 現在のスレッド数
    count: usize,
}

impl ThreadQueue {
    /// スレッドキューの最大容量
    pub const MAX_THREADS: usize = ReadyBitmap::BITS as usize;

    /// 新しいスレッドキューを作成
    pub const fn new() -> Self {
        const INIT: Option<Thread> = None;
        Self {
            threads: [INIT; Self::MAX_THREADS],
            slot_generations: [0; Self::MAX_THREADS],
            ready_bitmap: 0,
            rr_cursor: 0,
            count: 0,
        }
    }

    /// スレッドを追加
    ///
    /// # 戻り値
    /// 成功時はスレッドIDを返す。キューが満杯の場合はNone
    pub fn push(&mut self, mut thread: Thread) -> Option<ThreadId> {
        if self.count >= Self::MAX_THREADS {
            return None;
        }

        if let Some((limits, object)) = crate::task::with_process(thread.process_id(), |p| {
            (p.resource_limits(), p.process_object())
        }) {
            if !object.accepts_threads() {
                return None;
            }
            let current_threads = self
                .threads
                .iter()
                .filter_map(|slot| slot.as_ref())
                .filter(|t| t.process_id() == thread.process_id())
                .count();
            if current_threads >= limits.max_threads {
                crate::audit::log(crate::audit::AuditEventKind::Fault, "thread limit exceeded");
                return None;
            }
            thread.process_object = Some(object);
        }

        let id = thread.id();
        let is_ready = thread.state() == ThreadState::Ready && !thread.is_scheduling_suspended();

        let (idx, slot) = self
            .threads
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())?;
        *slot = Some(thread);
        self.slot_generations[idx] = self.slot_generations[idx].wrapping_add(1).max(1);

        if is_ready {
            self.ready_bitmap |= 1 << idx;
        }
        if self.count == 0 {
            self.rr_cursor = idx;
        }
        self.count += 1;
        Some(id)
    }

    /// スレッドIDでスレッドを取得
    pub fn get(&self, id: ThreadId) -> Option<&Thread> {
        self.threads
            .iter()
            .find_map(|slot| slot.as_ref().filter(|t| t.id() == id))
    }

    /// 指定スロットのスレッドを取得
    pub fn get_slot(&self, slot: usize) -> Option<&Thread> {
        self.threads.get(slot).and_then(|thread| thread.as_ref())
    }

    /// スレッドIDでスレッドの可変参照を取得
    pub fn get_mut(&mut self, id: ThreadId) -> Option<&mut Thread> {
        self.threads
            .iter_mut()
            .find_map(|slot| slot.as_mut().filter(|t| t.id() == id))
    }

    /// 指定スロットのスレッドを可変参照で取得
    pub fn get_slot_mut(&mut self, slot: usize) -> Option<&mut Thread> {
        self.threads
            .get_mut(slot)
            .and_then(|thread| thread.as_mut())
    }

    /// スレッドIDが存在するスロットインデックスを返す
    pub fn slot_index(&self, id: ThreadId) -> Option<usize> {
        self.threads
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|t| t.id() == id))
    }

    /// スレッドIDが存在するスロットと世代番号を返す
    pub fn slot_index_and_generation(&self, id: ThreadId) -> Option<(usize, u64)> {
        self.threads.iter().enumerate().find_map(|(idx, slot)| {
            slot.as_ref()
                .filter(|t| t.id() == id)
                .map(|_| (idx, self.slot_generations[idx]))
        })
    }

    fn ipc_slot_index_and_generation(&self, id: ThreadId) -> Option<(usize, u64)> {
        let slot = self.slot_index(id)?;
        let generation = self.threads[slot].as_ref()?.ipc_generation;
        (generation != 0).then_some((slot, generation))
    }

    /// スレッドを削除
    ///
    /// # 戻り値
    /// 削除されたスレッドを返す。存在しない場合はNone
    pub fn remove(&mut self, id: ThreadId) -> Option<Thread> {
        let idx = self.slot_index(id)?;
        self.count -= 1;
        self.ready_bitmap &= !(1 << idx);
        self.threads[idx].take()
    }

    /// 次に実行すべきスレッドを取得（削除せずに参照を返す）
    ///
    /// Ready状態のスレッドを優先して返す
    pub fn peek_next(&mut self) -> Option<&Thread> {
        self.next_ready_slot_after(None)
            .and_then(|slot| self.get_slot(slot))
    }

    /// 次に実行すべきスレッドを取得（可変参照）
    pub fn peek_next_mut(&mut self) -> Option<&mut Thread> {
        let slot = self.next_ready_slot_after(None)?;
        self.get_slot_mut(slot)
    }

    #[inline]
    fn ready_mask_from_slot(&self, start_slot: usize) -> Option<usize> {
        if self.ready_bitmap == 0 {
            return None;
        }

        let ready = self.ready_bitmap.rotate_right(start_slot as u32);
        Some((start_slot + ready.trailing_zeros() as usize) % Self::MAX_THREADS)
    }

    /// 指定スロットの次のReady状態のスロットを取得（ラウンドロビン用）
    pub fn next_ready_slot_after(&mut self, current_slot: Option<usize>) -> Option<usize> {
        if self.ready_bitmap == 0 {
            return None;
        }
        let start = current_slot
            .map(|slot| (slot + 1) % Self::MAX_THREADS)
            .unwrap_or(self.rr_cursor);
        let next_slot = self.ready_mask_from_slot(start)?;
        self.rr_cursor = (next_slot + 1) % Self::MAX_THREADS;
        Some(next_slot)
    }

    pub fn next_ready_slot_for_cpu_after(
        &mut self,
        current_slot: Option<usize>,
        cpu: usize,
    ) -> Option<usize> {
        if self.ready_bitmap == 0 {
            return None;
        }
        let start = current_slot
            .map(|slot| (slot + 1) % Self::MAX_THREADS)
            .unwrap_or(self.rr_cursor);
        // ビット列を一度だけ回転し、ラウンドロビン順を保ったまま空きスロットを飛ばす。
        let ready = self.ready_bitmap.rotate_right(start as u32);
        let mut idle = None;
        let mut remote: ReadyBitmap = 0;
        for slot in Self::ready_slots(ready, start) {
            let Some(thread) = self.get_slot(slot) else {
                continue;
            };
            let local = thread.cpu_affinity().is_none_or(|owner| owner == cpu);
            if local && !thread.idle {
                self.rr_cursor = (slot + 1) % Self::MAX_THREADS;
                return Some(slot);
            }
            if local {
                idle = Some(slot);
            } else if thread.can_migrate() {
                remote |= 1 << slot;
            }
        }

        // この CPU がアイドルになる場合だけ他の CPU の候補を調べる。
        // 切り替え元のスタックが保存される前に Ready が公開される点に注意する。
        for slot in Self::ready_slots(remote.rotate_right(start as u32), start) {
            let thread = self.get_slot(slot)?;
            if !crate::percpu::thread_is_cpu_referenced(thread.id().as_u64()) {
                self.rr_cursor = (slot + 1) % Self::MAX_THREADS;
                return Some(slot);
            }
        }
        idle
    }

    fn ready_slots(mut bits: ReadyBitmap, start: usize) -> impl Iterator<Item = usize> {
        core::iter::from_fn(move || {
            if bits == 0 {
                return None;
            }
            let slot = (start + bits.trailing_zeros() as usize) % Self::MAX_THREADS;
            bits &= bits - 1;
            Some(slot)
        })
    }

    /// 指定スロットの状態を更新
    pub fn set_state_at_slot(&mut self, slot: usize, state: ThreadState) -> bool {
        let Some(thread) = self.get_slot_mut(slot) else {
            return false;
        };
        if thread.state() == ThreadState::Terminated && state != ThreadState::Terminated {
            return false;
        }
        thread.set_state(state);
        if thread.state() == ThreadState::Ready && !thread.is_scheduling_suspended() {
            self.ready_bitmap |= 1 << slot;
        } else {
            self.ready_bitmap &= !(1 << slot);
        }
        true
    }

    /// スレッドIDの状態を更新
    pub fn set_state(&mut self, id: ThreadId, state: ThreadState) -> bool {
        if let Some(slot) = self.slot_index(id) {
            self.set_state_at_slot(slot, state)
        } else {
            false
        }
    }

    /// 指定された状態のスレッド数をカウント
    pub fn count_by_state(&self, state: ThreadState) -> usize {
        self.threads
            .iter()
            .filter_map(|slot| slot.as_ref())
            .filter(|t| t.state() == state)
            .count()
    }

    pub fn suspend_process(&mut self, process_id: ProcessId) -> usize {
        let mut suspended = 0;
        for (slot, thread) in self.threads.iter_mut().enumerate() {
            let Some(thread) = thread.as_mut() else {
                continue;
            };
            if thread.process_id() == process_id && thread.suspend() {
                self.ready_bitmap &= !(1 << slot);
                suspended += 1;
            }
        }
        suspended
    }

    /// 呼び出し側が対象プロセスのイメージ切り替えを排他しているため、
    /// スレッド作成や他のイメージ取得による実行保留とは競合しない。
    pub(super) fn hold_image_siblings(
        &mut self,
        process_id: ProcessId,
        owner: ThreadId,
    ) -> [Option<ThreadId>; Self::MAX_THREADS] {
        let mut held = [None; Self::MAX_THREADS];
        let mut count = 0;
        for (slot, thread) in self.threads.iter_mut().enumerate() {
            let Some(thread) = thread.as_mut() else {
                continue;
            };
            if thread.process_id() != process_id || thread.id() == owner {
                continue;
            }
            thread.image_held = true;
            self.ready_bitmap &= !(1 << slot);
            held[count] = Some(thread.id());
            count += 1;
        }
        held
    }

    pub(super) fn release_image_hold(&mut self, id: ThreadId) {
        let Some(slot) = self.slot_index(id) else {
            return;
        };
        let Some(thread) = self.threads[slot].as_mut() else {
            return;
        };
        thread.image_held = false;
        if thread.state() == ThreadState::Ready && !thread.is_scheduling_suspended() {
            self.ready_bitmap |= 1 << slot;
        }
    }

    // 呼び出し元が引き続き実行中なので、新たに実行可能になったスレッドが一つでも並行実行できる。
    // 実行する CPU は通常のスケジューラに決めさせる。
    fn idle_cpu_for_resume(&self, previous: ReadyBitmap, cpu: usize) -> Option<usize> {
        let mut added = self.ready_bitmap & !previous;
        while added != 0 {
            let slot = added.trailing_zeros() as usize;
            added &= added - 1;
            let thread = self.get_slot(slot)?;
            if !thread.idle && thread.cpu_affinity().is_none() {
                return self.other_idle_cpu(cpu);
            }
        }
        None
    }

    fn other_idle_cpu(&self, cpu: usize) -> Option<usize> {
        self.iter()
            .filter(|thread| thread.idle && thread.state() == ThreadState::Running)
            .filter_map(|thread| thread.cpu_affinity())
            .find(|&owner| owner != cpu)
    }

    pub fn resume_process(&mut self, process_id: ProcessId) -> Option<usize> {
        let mut found = false;
        let mut resumed = 0;
        for (slot, thread) in self.threads.iter_mut().enumerate() {
            let Some(thread) = thread.as_mut() else {
                continue;
            };
            if thread.process_id() != process_id {
                continue;
            }
            found = true;
            if !thread.resume() {
                continue;
            }
            if thread.state() == ThreadState::Ready && !thread.is_scheduling_suspended() {
                self.ready_bitmap |= 1 << slot;
            }
            resumed += 1;
        }
        found.then_some(resumed)
    }

    /// 指定されたプロセスに属するスレッドを反復処理
    pub fn iter_by_process(&self, process_id: ProcessId) -> impl Iterator<Item = &Thread> {
        self.threads
            .iter()
            .filter_map(|slot| slot.as_ref())
            .filter(move |t| t.process_id() == process_id)
    }

    /// すべてのスレッドを反復処理
    pub fn iter(&self) -> impl Iterator<Item = &Thread> {
        self.threads.iter().filter_map(|slot| slot.as_ref())
    }

    /// すべてのスレッドを可変反復処理
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Thread> {
        self.threads.iter_mut().filter_map(|slot| slot.as_mut())
    }

    /// 現在のスレッド数を取得
    pub fn count(&self) -> usize {
        self.count
    }

    /// スレッドキューが満杯かどうか
    pub fn is_full(&self) -> bool {
        self.count >= Self::MAX_THREADS
    }

    /// スレッドキューが空かどうか
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

impl Default for ThreadQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// グローバルスレッドキュー
pub(super) static THREAD_QUEUE: SpinLock<ThreadQueue> = SpinLock::new(ThreadQueue::new());

/// スレッドキューにスレッドを追加
pub fn add_thread(thread: Thread) -> Option<ThreadId> {
    THREAD_QUEUE.lock().push(thread)
}

/// スレッドIDでスレッド情報を取得（読み取り専用操作）
pub fn with_thread<F, R>(id: ThreadId, f: F) -> Option<R>
where
    F: FnOnce(&Thread) -> R,
{
    let queue = THREAD_QUEUE.lock();
    queue.get(id).map(f)
}

/// スレッドIDでスレッド情報を可変操作
pub fn with_thread_mut<F, R>(id: ThreadId, f: F) -> Option<R>
where
    F: FnOnce(&mut Thread) -> R,
{
    let mut queue = THREAD_QUEUE.lock();
    queue.get_mut(id).map(f)
}

/// 指定スロットのスレッド情報を取得（読み取り専用操作）
pub fn with_thread_at_slot<F, R>(slot: usize, f: F) -> Option<R>
where
    F: FnOnce(&Thread) -> R,
{
    let queue = THREAD_QUEUE.lock();
    queue.get_slot(slot).map(f)
}

/// 指定スロットのスレッド情報を可変操作
pub fn with_thread_at_slot_mut<F, R>(slot: usize, f: F) -> Option<R>
where
    F: FnOnce(&mut Thread) -> R,
{
    let mut queue = THREAD_QUEUE.lock();
    queue.get_slot_mut(slot).map(f)
}

/// 最後の実行後にスレッドとその操作の所有者を切り離す。
///
/// # 安全性
/// スケジューラはこのスレッドの再実行を防ぎ、他の CPU で実行中でないことを保証する。
/// 現在の CPU が自身を切り離せるのは、どの操作のスコープにも復帰しない終了経路に限る。
pub(super) unsafe fn remove_thread(id: ThreadId) -> Option<Thread> {
    let (removed, endpoint) = {
        let mut queue = THREAD_QUEUE.lock();
        let endpoint = queue.ipc_slot_index_and_generation(id);
        (queue.remove(id), endpoint)
    };
    if let Some(thread) = removed.as_ref() {
        retire_thread_endpoint(id, endpoint);
        clear_thread_wait_registrations(id, thread.process_id());
    }
    removed
}

// 待機中のスレッドはシステムコールから戻らずに破棄され得る。
// 待機登録や起床通知の経路では逆順にロックを取るため、キューのロックを解放してから待機記録を解放する。
// 未公開のハンドル参照は一つずつ切り離す。デストラクタが IPC に入ることがあるため、
// プロセスのロックを解放してから破棄する。
fn clear_thread_wait_registrations(id: ThreadId, process: ProcessId) {
    crate::ipc::lifetime::remove_waiter(id);
    crate::syscall::address_wait::remove_waiter(id);
    crate::syscall::time::disarm_thread_deadline(id);
    super::process::remove_process_exit_waiters(id);
    loop {
        let entry = super::process::with_process_mut(process, |process| {
            process
                .object_handles_mut()
                .take_reservation_for(id.as_u64())
        })
        .flatten();
        match entry {
            Some(entry) => drop(entry),
            None => break,
        }
    }
}

fn retire_thread_endpoint(id: ThreadId, position: Option<(usize, u64)>) {
    if let Some((slot, generation)) = position {
        crate::ipc::retire_endpoint(crate::ipc::IpcEndpoint {
            thread_id: id.as_u64(),
            slot: slot as u16,
            generation,
        });
    }
}

/// 次に実行すべきスレッドIDを取得
pub fn peek_next_thread() -> Option<ThreadId> {
    THREAD_QUEUE.lock().peek_next().map(|t| t.id())
}

/// 指定された状態のスレッド数を取得
pub fn count_threads_by_state(state: ThreadState) -> usize {
    THREAD_QUEUE.lock().count_by_state(state)
}

pub fn suspend_process_threads(process_id: ProcessId) -> usize {
    THREAD_QUEUE.lock().suspend_process(process_id)
}

pub fn resume_process_threads(process_id: ProcessId) -> Option<usize> {
    let mut queue = THREAD_QUEUE.lock();
    let previous = queue.ready_bitmap;
    let resumed = queue.resume_process(process_id)?;
    let idle = queue.idle_cpu_for_resume(previous, crate::percpu::current_cpu_id());
    drop(queue);

    // これは通知にすぎない。IPI の到着前に別の CPU がスレッドを取得しても、
    // 実行対象は必ず実行可能キューから選ぶ。
    if let Some(cpu) = idle {
        let _ = crate::smp::send_fixed_ipi(cpu as u32, super::scheduler::WAKE_VECTOR);
    }
    Some(resumed)
}

/// すべてのスレッドに対して操作を実行
pub fn for_each_thread<F>(mut f: F)
where
    F: FnMut(&Thread),
{
    let queue = THREAD_QUEUE.lock();
    for thread in queue.iter() {
        f(thread);
    }
}

/// 現在のスレッド数を取得
pub fn thread_count() -> usize {
    THREAD_QUEUE.lock().count()
}

/// 指定した u64 IDのスレッドが存在するか確認 (IPC送信先検証用)
pub fn thread_id_exists(id_val: u64) -> bool {
    let queue = THREAD_QUEUE.lock();
    let exists = queue.iter().any(|t| t.id().as_u64() == id_val);
    exists
}

/// 指定したスレッドIDのスロットインデックスを返す
pub fn thread_slot_index(id: ThreadId) -> Option<usize> {
    THREAD_QUEUE.lock().slot_index(id)
}

/// 指定したu64スレッドIDのスロットインデックスを返す
pub fn thread_slot_index_by_u64(id_val: u64) -> Option<usize> {
    thread_slot_index(ThreadId::from_u64(id_val))
}

/// 指定したスレッドIDのスロットインデックスと世代番号を返す
pub fn thread_slot_index_and_generation(id: ThreadId) -> Option<(usize, u64)> {
    THREAD_QUEUE.lock().slot_index_and_generation(id)
}

/// 指定したu64スレッドIDのスロットインデックスと世代番号を返す
pub fn thread_slot_index_and_generation_by_u64(id_val: u64) -> Option<(usize, u64)> {
    thread_slot_index_and_generation(ThreadId::from_u64(id_val))
}

pub(crate) fn ipc_slot_index_and_generation_by_u64(id_val: u64) -> Option<(usize, u64)> {
    THREAD_QUEUE
        .lock()
        .ipc_slot_index_and_generation(ThreadId::from_u64(id_val))
}

pub(crate) fn replace_ipc_generation(id: ThreadId, generation: u64) -> Option<(usize, u64)> {
    let mut queue = THREAD_QUEUE.lock();
    let slot = queue.slot_index(id)?;
    let thread = queue.get_mut(id)?;
    let previous = thread.ipc_generation;
    thread.ipc_generation = generation;
    thread.pending_wakeup = false;
    Some((slot, previous))
}

pub(crate) fn live_ipc_slot_index_and_generation_by_u64(id_val: u64) -> Option<(usize, u64)> {
    let id = ThreadId::from_u64(id_val);
    let queue = THREAD_QUEUE.lock();
    if queue.get(id)?.state() == ThreadState::Terminated {
        return None;
    }
    queue.ipc_slot_index_and_generation(id)
}

/// 現在実行中のスレッドIDを取得
pub fn current_thread_id() -> Option<ThreadId> {
    let raw = crate::percpu::current_thread_raw_id();
    if raw == 0 {
        None
    } else {
        Some(ThreadId::from_u64(raw))
    }
}

/// 現在実行中のスレッドスロットを取得
pub fn current_thread_slot() -> Option<usize> {
    crate::percpu::current_thread_slot()
}

/// 現在実行中のスレッドIDを設定
pub fn set_current_thread(id: Option<ThreadId>, slot: Option<usize>) {
    let raw = id.map(|v| v.as_u64()).unwrap_or(0);
    crate::arch::interrupts::without_interrupts(|| {
        crate::percpu::set_current_thread_raw_id(raw);
        crate::percpu::set_current_thread_slot(slot);
    });
}

/// 互換用: スロット情報なしで現在スレッドを設定
pub fn set_current_thread_by_id(id: Option<ThreadId>) {
    let slot = id.and_then(|thread_id| THREAD_QUEUE.lock().slot_index(thread_id));
    set_current_thread(id, slot);
}

/// 現在スレッドの状態を更新
pub fn set_thread_state(id: ThreadId, state: ThreadState) -> bool {
    if state != ThreadState::Terminated {
        return THREAD_QUEUE.lock().set_state(id, state);
    }
    let (changed, endpoint) = {
        let mut queue = THREAD_QUEUE.lock();
        let endpoint = queue.ipc_slot_index_and_generation(id);
        (queue.set_state(id, state), endpoint)
    };
    if changed {
        retire_thread_endpoint(id, endpoint);
    }
    changed
}

/// CPU ティックの更新側もキューをロックするため、プロセス表やユーザー空間のポリシーを
/// ロックせずに両方の統計を同じ時点で読み取れる。
pub fn process_execution_ticks(process: &super::process::ProcessObject) -> (u64, u64) {
    let _queue = THREAD_QUEUE.lock();
    (process.user_cpu_ticks(), process.kernel_cpu_ticks())
}

/// 終了の記録と最後のスレッドの選出を一つのキューロックの下で行う。
/// STOPPING への遷移前に受理されたスレッドも同じロックの下で公開するので、終了対象に含まれるか、
/// キュー追加時に拒否される。外部の所有者がすでに STOPPING に遷移させた場合、終了状態の公開もその所有者が行う。
pub(super) fn begin_thread_exit(id: ThreadId) -> Option<ProcessId> {
    let mut queue = THREAD_QUEUE.lock();
    let (pid, object) = {
        let thread = queue.get(id)?;
        (thread.process_id(), thread.process_object.clone())
    };
    if queue.iter().any(|thread| {
        thread.process_id() == pid && thread.id() != id && thread.state() != ThreadState::Terminated
    }) {
        queue.set_state(id, ThreadState::Terminated);
        return None;
    }
    if object.is_some_and(|object| object.begin_termination()) {
        // 所有者は他の CPU のスレッドを終了させる途中で実行を譲る場合がある。
        // 終了を公開し CPU を引き渡せるようになるまで実行可能な状態を保つ。
        Some(pid)
    } else {
        queue.set_state(id, ThreadState::Terminated);
        None
    }
}

pub(super) fn mark_thread_terminated(id: ThreadId) -> Option<bool> {
    let mut queue = THREAD_QUEUE.lock();
    let previous = queue.get(id)?.state();
    let retained =
        previous == ThreadState::Running || crate::percpu::thread_is_cpu_referenced(id.as_u64());
    let endpoint = queue.ipc_slot_index_and_generation(id);
    let changed = queue.set_state(id, ThreadState::Terminated);
    drop(queue);
    if changed {
        retire_thread_endpoint(id, endpoint);
    }
    changed.then_some(retained)
}

pub(super) fn remove_quiescent_terminated_thread(id: ThreadId) -> Option<Thread> {
    let removed = {
        let mut queue = THREAD_QUEUE.lock();
        if queue.get(id)?.state() != ThreadState::Terminated
            || crate::percpu::thread_is_cpu_referenced(id.as_u64())
        {
            return None;
        }
        queue.remove(id)
    };
    if let Some(thread) = removed.as_ref() {
        clear_thread_wait_registrations(id, thread.process_id());
    }
    removed
}

/// 指定スロットのスレッド状態を更新
pub fn set_thread_state_at_slot(slot: usize, state: ThreadState) -> bool {
    THREAD_QUEUE.lock().set_state_at_slot(slot, state)
}

/// スレッドIDからプロセスIDを取得
pub fn thread_to_process_id(thread_id: u64) -> Option<ProcessId> {
    with_thread(ThreadId::from_u64(thread_id), |t| t.process_id())
}

/// スケジュールや CPU の移動をまたいで実行コンテキストに診断情報を紐付ける。
pub(crate) fn record_current_syscall(number: u64, arguments: [u64; 6]) {
    if let Some(id) = current_thread_id() {
        with_thread_mut(id, |thread| thread.last_syscall = Some((number, arguments)));
    }
}

/// メモリ不足の報告時はスレッドキューがすでにロックされていることがある。
/// その場合は報告元自身を待たずに記録なしで返す。
pub(crate) fn current_syscall_snapshot() -> Option<(u64, [u64; 6])> {
    let id = current_thread_id()?;
    THREAD_QUEUE.try_lock()?.get(id)?.last_syscall
}

pub(super) fn retain_operation(
    id: ThreadId,
    owner: super::operation::Owned,
) -> Result<(), mnu_abi::status::Error> {
    use mnu_abi::status::Error;
    // 失敗時の所有者もキューのロック外に保つ。
    let mut owner = Some(owner);
    let result = with_thread_mut(id, |thread| {
        if thread.operations.len() >= 64 {
            return Err(Error::LimitExceeded);
        }
        thread
            .operations
            .try_reserve(1)
            .map_err(|_| Error::ResourceUnavailable)?;
        thread.operations.push(owner.take().unwrap());
        Ok(())
    })
    .unwrap_or(Err(Error::NotReady));
    drop(owner);
    result
}

pub(super) fn release_operation(id: ThreadId, address: usize) -> Option<super::operation::Owned> {
    with_thread_mut(id, |thread| {
        let index = thread
            .operations
            .iter()
            .position(|owner| owner.address() == address)?;
        Some(thread.operations.swap_remove(index))
    })
    .flatten()
}

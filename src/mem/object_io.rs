use alloc::sync::{Arc, Weak};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::interrupt::spinlock::SpinLock;

struct Admission {
    locked: bool,
    next: u64,
    waiting: VecDeque<u64>,
    waiters: Vec<u64>,
}

impl Admission {
    const fn new() -> Self {
        Self {
            locked: false,
            next: 0,
            waiting: VecDeque::new(),
            waiters: Vec::new(),
        }
    }
}

pub(crate) struct State {
    admission: SpinLock<Admission>,
    reserved: AtomicBool,
    unavailable: AtomicBool,
    generation: AtomicU64,
    wake: fn(u64),
}

impl State {
    pub(crate) const fn new(wake: fn(u64)) -> Self {
        Self {
            admission: SpinLock::new(Admission::new()),
            reserved: AtomicBool::new(false),
            unavailable: AtomicBool::new(false),
            generation: AtomicU64::new(1),
            wake,
        }
    }

    fn wake(&self, waiters: Vec<u64>) {
        // 受け入れ判定のロック中はスケジューラーや監視側を呼ばない。
        for waiter in waiters {
            (self.wake)(waiter);
        }
    }

    fn notify(&self) {
        let waiters = core::mem::take(&mut self.admission.lock().waiters);
        self.wake(waiters);
    }
}

/// 弱参照の登録によって共有元や入出力の所有者の寿命を延ばさない。
pub(crate) struct Registry<K> {
    gates: Vec<(K, Weak<State>)>,
}

impl<K: PartialEq> Registry<K> {
    pub(crate) const fn new() -> Self {
        Self { gates: Vec::new() }
    }

    /// 使用中の共有元の排他制御は追加確保せず再利用する。
    /// 新規登録時には弱参照用の枠を先に確保する。
    pub(crate) fn try_get<E>(
        &mut self,
        key: K,
        create: impl FnOnce() -> Result<IoLock, E>,
        allocation_error: E,
    ) -> Result<IoLock, E> {
        self.gates.retain(|(_, gate)| gate.strong_count() != 0);
        if let Some(gate) = self.existing(&key) {
            return Ok(gate);
        }
        self.gates.try_reserve(1).map_err(|_| allocation_error)?;
        let gate = create()?;
        self.gates.push((key, Arc::downgrade(&gate.0)));
        Ok(gate)
    }

    pub(crate) fn existing(&self, key: &K) -> Option<IoLock> {
        self.gates
            .iter()
            .find_map(|(existing, gate)| (existing == key).then(|| gate.upgrade()).flatten())
            .map(IoLock)
    }
}

#[derive(Clone)]
pub(crate) struct IoLock(Arc<State>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Unavailable;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntentError {
    Unavailable,
    NoMemory,
    Exhausted,
    Consumed,
}

impl IoLock {
    pub(crate) fn from_allocated(gate: Arc<State>) -> Self {
        Self(gate)
    }
    pub(crate) fn generation(&self) -> u64 {
        self.0.generation.load(Ordering::Acquire)
    }
    pub(crate) fn is_reserved(&self) -> bool {
        self.0.reserved.load(Ordering::Acquire)
    }
    pub(crate) fn is_unavailable(&self) -> bool {
        self.0.unavailable.load(Ordering::Acquire)
    }
    /// 呼び出し元はキャッシュか仮想メモリのロックで公開を直列化する。
    pub(crate) fn advance_generation(&self) {
        self.0.generation.fetch_add(1, Ordering::AcqRel);
    }
    fn acquire_if_idle(&self) -> Option<IoGuard> {
        let mut admission = self.0.admission.lock();
        if admission.locked || !admission.waiting.is_empty() {
            return None;
        }
        admission.locked = true;
        Some(IoGuard(self.0.clone()))
    }

    /// 資源の所有者は自分の応答を待っている可能性がある呼び出し元を待たない。
    /// 受け入れ失敗時は所有権を変更しない。
    pub(crate) fn try_lock(&self) -> Result<Option<IoGuard>, Unavailable> {
        if self.is_unavailable() {
            return Err(Unavailable);
        }
        let guard = self.acquire_if_idle();
        // 最初の検査後に利用不能な所有者が解放する場合がある。取得後にも状態を確認する。
        if self.is_unavailable() {
            drop(guard);
            Err(Unavailable)
        } else {
            Ok(guard)
        }
    }

    /// 処理中の入出力を中断せず、後続の通常入出力より先に取り消し可能な待機枠を登録する。
    /// 実行中の要求に応答する間も所有者が枠を保持する。所有者のない競合記録は後続を止めてしまう。
    /// 登録失敗時は受け入れ状態と世代を変えない。
    pub(crate) fn intent(&self) -> Result<IoIntent, IntentError> {
        if self.is_unavailable() {
            return Err(IntentError::Unavailable);
        }
        let mut admission = self.0.admission.lock();
        if self.is_unavailable() {
            return Err(IntentError::Unavailable);
        }
        let ticket = admission.next;
        let next = ticket.checked_add(1).ok_or(IntentError::Exhausted)?;
        admission
            .waiting
            .try_reserve(1)
            .map_err(|_| IntentError::NoMemory)?;
        admission.waiting.push_back(ticket);
        admission.next = next;
        Ok(IoIntent {
            gate: self.clone(),
            ticket: Some(ticket),
        })
    }
    /// 待機時にはスケジューラーへ実行権を譲る。割り込み用のスピンロックとして使わない。
    pub(crate) fn lock(&self, mut wait: impl FnMut()) -> Result<IoGuard, Unavailable> {
        loop {
            let Some(guard) = self.try_lock()? else {
                wait();
                continue;
            };
            return Ok(guard);
        }
    }
}

/// 待機順だけを確保し、保存領域の操作権限やマッピングの予約は与えない。
/// 取得後に明示的に予約するまで仮想メモリの状態を変えない。通常の入出力は待機列を追い越せない。
/// 到着順を維持し、途中で取り消した場合も該当する枠だけを取り除く。
pub(crate) struct IoIntent {
    gate: IoLock,
    ticket: Option<u64>,
}

impl IoIntent {
    /// 準備状態の照会では待機枠を消費せず、共有元への権限も与えない。待機前に登録して再検査する。
    pub(crate) fn ready(&self) -> Result<bool, IntentError> {
        let ticket = self.ticket.ok_or(IntentError::Consumed)?;
        let admission = self.gate.0.admission.lock();
        if self.gate.is_unavailable() {
            return Err(IntentError::Unavailable);
        }
        Ok(!admission.locked && admission.waiting.front() == Some(&ticket))
    }

    pub(crate) fn register_waiter(&self, waiter: u64, maximum: usize) -> Result<(), IntentError> {
        self.ticket.ok_or(IntentError::Consumed)?;
        let mut admission = self.gate.0.admission.lock();
        if admission.waiters.contains(&waiter) {
            return Ok(());
        }
        if admission.waiters.len() >= maximum {
            return Err(IntentError::Exhausted);
        }
        admission
            .waiters
            .try_reserve(1)
            .map_err(|_| IntentError::NoMemory)?;
        admission.waiters.push(waiter);
        Ok(())
    }

    pub(crate) fn remove_waiter(&self, waiter: u64) {
        self.gate
            .0
            .admission
            .lock()
            .waiters
            .retain(|entry| *entry != waiter);
    }

    /// 待機や IPC を行わずに試し、成功時だけ待機枠を消費する。所有者終了や取り消し時は枠の破棄で済む。
    pub(crate) fn try_acquire(&mut self) -> Result<Option<IoGuard>, IntentError> {
        let ticket = self.ticket.ok_or(IntentError::Consumed)?;
        if self.gate.is_unavailable() {
            return Err(IntentError::Unavailable);
        }
        let mut admission = self.gate.0.admission.lock();
        if self.gate.is_unavailable() {
            return Err(IntentError::Unavailable);
        }
        if admission.locked || admission.waiting.front() != Some(&ticket) {
            return Ok(None);
        }
        admission.waiting.pop_front();
        admission.locked = true;
        self.ticket = None;
        let guard = IoGuard(self.gate.0.clone());
        let waiters = core::mem::take(&mut admission.waiters);
        drop(admission);
        self.gate.0.wake(waiters);
        Ok(Some(guard))
    }
}

impl Drop for IoIntent {
    fn drop(&mut self) {
        let Some(ticket) = self.ticket.take() else {
            return;
        };
        let mut admission = self.gate.0.admission.lock();
        if let Some(index) = admission.waiting.iter().position(|entry| *entry == ticket) {
            admission.waiting.remove(index);
        }
        let waiters = core::mem::take(&mut admission.waiters);
        drop(admission);
        self.gate.0.wake(waiters);
    }
}

pub(crate) struct IoGuard(Arc<State>);

impl IoGuard {
    /// 予約開始時は呼び出し元が公開用のロックを保持する。
    /// 新規ページの受け入れを止め、以前に取得された内容を無効化する。
    pub(crate) fn reserve(self) -> Reservation {
        self.0.reserved.store(true, Ordering::Release);
        self.0.generation.fetch_add(1, Ordering::AcqRel);
        Reservation { guard: self }
    }
}

/// 確定または取り消しまで共有元の入出力とページ公開を排除する。
pub(crate) struct Reservation {
    guard: IoGuard,
}

impl Reservation {
    /// 公開の排他中に該当マッピングを解除してから、共有元の利用不能を記録する。
    /// 予約を手放してもこの記録は消えない。この処理だけでは解除や入出力の結果確定は行わない。
    pub(crate) fn mark_unavailable(&self) {
        if !self.guard.0.unavailable.swap(true, Ordering::AcqRel) {
            self.guard.0.generation.fetch_add(1, Ordering::AcqRel);
            self.guard.0.notify();
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.guard.0.reserved.store(false, Ordering::Release);
        // 入出力の排他はこの後に解除されるため、予約中に新たな入出力が入ることはない。
    }
}

impl Drop for IoGuard {
    fn drop(&mut self) {
        let waiters = {
            let mut admission = self.0.admission.lock();
            admission.locked = false;
            core::mem::take(&mut admission.waiters)
        };
        self.0.wake(waiters);
    }
}

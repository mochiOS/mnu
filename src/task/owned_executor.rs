//! 明示的に登録した実行担当への処理の投入と完了通知を仲介する。
//! 実行環境と起床用コールバックは呼び出し側が管理する。
//! スレッドの作成や、サービス、パス、互換性ポリシーの解釈は行わない。

use super::owned_work::{Completion, Prepared, Queue};
use crate::interrupt::spinlock::SpinLock;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use mnu_abi::status::Error;

const MAX_WAITERS: usize = crate::task::ThreadQueue::MAX_THREADS;

struct ResultState {
    phase: AtomicU8,
    error: AtomicU64,
    waiters: SpinLock<[Option<(u64, usize)>; MAX_WAITERS]>,
}

/// 未完了と値がゼロの失敗を区別する。状態をペイロードとは独立して保持し、公開や読み取りで
/// メモリを確保しない。受領票を複製しても資源やキューへの権限は得られない。
#[derive(Clone)]
pub struct Receipt(Arc<ResultState>);

/// 購読が持つのは結果への参照だけで、実行権限はない。
/// 同一スレッドの重複登録は参照数で管理し、一つの待機項目を取り除いても他の起床登録を残す。
pub(crate) struct Subscription {
    receipt: Receipt,
    slot: usize,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut waiters = self.receipt.0.waiters.lock();
        let Some((_, count)) = &mut waiters[self.slot] else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            waiters[self.slot] = None;
        }
    }
}

impl Receipt {
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(crate) fn read_at(&self, offset: u64, output: &mut [u8]) -> usize {
        let bytes = mnu_abi::completion::encode(self.result());
        let Ok(offset) = usize::try_from(offset) else {
            return 0;
        };
        let Some(bytes) = bytes.get(offset..) else {
            return 0;
        };
        let count = bytes.len().min(output.len());
        output[..count].copy_from_slice(&bytes[..count]);
        count
    }

    /// 呼び出し側は休眠前に状態を再確認し、起床通知を保持する待機手順を使う。
    /// 登録と終了状態の公開は同じロックで保護する。完了と競合しても起床通知を受けるか、ここで完了を確認できる。
    /// 処理を受理した後のメモリ確保は不要。
    pub(crate) fn subscribe(&self, thread: u64) -> Result<Option<Subscription>, Error> {
        if thread == 0 {
            return Err(Error::InvalidArgument);
        }
        let mut waiters = self.0.waiters.lock();
        if self.result().is_some() {
            return Ok(None);
        }
        let slot = match waiters
            .iter()
            .position(|entry| entry.is_some_and(|(id, _)| id == thread))
        {
            Some(slot) => slot,
            None => waiters
                .iter()
                .position(Option::is_none)
                .ok_or(Error::ResourceUnavailable)?,
        };
        let count = waiters[slot].map_or(0, |(_, count)| count);
        let count = count.checked_add(1).ok_or(Error::LimitExceeded)?;
        waiters[slot] = Some((thread, count));
        Ok(Some(Subscription {
            receipt: self.clone(),
            slot,
        }))
    }

    pub(crate) fn result(&self) -> Option<Result<(), u64>> {
        match self.0.phase.load(Ordering::Acquire) {
            0 => None,
            1 => Some(Ok(())),
            _ => Some(Err(self.0.error.load(Ordering::Relaxed))),
        }
    }

    fn publish(&self, result: Result<(), u64>) {
        let phase = match result {
            Ok(()) => 1,
            Err(error) => {
                self.0.error.store(error, Ordering::Relaxed);
                2
            }
        };
        self.0.phase.store(phase, Ordering::Release);
        let waiters = core::mem::replace(&mut *self.0.waiters.lock(), [None; MAX_WAITERS]);
        for (thread, _) in waiters.into_iter().flatten() {
            crate::task::wake_registered_waiter(crate::task::ThreadId::from_u64(thread));
        }
    }
}

struct Job<T> {
    value: T,
    receipt: Receipt,
}

/// 公開処理に入る前に、投入に必要な領域をすべて確保する。
pub(crate) struct Submission<T>(Prepared<Job<T>>);

impl<T> Submission<T> {
    pub(crate) fn receipt(&self) -> Receipt {
        self.0.value().receipt.clone()
    }

    pub(crate) fn into_value(self) -> T {
        self.0.into_value().value
    }
}

pub(crate) struct Executor<T, const N: usize> {
    worker: AtomicU64,
    pending: SpinLock<Queue<Job<T>, N>>,
}

impl<T, const N: usize> Executor<T, N> {
    pub(crate) const fn new() -> Self {
        Self {
            worker: AtomicU64::new(0),
            pending: SpinLock::new(Queue::new()),
        }
    }

    /// 内部の初期化専用。呼び出し側が事前に常駐の実行可能なワーカーを作成する。
    /// ユーザーが提供する識別情報の認証はここでは行わない。
    pub(crate) fn install_worker(&self, worker: u64) -> Result<(), Error> {
        if worker == 0 {
            return Err(Error::InvalidArgument);
        }
        self.worker
            .compare_exchange(0, worker, Ordering::Release, Ordering::Relaxed)
            .map(|_| ())
            .map_err(|_| Error::AlreadyExists)
    }

    /// 起床用コールバックは公開後にキューのロック外で実行する。
    /// 投入を拒否した場合は元の値を所有者に返す。
    pub(crate) fn submit(&self, value: T, wake: impl FnOnce(u64)) -> Result<Receipt, (Error, T)> {
        if self.worker.load(Ordering::Acquire) == 0 {
            return Err((Error::NotReady, value));
        }
        let submission = Self::prepare(value)?;
        let receipt = submission.receipt();
        match self.admit(submission) {
            Ok(worker) => {
                wake(worker);
                Ok(receipt)
            }
            Err((error, submission)) => Err((error, submission.into_value())),
        }
    }

    pub(crate) fn prepare(value: T) -> Result<Submission<T>, (Error, T)> {
        let receipt = match Arc::try_new(ResultState {
            phase: AtomicU8::new(0),
            error: AtomicU64::new(0),
            waiters: SpinLock::new([None; MAX_WAITERS]),
        }) {
            Ok(state) => Receipt(state),
            Err(_) => return Err((Error::ResourceUnavailable, value)),
        };
        let prepared = match Prepared::new(Job {
            value,
            receipt: receipt.clone(),
        }) {
            Ok(prepared) => prepared,
            Err((error, job)) => return Err((error, job.value)),
        };
        Ok(Submission(prepared))
    }

    /// 公開だけを行い、メモリ確保、破棄、起床通知は行わない。
    /// 呼び出し側は外側の処理のロックを解放してから、返されたワーカーを起こす。
    pub(crate) fn admit(&self, submission: Submission<T>) -> Result<u64, (Error, Submission<T>)> {
        let worker = self.worker.load(Ordering::Acquire);
        if worker == 0 {
            return Err((Error::NotReady, submission));
        }
        let admission = self.pending.lock().submit(submission.0);
        match admission {
            Ok(()) => Ok(worker),
            Err((error, prepared)) => Err((error, Submission(prepared))),
        }
    }

    /// 登録した実行環境から呼び出す。システムコールの呼び出し元からは使わない。
    /// ワーカーはキューが空でも起床通知を取りこぼさない待機手順を使う。
    pub(crate) fn run_one(
        &self,
        execute: impl FnOnce(&T) -> Result<(), u64>,
        notify: impl FnOnce(),
    ) -> bool {
        let claim = self.pending.lock().claim();
        let Some(claim) = claim else { return false };
        let receipt = claim.value().receipt.clone();
        let result = execute(&claim.value().value);
        let completion = self.pending.lock().complete(claim, result);
        let retired = match completion {
            Ok(Completion::Retired(retired)) => retired,
            Ok(Completion::Failed { error, claim }) => {
                // ワーカーが最終的な失敗を確認した。ペイロードを破棄する間も受領票を保持し、
                // 成功時と同様に解放後に一度だけ結果を公開する。
                debug_assert_eq!(result, Err(error));
                let acknowledged = self.pending.lock().acknowledge_failure(claim);
                acknowledged
                    .unwrap_or_else(|_| unreachable!("executor owns its claim"))
                    .1
            }
            Err(_) => unreachable!("executor owns its running claim"),
        };
        drop(retired);
        receipt.publish(result);
        notify();
        true
    }
}

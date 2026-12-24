//! 遅延処理の所有権を一定件数まで保持する。同期と実行環境は呼び出し側が用意する。
//! キューのスロットを更新する間は、入出力、起床通知、ペイロードの破棄、メモリ確保を行わない。

use alloc::sync::Arc;
use mnu_abi::status::Error;

struct Value<T>(Option<T>);

/// キューをロックする前に確保する。失敗時は元のペイロードを返す。
pub(crate) struct Prepared<T>(Arc<Value<T>>);

impl<T> Prepared<T> {
    pub(crate) fn value(&self) -> &T {
        self.0 .0.as_ref().unwrap()
    }
    pub(crate) fn new(value: T) -> Result<Self, (Error, T)> {
        let mut storage = match Arc::try_new(Value(None)) {
            Ok(storage) => storage,
            Err(_) => return Err((Error::ResourceUnavailable, value)),
        };
        // 公開前なので他に参照はない。
        Arc::get_mut(&mut storage).unwrap().0 = Some(value);
        Ok(Self(storage))
    }

    /// 所有権を取り戻せるのは未公開または拒否された処理だけ。
    /// 受理した処理に対してキューや実行担当が別の Prepared を渡すことはない。
    pub(crate) fn into_value(self) -> T {
        match Arc::try_unwrap(self.0) {
            Ok(mut storage) => storage.0.take().unwrap(),
            Err(_) => unreachable!("prepared work is not published"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Queued,
    Running,
    Failed(u64),
}

struct Entry<T> {
    work: Prepared<T>,
    sequence: u64,
    phase: Phase,
}

/// キューのロック外で実行するための複製できない所有参照。
/// 明示的に処理を完了させるまで、キューも自身の参照を保持する。
pub(crate) struct Claim<T> {
    slot: usize,
    work: Arc<Value<T>>,
}

impl<T> Claim<T> {
    pub(crate) fn value(&self) -> &T {
        self.work.0.as_ref().unwrap()
    }
}

/// 成功時はロック解放後に両方の所有者を破棄できるよう、呼び出し側に返す。
pub(crate) struct Retired<T> {
    _entry: Entry<T>,
    _claim: Claim<T>,
}

pub(crate) enum Completion<T> {
    Retired(Retired<T>),
    Failed { error: u64, claim: Claim<T> },
}

/// 待機中、実行中、失敗した処理をすべて容量に数える。失敗時に自動で再試行や破棄はしない。
/// 実行担当が処理の取得票を失っても、スロットと使用中の可能性がある資源は解放しない。
pub(crate) struct Queue<T, const N: usize> {
    entries: [Option<Entry<T>>; N],
    next_sequence: u64,
}

impl<T, const N: usize> Queue<T, N> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: [const { None }; N],
            next_sequence: 0,
        }
    }

    pub(crate) fn submit(&mut self, work: Prepared<T>) -> Result<(), (Error, Prepared<T>)> {
        let Some(slot) = self.entries.iter_mut().find(|entry| entry.is_none()) else {
            return Err((Error::ResourceUnavailable, work));
        };
        let Some(next) = self.next_sequence.checked_add(1) else {
            return Err((Error::LimitExceeded, work));
        };
        *slot = Some(Entry {
            work,
            sequence: self.next_sequence,
            phase: Phase::Queued,
        });
        self.next_sequence = next;
        Ok(())
    }

    pub(crate) fn claim(&mut self) -> Option<Claim<T>> {
        let slot = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.as_ref().is_some_and(|e| e.phase == Phase::Queued))
            .min_by_key(|(_, entry)| entry.as_ref().unwrap().sequence)?
            .0;
        let entry = self.entries[slot].as_mut().unwrap();
        entry.phase = Phase::Running;
        Some(Claim {
            slot,
            work: Arc::clone(&entry.work.0),
        })
    }

    fn entry_for(&mut self, claim: &Claim<T>) -> Option<&mut Entry<T>> {
        self.entries
            .get_mut(claim.slot)?
            .as_mut()
            .filter(|entry| Arc::ptr_eq(&entry.work.0, &claim.work))
    }

    pub(crate) fn complete(
        &mut self,
        claim: Claim<T>,
        result: Result<(), u64>,
    ) -> Result<Completion<T>, Claim<T>> {
        let Some(entry) = self.entry_for(&claim) else {
            return Err(claim);
        };
        if entry.phase != Phase::Running {
            return Err(claim);
        }
        if let Err(error) = result {
            entry.phase = Phase::Failed(error);
            return Ok(Completion::Failed { error, claim });
        }
        let entry = self.entries[claim.slot].take().unwrap();
        Ok(Completion::Retired(Retired {
            _entry: entry,
            _claim: claim,
        }))
    }

    /// 実行が止まり、所有者がエラーを明示的に確認した失敗だけを取り除く。
    /// キューのロック外で資源を解放できるよう両方の参照を返す。実行中の処理は取り消せない。
    pub(crate) fn acknowledge_failure(
        &mut self,
        claim: Claim<T>,
    ) -> Result<(u64, Retired<T>), Claim<T>> {
        let Some(entry) = self.entry_for(&claim) else {
            return Err(claim);
        };
        let Phase::Failed(error) = entry.phase else {
            return Err(claim);
        };
        let entry = self.entries[claim.slot].take().unwrap();
        Ok((
            error,
            Retired {
                _entry: entry,
                _claim: claim,
            },
        ))
    }

    /// 失敗した処理に対応する取得票だけが再試行を要求できる。
    /// ユーザーアドレスやプロセス識別情報を取り直したり、資源を再検索したりしない。
    pub(crate) fn retry(&mut self, claim: Claim<T>) -> Result<(), Claim<T>> {
        let Some(next) = self.next_sequence.checked_add(1) else {
            return Err(claim);
        };
        let sequence = self.next_sequence;
        let Some(entry) = self.entry_for(&claim) else {
            return Err(claim);
        };
        if !matches!(entry.phase, Phase::Failed(_)) {
            return Err(claim);
        }
        // キューが所有権を保持するので、取得票を解放しても T は破棄されない。
        entry.sequence = sequence;
        self.next_sequence = next;
        self.entries[claim.slot].as_mut().unwrap().phase = Phase::Queued;
        Ok(())
    }
}

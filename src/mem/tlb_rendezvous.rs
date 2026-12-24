//! 全ユーザー変換の無効化要求と完了をロックなしで管理する。
//! 各 CPU が実際に無効化するまで送信だけでは完了としない。プロセス名や記述子、POSIX の方針には依存しない。

use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct Rendezvous<const CPUS: usize> {
    sequence: AtomicU64,
    requested: [AtomicU64; CPUS],
    completed: [AtomicU64; CPUS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    InvalidCpu,
    Exhausted,
}

/// 発行元の記録と結び付け、別の管理元の応答でページを回収しないようにする。
pub(crate) struct Publication<'a, const CPUS: usize> {
    ledger: &'a Rendezvous<CPUS>,
    generation: u64,
    targets: u64,
}

impl<const CPUS: usize> Rendezvous<CPUS> {
    pub(crate) const fn new() -> Self {
        assert!(CPUS > 0 && CPUS <= 64);
        Self {
            sequence: AtomicU64::new(0),
            requested: [const { AtomicU64::new(0) }; CPUS],
            completed: [const { AtomicU64::new(0) }; CPUS],
        }
    }

    /// ページ表の編集後、旧フレームを保持したまま、古い変換が残りうる全 CPU に発行する。
    /// CPU の稼働状況の取得と新しいアドレス空間への移行はアーキテクチャ側で同期する。
    /// 全ユーザー変換が対象なので、新しい世代の要求に以前の要求をまとめられる。
    pub(crate) fn publish(&self, targets: u64) -> Result<Publication<'_, CPUS>, Error> {
        if CPUS < 64 && targets >> CPUS != 0 {
            return Err(Error::InvalidCpu);
        }
        let generation = if targets == 0 {
            0
        } else {
            // 同時に発行する CPU の編集を順序付ける。古い応答と混同しないよう世代番号を循環させない。
            self.sequence
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    value.checked_add(1)
                })
                .map_err(|_| Error::Exhausted)?
                + 1
        };
        for cpu in (0..CPUS).filter(|cpu| targets & (1u64 << cpu) != 0) {
            self.requested[cpu].fetch_max(generation, Ordering::Release);
        }

        Ok(Publication {
            ledger: self,
            generation,
            targets,
        })
    }

    /// 対象 CPU の実行環境を固定して全変換を無効化する。ロック取得や領域確保は行わず、
    /// 割り込みを禁止してロックを待つ CPU も直接処理できるようにする。
    pub(crate) fn service<E>(
        &self,
        cpu: usize,
        flush: impl FnOnce() -> Result<(), E>,
    ) -> Result<bool, ServiceError<E>> {
        let requested = self.requested.get(cpu).ok_or(ServiceError::InvalidCpu)?;
        let generation = requested.load(Ordering::Acquire);
        if self.completed[cpu].load(Ordering::Acquire) >= generation {
            return Ok(false);
        }
        flush().map_err(ServiceError::Flush)?;
        // 無効化中に新たな要求が届いた場合は再度処理する。遅れた応答や再入で完了世代を戻さない。
        self.completed[cpu].fetch_max(generation, Ordering::Release);
        Ok(true)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ServiceError<E> {
    InvalidCpu,
    Flush(E),
}

impl<const CPUS: usize> Publication<'_, CPUS> {
    /// 発行後に対象の全 CPU が無効化を終えたときだけ真を返す。それまでは旧フレームを保持する。
    pub(crate) fn complete(&self) -> bool {
        (0..CPUS).all(|cpu| {
            self.targets & (1u64 << cpu) == 0
                || self.ledger.completed[cpu].load(Ordering::Acquire) >= self.generation
        })
    }
}

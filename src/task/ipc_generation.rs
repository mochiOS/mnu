//! スレッドのイメージごとに割り当て、再利用しない IPC 識別子。
//! 予約は失敗し得るので、イメージの置換では元の状態を破棄する前に予約する。

use core::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(1);

/// 予約した世代を設定するときに一度だけ消費する。
pub(crate) struct Reserved(u64);
impl Reserved {
    pub(crate) fn into_raw(self) -> u64 {
        self.0
    }
}

pub(crate) fn reserve() -> Option<Reserved> {
    NEXT.fetch_update(Ordering::AcqRel, Ordering::Acquire, |next| {
        next.checked_add(1)
    })
    .ok()
    .map(Reserved)
}

/// 識別子が尽きた場合も IPC 資源を持たないスレッドは存在できる。
/// 識別子は再利用せず、エンドポイントを解決できないゼロを使う。
pub(super) fn initial() -> u64 {
    reserve().map_or(0, Reserved::into_raw)
}

//! 外部への書き戻し前に共有元の対象範囲を保持する。
//! 解除、置換、終了後にユーザーの仮想アドレスを解釈し直す必要はない。
use alloc::vec::Vec;

pub(crate) struct Batch<T> {
    work: Vec<((T, u64), u64)>,
}

impl<T> Batch<T> {
    pub(crate) fn new(work: Vec<((T, u64), u64)>) -> Self {
        Self { work }
    }

    /// 失敗しても一括処理の全対象を保持する。実行の予約は所有者に任せ、ここでは保証しない。
    pub(crate) fn execute(
        &self,
        mut flush: impl FnMut(&T, u64, u64) -> Result<(), u64>,
    ) -> Result<(), u64> {
        for ((target, offset), length) in &self.work {
            flush(target, *offset, *length)?;
        }
        Ok(())
    }
}

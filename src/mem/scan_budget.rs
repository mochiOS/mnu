//! 共有ロックで割り込みを禁止している間の走査量を制限する。
//! 予約した領域の大きさにかかわらず、実際に調べたエントリーや区間を数える。
pub(crate) struct Budget(usize);

impl Budget {
    pub(crate) const fn new() -> Self {
        Self(16_384)
    }

    pub(crate) fn take(&mut self, amount: usize) -> bool {
        match self.0.checked_sub(amount) {
            Some(remaining) => {
                self.0 = remaining;
                true
            }
            None => {
                self.0 = 0;
                false
            }
        }
    }
}

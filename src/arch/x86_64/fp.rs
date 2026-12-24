//! x86 アップコール復帰用に保持する x87/SSE 状態。
use super::context::FxSaveArea;
use super::exception::UserUpcallContext;

#[derive(Clone, Copy)]
pub(crate) struct State {
    inner: FxSaveArea,
}

impl State {
    pub(crate) const fn initial() -> Self {
        Self {
            inner: FxSaveArea::initial(),
        }
    }

    pub(crate) fn capture(&mut self, _context: &UserUpcallContext) {
        // Thread 作成時に領域を初期化する。ここで使用中の SSE レジスタを消去せず従来の保存時点を保つ。
        self.inner.save_current();
    }

    pub(crate) fn snapshot_bytes(&self) -> [u8; 512] {
        self.inner.snapshot_bytes()
    }

    pub(crate) fn with_user_context(
        &self,
        _context: &UserUpcallContext,
        bytes: [u8; 512],
    ) -> Option<Self> {
        // カーネルで取得した MXCSR マスクと予約バイトの除外を維持する。
        Some(Self {
            inner: self.inner.with_user_bytes(bytes)?,
        })
    }

    pub(crate) fn restore_context(&self, context: UserUpcallContext) -> UserUpcallContext {
        self.inner.restore_current();
        context
    }
}

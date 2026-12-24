//! 物理ルートの寿命だけを保証する。ページ表へのアクセスや編集には別途排他制御が必要。
//! 保持の開始にはマッピングの所有ロックが必要で、解除、権限変更、アドレス空間の公開をまたいで
//! エントリーへの生ポインターを保持してはならない。
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::interrupt::spinlock::SpinLock;

static ROOTS: SpinLock<Vec<(u64, Weak<State>)>> = SpinLock::new(Vec::new());

pub(crate) struct State {
    table: u64,
    retired: AtomicBool,
}

impl Drop for State {
    fn drop(&mut self) {
        if !self.retired.load(Ordering::Acquire) {
            return;
        }
        if let Err(error) = super::paging::destroy_user_page_table_unpinned(self.table) {
            crate::warn!("Failed to release retired VM root: {:?}", error);
        }
    }
}

#[derive(Clone)]
pub(crate) struct Pin {
    _state: Arc<State>,
}

/// 取得中にテーブルが回収されないことは呼び出し元が保証する。確保失敗時に所有権は移らない。
pub(crate) fn pin_with(
    table: u64,
    allocate: impl FnOnce(State) -> Result<Arc<State>, ()>,
) -> Result<Pin, ()> {
    if table == 0 || table & 4095 != 0 {
        return Err(());
    }
    let mut roots = ROOTS.lock();
    roots.retain(|(_, root)| root.strong_count() != 0);
    if let Some(state) = roots
        .iter()
        .find(|(key, _)| *key == table)
        .and_then(|(_, root)| root.upgrade())
    {
        // 取得を拒否した場合も最後の参照になりうる。物理テーブルの解放は登録表のロック外で行う。
        drop(roots);
        return if state.retired.load(Ordering::Acquire) {
            Err(())
        } else {
            Ok(Pin { _state: state })
        };
    }
    roots.try_reserve(1).map_err(|_| ())?;
    let state = allocate(State {
        table,
        retired: AtomicBool::new(false),
    })?;
    roots.push((table, Arc::downgrade(&state)));
    Ok(Pin { _state: state })
}

/// 保持中の参照があれば最後の参照に破棄を任せ、未登録なら呼び出し元が破棄する。
/// 最後の解放では後処理が走るため、登録表のロック外で参照を手放す。
pub(crate) fn retire(table: u64) -> bool {
    let state = {
        let roots = ROOTS.lock();
        let Some(state) = roots
            .iter()
            .find(|(key, _)| *key == table)
            .and_then(|(_, root)| root.upgrade())
        else {
            return false;
        };
        state.retired.store(true, Ordering::Release);
        state
    };
    drop(state);
    true
}

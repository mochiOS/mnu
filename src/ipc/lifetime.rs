//! メッセージやプロバイダーのポリシーから独立したエンドポイント失効の購読。
//! 同期 IPC でメモリを確保せずに済むよう、スレッドごとに固定の一行を使う。
//! 失効と購読は同じ登録表のロックを使う。失効処理を呼ぶ前にスレッドキューの変更を公開し、
//! キューのロックを解放しておく。

use super::IpcEndpoint;
use crate::interrupt::spinlock::SpinLock;
use crate::task::{ThreadId, ThreadQueue};
use mnu_abi::status::Error;

const LIMIT: usize = mnu_abi::HANDLE_WAIT_MANY_MAX_ITEMS;

#[derive(Clone, Copy)]
struct Entry {
    endpoint: IpcEndpoint,
    references: u16,
}

struct Row {
    owner: Option<ThreadId>,
    entries: [Option<Entry>; LIMIT],
}

impl Row {
    const fn new() -> Self {
        Self {
            owner: None,
            entries: [None; LIMIT],
        }
    }

    fn retire(&mut self, endpoint: IpcEndpoint) -> Option<ThreadId> {
        let mut wake = None;
        for entry in &mut self.entries {
            if entry.is_some_and(|entry| entry.endpoint == endpoint) {
                *entry = None;
                wake = self.owner;
            }
        }
        wake
    }
}

static WATCHERS: SpinLock<[Row; ThreadQueue::MAX_THREADS]> =
    SpinLock::new([const { Row::new() }; ThreadQueue::MAX_THREADS]);

#[must_use]
pub(crate) struct Observation {
    waiter: ThreadId,
    slot: usize,
    endpoint: IpcEndpoint,
}

impl Drop for Observation {
    fn drop(&mut self) {
        let mut watchers = WATCHERS.lock();
        let row = &mut watchers[self.slot];
        if row.owner != Some(self.waiter) {
            return;
        }
        if let Some(slot) = row
            .entries
            .iter_mut()
            .find(|entry| entry.is_some_and(|entry| entry.endpoint == self.endpoint))
        {
            let entry = slot.as_mut().unwrap();
            entry.references -= 1;
            if entry.references == 0 {
                *slot = None;
            }
        }
    }
}

pub(crate) fn observe(endpoint: IpcEndpoint, waiter: ThreadId) -> Result<Observation, u64> {
    let slot = crate::task::thread_slot_index_by_u64(waiter.as_u64())
        .ok_or_else(|| Error::NotReady.into_raw())?;
    let mut watchers = WATCHERS.lock();
    // 購読のロック中に検証する。検証後の失効処理には新しい登録が見え、
    // すでに失効済みならこの検証が失敗する。
    if !super::endpoint_is_valid(endpoint) {
        return Err(Error::NotFound.into_raw());
    }
    let row = watchers
        .get_mut(slot)
        .ok_or_else(|| Error::NotReady.into_raw())?;
    if row.owner != Some(waiter) {
        *row = Row::new();
        row.owner = Some(waiter);
    }
    if let Some(entry) = row
        .entries
        .iter_mut()
        .flatten()
        .find(|entry| entry.endpoint == endpoint)
    {
        entry.references = entry
            .references
            .checked_add(1)
            .ok_or_else(|| Error::ResourceUnavailable.into_raw())?;
    } else {
        let entry = row
            .entries
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or_else(|| Error::ResourceUnavailable.into_raw())?;
        *entry = Some(Entry {
            endpoint,
            references: 1,
        });
    }
    Ok(Observation {
        waiter,
        slot,
        endpoint,
    })
}

pub(crate) fn retire(endpoint: IpcEndpoint) {
    let mut wake = [None; ThreadQueue::MAX_THREADS];
    let mut watchers = WATCHERS.lock();
    for (index, row) in watchers.iter_mut().enumerate() {
        wake[index] = row.retire(endpoint);
    }
    drop(watchers);

    // 購読の登録表を保持したままスレッドキューをロックしない。
    for waiter in wake.into_iter().flatten() {
        // 休眠直前の監視スレッドはまだ Running の場合がある。
        // 休眠への遷移時に失効を見落とさないよう通知を保持する。
        crate::task::wake_registered_waiter(waiter);
    }
}

/// 待機中のカーネルスタックはローカル変数のデストラクタを実行せずに破棄され得る。
pub(crate) fn remove_waiter(waiter: ThreadId) {
    let mut watchers = WATCHERS.lock();
    for row in watchers.iter_mut() {
        if row.owner == Some(waiter) {
            *row = Row::new();
        }
    }
}

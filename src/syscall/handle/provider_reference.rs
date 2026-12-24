//! プロバイダ所有者の寿命を観測する。クライアントの識別情報、FD、
//! 資源ポリシー、参照グラフは解釈しない。
use alloc::sync::Arc;
use mnu_abi::status::Error;

pub fn count(object_id: u64) -> u64 {
    if object_id > i64::MAX as u64 {
        return Error::InvalidArgument.into_raw();
    }
    let current = match crate::task::current_thread_id()
        .and_then(|thread| crate::ipc::endpoint_for_thread(thread.as_u64()))
    {
        Some(endpoint) => endpoint,
        None => return Error::NotReady.into_raw(),
    };
    let Some(provider) = crate::task::handle_table::provider_object(
        current.thread_id,
        current.slot,
        current.generation,
        object_id,
    ) else {
        return Error::InvalidArgument.into_raw();
    };
    // レジストリは弱参照を保持する。provider_object が取得した観測用の強参照 1 件を差し引く。
    (Arc::strong_count(&provider) - 1) as u64
}

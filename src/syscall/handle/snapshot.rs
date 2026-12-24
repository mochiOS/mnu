//! 呼び出し元のメタデータだけを観測する。オブジェクトの取得や継承の判断は行わない。
use alloc::vec::Vec;
use mnu_abi::status::Error;

pub fn table_read(output: u64, capacity: u64) -> u64 {
    if capacity > crate::task::handle_table::PROCESS_MAX_OBJECT_HANDLES as u64
        || (capacity == 0 && output != 0)
    {
        return Error::InvalidArgument.into_raw();
    }
    if capacity != 0 && output == 0 {
        return Error::InvalidAddress.into_raw();
    }
    let owner = match crate::syscall::security::current_process_id() {
        Some(owner) => owner,
        None => return Error::NotReady.into_raw(),
    };
    // 全レコードが収まる上限分を表のロック前に確保する。件数だけの照会では確保しない。
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(capacity as usize * 16).is_err() {
        return Error::ResourceUnavailable.into_raw();
    }
    let count = match crate::task::with_process(owner, |process| {
        let records = process.object_handles().describe();
        let count = records.len() as u64;
        if capacity == 0 {
            return Ok(count);
        }
        if capacity < count {
            return Err(Error::LimitExceeded);
        }
        for record in records {
            bytes.extend_from_slice(&record.handle.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&record.rights.to_le_bytes());
        }
        Ok(count)
    }) {
        Some(Ok(count)) => count,
        Some(Err(error)) => return error.into_raw(),
        None => return Error::NotReady.into_raw(),
    };
    // コピー時にフォルトやページャ呼び出しが起こり得るため、プロセス表のロックを解放しておく。
    // このスナップショットは参照も予約も保持しない。
    if capacity != 0 {
        if let Err(error) = crate::syscall::copy_to_user_native(output, &bytes) {
            return error.into_raw();
        }
    }
    count
}

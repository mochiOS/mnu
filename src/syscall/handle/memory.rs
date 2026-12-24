//! RAM オブジェクトのハンドル操作。
use super::*;

/// 読み取り範囲の検証をまとめつつ、プロセスロックの保持時間を制限する。
/// 常駐ページごとにコピーし、途中で裏付けの確保に失敗しても完了分を返す。
pub(super) fn try_write_pages(
    memory: &crate::mem::shared_memory::SharedMemory,
    offset: u64,
    address: u64,
    remaining: usize,
) -> Result<usize, (usize, mnu_abi::status::Error)> {
    use crate::mem::vm_object::PAGE_BYTES;
    const MAX_PAGES: usize = 16;

    let Some(table) = crate::syscall::current_user_page_table() else {
        return Ok(0);
    };
    fn copy_pages(
        memory: &crate::mem::shared_memory::SharedMemory,
        table: u64,
        offset: u64,
        address: u64,
        bytes: usize,
    ) -> Result<usize, (usize, mnu_abi::status::Error)> {
        let mut copied = 0;
        while copied < bytes {
            // ファイル範囲はシステムコール側で、コピー元全体の読み取り権限は上で検証済み。
            let delta = copied as u64;
            match memory.try_write_resident_page(offset + delta, table, address + delta) {
                Ok(true) => copied += PAGE_BYTES,
                Ok(false) => break,
                Err(error) => return Err((copied, error)),
            }
        }
        Ok(copied)
    }

    let attempt = |bytes: usize| {
        crate::syscall::with_readable_root(table, address, bytes as u64, || {
            Ok(copy_pages(memory, table, offset, address, bytes))
        })
    };
    let bytes = (remaining / PAGE_BYTES).min(MAX_PAGES) * PAGE_BYTES;
    match attempt(bytes) {
        Ok(result) => result,
        // このページを読み取れても、後続のマッピングが拒否される場合がある。
        Err(_) if bytes > PAGE_BYTES => attempt(PAGE_BYTES).unwrap_or(Ok(0)),
        Err(_) => Ok(0),
    }
}

/// 呼び出し元自身が所有する裏付けを作成する。
/// ハンドル複製と IPC 添付時には既存の処理で権限の拡大を防ぐ。
pub fn memory_object_create(length: u64, options: u64) -> u64 {
    use mnu_abi::status::Error;
    if options & !mnu_abi::MEMORY_OBJECT_RESIZABLE != 0 {
        return Error::InvalidArgument.into_raw();
    }
    let process_id = match crate::syscall::security::current_process_id() {
        Some(process) => process,
        None => return Error::NotReady.into_raw(),
    };
    let result = crate::task::with_process_mut(process_id, |process| {
        let maximum_pages = process.resource_limits().max_memory_object_pages as u64;
        let resizable = options & mnu_abi::MEMORY_OBJECT_RESIZABLE != 0;
        let backing = if resizable {
            crate::mem::shared_memory::SharedMemory::new_resizable(length, maximum_pages)
        } else {
            crate::mem::shared_memory::SharedMemory::new(length, maximum_pages)
        };
        let memory = Arc::try_new(backing?).map_err(|_| Error::ResourceUnavailable)?;
        let object = KernelObject::VmObject(
            Arc::try_new(crate::mem::vm_object::VmObject::shared_memory(memory))
                .map_err(|_| Error::ResourceUnavailable)?,
        );
        let mut rights = HandleRights::READ
            .union(HandleRights::WRITE)
            .union(HandleRights::MAP)
            .union(HandleRights::DUPLICATE)
            .union(HandleRights::TRANSFER);
        if resizable {
            rights = rights.union(HandleRights::CONTROL);
        }
        process
            .object_handles_mut()
            .insert(ObjectHandleEntry::new(object, rights))
            .map(|handle| handle.raw() as u64)
            .ok_or(Error::ResourceUnavailable)
    })
    .unwrap_or(Err(Error::NotReady));
    result.unwrap_or_else(Error::into_raw)
}

pub fn memory_object_length(raw: u64) -> u64 {
    use mnu_abi::status::Error;
    // 読み取り権限だけで範囲を確認できる。裏付けを調べる前にオブジェクトと権限を一緒に保持する。
    let (object, rights) = match object_with_rights_native(raw, HandleRights::empty()) {
        Ok(reference) => reference,
        Err(error) => return error.into_raw(),
    };
    if !rights.contains(HandleRights::READ) && !rights.contains(HandleRights::MAP) {
        return Error::AccessDenied.into_raw();
    }
    match object {
        KernelObject::VmObject(object) => object
            .memory_length()
            .unwrap_or_else(|| Error::InvalidArgument.into_raw()),
        _ => Error::InvalidArgument.into_raw(),
    }
}

pub fn memory_object_resize(raw: u64, length: u64) -> u64 {
    use mnu_abi::status::Error;
    // マッピングをロックする前に資源を特定し保持する。
    // 他プロセスの PID/FD は使わず、全体のサイズ変更中に呼び出し元の表をロックしない。
    match object_native(raw, HandleRights::CONTROL) {
        Ok(KernelObject::VmObject(object)) => object
            .resize_memory(length)
            .err()
            .map(Error::into_raw)
            .unwrap_or(SUCCESS),
        Ok(_) => Error::InvalidArgument.into_raw(),
        Err(error) => error.into_raw(),
    }
}

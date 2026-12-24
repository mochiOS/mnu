//! 仮想メモリの範囲検査と保護設定。

use super::types::SUCCESS;
use mnu_abi::status::Error;

#[path = "memory_observation.rs"]
mod memory_observation;
pub use memory_observation::{discard, residency};

#[inline]
fn current_pid() -> Option<crate::task::ids::ProcessId> {
    crate::task::current_thread_id()
        .and_then(|tid| crate::task::with_thread(tid, |t| t.process_id()))
}

#[inline(never)]
pub(super) fn memory_protection_error(error: crate::Kernel) -> Error {
    error.into()
}

#[inline(never)]
fn memory_range_is_mapped(
    process: &crate::task::Process,
    table_phys: u64,
    start: u64,
    end: u64,
) -> bool {
    crate::task::memory_range::covers_pages(
        start,
        end,
        |page| {
            process
                .find_memory_region(page)
                .and_then(|region| region.end())
        },
        |page| crate::mem::paging::has_user_page_entry_in_table(table_phys, page),
    )
}

/// 呼び出し元の予約済み領域と常駐ページだけを検査し、ページの読み込みは行わない。
pub fn check_range(address: u64, length: u64) -> u64 {
    if length == 0 {
        return SUCCESS;
    }
    if !super::is_canonical_user_range(address, length) {
        return Error::InvalidAddress.into_raw();
    }
    let start = address & !4095;
    // 最終バイトのアドレスは上の範囲検査で確認済み。
    let end = ((address + length - 1) & !4095) + 4096;
    let Some(pid) = current_pid() else {
        return Error::NotReady.into_raw();
    };

    match crate::task::with_process(pid, |process| {
        let table = process.page_table().ok_or(Error::NotReady)?;
        memory_range_is_mapped(process, table, start, end)
            .then_some(())
            .ok_or(Error::InvalidAddress)
    }) {
        Some(Ok(())) => SUCCESS,
        Some(Err(error)) => error.into_raw(),
        None => Error::NotReady.into_raw(),
    }
}

#[inline(never)]
fn prepare_memory_pages<'owner>(
    process: &crate::task::Process,
    edit: &mut crate::mem::paging::TableEdit<'owner>,
    start: u64,
    end: u64,
    present: bool,
    writable: bool,
    executable: bool,
) -> Result<alloc::vec::Vec<crate::mem::paging::PreparedProtection<'owner>>, Error> {
    let table_phys = edit.table();
    let mut prepared = alloc::vec::Vec::new();
    let mut cursor = start;

    // プロセス表のロックでルートを保持する。未使用の階層を飛ばし、非表示の確保済みページも扱う。
    while let Some(page) = next_page(table_phys, cursor, end)? {
        let page_writable = writable && !needs_write_fault(process, page);
        let change = edit
            .prepare_protection(page, present, page_writable, executable)
            .map_err(memory_protection_error)?;
        append_change(&mut prepared, change)?;
        cursor = page + 4096;
    }

    Ok(prepared)
}

fn next_page(table: u64, cursor: u64, end: u64) -> Result<Option<u64>, Error> {
    if cursor >= end {
        return Ok(None);
    }

    unsafe { crate::mem::paging::next_user_page_entry(table, cursor, end) }
        .map_err(memory_protection_error)
}

fn needs_write_fault(process: &crate::task::Process, page: u64) -> bool {
    let Some(region) = process.find_memory_region(page) else {
        return false;
    };

    // 未変更の共有ページでは、最初の書き込みを例外処理で記録する。
    let index = (page - region.start()) / 4096;
    region.is_shared()
        && region.backing().file_object().is_some()
        && !region.dirty_pages().contains(&index)
}

fn append_change<T>(changes: &mut alloc::vec::Vec<T>, change: Option<T>) -> Result<(), Error> {
    let Some(change) = change else {
        return Ok(());
    };

    changes
        .try_reserve(1)
        .map_err(|_| Error::ResourceUnavailable)?;
    changes.push(change);
    Ok(())
}

fn prepare_mapping_access(
    process: &crate::task::Process,
    start: u64,
    end: u64,
    access: u64,
) -> Result<alloc::vec::Vec<(usize, crate::task::process::PreparedAccess)>, Error> {
    let mut prepared = alloc::vec::Vec::new();

    for (index, region) in process.memory_regions().iter().enumerate() {
        let low = start.max(region.start());
        let high = end.min(region.end().ok_or(Error::BackingFailure)?);
        let change = (low < high)
            .then(|| region.prepare_access(low, high - low, access))
            .transpose()?;
        append_change(&mut prepared, change.map(|edit| (index, edit)))?;
    }

    Ok(prepared)
}

/// 既存のユーザーマッピングの権限を変更する。POSIX のフラグとエラーは互換層で変換する。
pub fn protect(addr: u64, len: u64, access: u64) -> u64 {
    const USER_SPACE_END: u64 = 0x0000_7FFF_FFFF_FFFF;

    if len == 0 {
        return SUCCESS;
    }
    if (access & !mnu_abi::MEMORY_ACCESS_ALL) != 0 {
        return Error::InvalidArgument.into_raw();
    }
    if addr == 0 || addr > USER_SPACE_END {
        return Error::InvalidAddress.into_raw();
    }

    let end_inclusive = match addr.checked_add(len.saturating_sub(1)) {
        Some(v) if v <= USER_SPACE_END => v,
        _ => return Error::InvalidAddress.into_raw(),
    };
    let start = addr & !0xfffu64;
    let length = match (end_inclusive & !0xfffu64)
        .checked_add(4096)
        .and_then(|end| end.checked_sub(start))
    {
        Some(v) if v != 0 => v,
        _ => return Error::InvalidArgument.into_raw(),
    };

    let present = access != 0;
    let writable = (access & mnu_abi::MEMORY_ACCESS_WRITE) != 0;
    let executable = (access & mnu_abi::MEMORY_ACCESS_EXECUTE) != 0;
    if present && writable && executable {
        return Error::InvalidArgument.into_raw();
    }

    let pid = match current_pid() {
        Some(p) => p,
        None => return Error::NotReady.into_raw(),
    };
    let end = start + length;
    let result: Option<Result<(), Error>> = crate::task::process::with_process_vm(pid, |process, edit| {
        validate_access(process, start, end, access)?;

        // 検査とメモリ確保をすべて終えてからページテーブルに触れる。
        let prepared = prepare_mapping_access(process, start, end, access)?;
        let pages = prepare_memory_pages(process, edit, start, end, present, writable, executable)?;
        apply_pages(pages)?;

        publish_access(process, prepared);
        Ok(())
    });

    match result {
        Some(Ok(())) => SUCCESS,
        Some(Err(error)) => error.into_raw(),
        None => Error::NotReady.into_raw(),
    }
}

fn validate_access(
    process: &crate::task::Process,
    start: u64,
    end: u64,
    access: u64,
) -> Result<(), Error> {
    let table = process.page_table().ok_or(Error::NotReady)?;
    if !memory_range_is_mapped(process, table, start, end) {
        return Err(Error::InvalidAddress);
    }

    // 元のハンドルを閉じたり権限を縮小して移譲したりしても、作成時の上限を守る。
    for region in process.memory_regions() {
        let region_end = region.end().ok_or(Error::BackingFailure)?;
        let overlaps = start < region_end && end > region.start();
        check_region_access(region, overlaps, access)?;
    }

    crate::mem::mapping_admission::check_native(process.memory_regions(), start, end)
}

fn check_region_access(
    region: &crate::task::MemoryRegion,
    overlaps: bool,
    access: u64,
) -> Result<(), Error> {
    if overlaps && !region.permits_access(access) {
        return Err(Error::AccessDenied);
    }

    Ok(())
}

fn apply_pages(
    mut pages: alloc::vec::Vec<crate::mem::paging::PreparedProtection<'_>>,
) -> Result<(), Error> {
    for page in &mut pages {
        page.apply();
    }

    if crate::mem::tlb_shootdown::invalidate_all().is_err() {
        restore_pages(&mut pages);
        return Err(Error::BackingFailure);
    }

    for page in pages {
        page.commit();
    }

    Ok(())
}

fn restore_pages(pages: &mut [crate::mem::paging::PreparedProtection<'_>]) {
    for page in pages {
        page.restore();
    }

    // フレームの所有権は移していない。応答が届かない間も参照先は解放されない。
    if crate::mem::tlb_shootdown::invalidate_all().is_err() {
        crate::audit::log(
            crate::audit::AuditEventKind::Quarantine,
            "VM permission rollback awaits remote TLB acknowledgement",
        );
    }
}

fn publish_access(
    process: &mut crate::task::Process,
    prepared: alloc::vec::Vec<(usize, crate::task::process::PreparedAccess)>,
) {
    for (index, edit) in prepared {
        process.memory_regions_mut()[index].publish_access(edit);
    }
}

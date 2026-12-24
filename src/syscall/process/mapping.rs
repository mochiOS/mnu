//! ユーザー空間のマッピング要求を検査し、配置先とアクセス権を確定する。

use super::{
    USER_SPACE_END, current_thread_id, flush_removed, is_user_range, page_align_up,
    randomized_mapping_base,
};
use crate::mem::{mapping_usage, scan_budget::Budget, vm_object::VmObject};
use crate::task::{MemoryRegion, Process};
use alloc::sync::Arc;
use alloc::vec::Vec;
use mnu_abi::status::Error;

/// ハンドルがゼロなら匿名領域を、それ以外はプロセス内のオブジェクトを割り当てる。
pub fn memory_map(
    addr: u64,
    length: u64,
    access: u64,
    options: u64,
    backing_handle: u64,
    backing_offset: u64,
) -> u64 {
    memory_map_impl(
        addr,
        length,
        access,
        options,
        backing_handle,
        backing_offset,
        None,
    )
}

pub fn memory_map_bounded(request: u64, request_len: u64) -> u64 {
    if request_len != mnu_abi::memory_map::REQUEST_LEN as u64 {
        return Error::InvalidArgument.into_raw();
    }
    let mut bytes = [0; mnu_abi::memory_map::REQUEST_LEN];

    // 要求の読み取り自体がページ例外を起こしうるため、プロセス表をロックする前にコピーする。
    if let Err(error) = crate::syscall::copy_from_user_native(request, &mut bytes) {
        return error.into_raw();
    }
    let Some(request) = mnu_abi::memory_map::Request::decode(&bytes) else {
        return Error::InvalidArgument.into_raw();
    };

    memory_map_impl(
        request.address,
        request.length,
        request.access,
        request.options,
        request.backing_handle,
        request.backing_offset,
        Some(request.byte_ceiling),
    )
}

fn memory_map_impl(
    addr: u64,
    length: u64,
    access: u64,
    options: u64,
    backing_handle: u64,
    backing_offset: u64,
    byte_ceiling: Option<u64>,
) -> u64 {
    if length == 0 {
        return Error::InvalidArgument.into_raw();
    }
    if access & !mnu_abi::MEMORY_ACCESS_ALL != 0
        || options & !mnu_abi::MEMORY_MAP_OPTIONS_ALL != 0
        || access & (mnu_abi::MEMORY_ACCESS_WRITE | mnu_abi::MEMORY_ACCESS_EXECUTE)
            == mnu_abi::MEMORY_ACCESS_WRITE | mnu_abi::MEMORY_ACCESS_EXECUTE
    {
        return Error::InvalidArgument.into_raw();
    }

    let exact = options & mnu_abi::MEMORY_MAP_EXACT != 0;
    let replace = options & mnu_abi::MEMORY_MAP_REPLACE != 0;
    let shared = options & mnu_abi::MEMORY_MAP_SHARED != 0;
    if replace && !exact {
        return Error::InvalidArgument.into_raw();
    }
    if exact && (addr == 0 || addr & 4095 != 0) {
        return Error::InvalidArgument.into_raw();
    }

    let anonymous = backing_handle == 0;
    if (anonymous && backing_offset != 0) || (!anonymous && backing_offset & 4095 != 0) {
        return Error::InvalidArgument.into_raw();
    }

    let current_tid = match current_thread_id() {
        Some(tid) => tid,
        None => return Error::NotReady.into_raw(),
    };
    let pid = match crate::task::with_thread(current_tid, |t| t.process_id()) {
        Some(pid) => pid,
        None => return Error::NotReady.into_raw(),
    };

    // ページ境界に切り上げ（オーバーフロー安全）
    let size = match page_align_up(length) {
        Some(v) if v > 0 => v,
        _ => return Error::LimitExceeded.into_raw(),
    };
    if !anonymous && backing_offset.checked_add(size).is_none() {
        return Error::LimitExceeded.into_raw();
    }

    let backing = match resolve_backing(backing_handle, backing_offset, access, shared) {
        Ok(backing) => backing,
        Err(error) => return error,
    };

    // 配置候補の選択から登録まで同じロックを保持し、使用量の検査と登録の間の変更を防ぐ。
    let result = crate::task::with_process_mut(pid, |process| {
        let placement_base = placement_base(process, pid);
        if addr != 0 && addr > USER_SPACE_END {
            return Err(Error::InvalidAddress.into_raw());
        }

        let table = process.page_table().ok_or(Error::NotReady.into_raw())?;
        let mut scan = Budget::new();
        check_usage(process, table, size, byte_ceiling, replace, &mut scan)?;

        let map_start = choose_address(addr, size, exact, replace, placement_base, |candidate| {
            conflict_end(process, table, candidate, size, &mut scan)
        })?;
        check_destination(table, map_start, size)?;

        let region = prepare_region(map_start, size, access, options, backing)?;
        let removed = publish_region(process, region, replace, byte_ceiling)?;
        advance_cursor(process, map_start, size, exact)?;

        Ok((map_start, removed))
    });

    let (address, removed) = match result {
        Some(Ok(mapping)) => mapping,
        Some(Err(error)) => return error,
        None => return Error::NotReady.into_raw(),
    };

    // 置換前の領域が保持するオブジェクトとオフセットで書き戻す。
    flush_removed(removed).map_or_else(|error| error, |()| address)
}

struct Backing {
    object: Arc<VmObject>,
    offset: u64,
    max_access: u64,
}

fn resolve_backing(
    backing_handle: u64,
    offset: u64,
    access: u64,
    shared: bool,
) -> Result<Option<Backing>, u64> {
    if backing_handle == 0 {
        return Ok(None);
    }

    let mut rights = crate::task::HandleRights::MAP.union(crate::task::HandleRights::READ);
    if shared && access & mnu_abi::MEMORY_ACCESS_WRITE != 0 {
        rights = rights.union(crate::task::HandleRights::WRITE);
    }

    let (object, granted_rights) =
        crate::syscall::handle::object_with_rights_native(backing_handle, rights)
            .map_err(Error::into_raw)?;
    let mut max_access = mnu_abi::MEMORY_ACCESS_ALL;
    if shared && !granted_rights.contains(crate::task::HandleRights::WRITE) {
        max_access &= !mnu_abi::MEMORY_ACCESS_WRITE;
    }

    let object = match object {
        crate::task::KernelObject::Provider(provider) => {
            let identity = crate::ipc::provider::memory_object(&provider)
                .map_err(crate::result::OperationError::into_raw)?;
            let identity =
                core::num::NonZeroU64::new(identity).ok_or(Error::InvalidArgument.into_raw())?;
            let object = VmObject::provider(provider, identity.get())?;
            Arc::try_new(object).map_err(|_| Error::ResourceUnavailable.into_raw())?
        }
        crate::task::KernelObject::VmObject(object) => {
            object
                .memory_identity()
                .ok_or(Error::InvalidArgument.into_raw())?;
            max_access &= !mnu_abi::MEMORY_ACCESS_EXECUTE;
            check_access(access, max_access)?;
            object
        }
        _ => return Err(Error::InvalidArgument.into_raw()),
    };

    Ok(Some(Backing {
        object,
        offset,
        max_access,
    }))
}

fn check_access(access: u64, max_access: u64) -> Result<(), u64> {
    if access & !max_access != 0 {
        return Err(Error::AccessDenied.into_raw());
    }

    Ok(())
}

fn placement_base(process: &Process, pid: crate::task::ProcessId) -> u64 {
    let cursor = process.mapping_cursor();
    if cursor != 0 {
        return cursor;
    }

    let exec = crate::config::kernel().exec;
    randomized_mapping_base(
        pid,
        exec.memory_map_base_min,
        exec.memory_map_aslr_max_pages,
    )
}

fn check_usage(
    process: &Process,
    table: u64,
    size: u64,
    ceiling: Option<u64>,
    replace: bool,
    scan: &mut Budget,
) -> Result<(), u64> {
    // 置換時の上限は、取り除く領域を含めて置換処理側で検査する。
    let Some(ceiling) = ceiling.filter(|&value| value != u64::MAX && !replace) else {
        return Ok(());
    };

    let used = mapping_usage::bytes_bounded(
        process
            .memory_regions()
            .iter()
            .map(|region| (region.start(), region.end().unwrap_or(u64::MAX)))
            .chain(
                process
                    .mmio_mappings()
                    .iter()
                    .map(|mapping| (mapping.virt_start(), mapping.end().unwrap_or(u64::MAX))),
            )
            .chain(
                process
                    .dma_buffers()
                    .iter()
                    .map(|buffer| (buffer.virt_start(), buffer.end().unwrap_or(u64::MAX))),
            ),
        scan,
        |start, end, budget| unsafe {
            crate::mem::paging::next_user_page_entry_bounded(table, start, end, budget)
        },
    )
    .map_err(|error| match error {
        mapping_usage::Error::WorkLimit => Error::ResourceUnavailable.into_raw(),
        _ => Error::BackingFailure.into_raw(),
    })?;
    if !mapping_usage::permits(used, size, ceiling) {
        return Err(Error::ResourceUnavailable.into_raw());
    }

    Ok(())
}

fn conflict_end(
    process: &Process,
    table: u64,
    candidate: u64,
    size: u64,
    scan: &mut Budget,
) -> Result<Option<u64>, u64> {
    if !scan.take(1) {
        return Err(Error::ResourceUnavailable.into_raw());
    }
    let end = candidate
        .checked_add(size)
        .ok_or(Error::InvalidAddress.into_raw())?;
    let ranges = process
        .memory_regions()
        .iter()
        .map(|region| (region.start(), region.end()))
        .chain(
            process
                .mmio_mappings()
                .iter()
                .map(|mapping| (mapping.virt_start(), mapping.end())),
        )
        .chain(
            process
                .dma_buffers()
                .iter()
                .map(|buffer| (buffer.virt_start(), buffer.end())),
        )
        .chain(core::iter::once((
            process.stack_bottom(),
            Some(process.stack_top()),
        )));

    let mut occupied_end = None;
    for (start, limit) in ranges {
        let overlap = overlap_end(candidate, end, start, limit, scan)?;
        occupied_end = occupied_end.max(overlap);
    }

    if occupied_end.is_some() {
        return Ok(occupied_end);
    }

    crate::mem::paging::user_mapping_conflict(table, candidate, size, scan)
        .map_err(|error| Error::from(error).into_raw())
}

fn overlap_end(
    candidate: u64,
    end: u64,
    start: u64,
    limit: Option<u64>,
    scan: &mut Budget,
) -> Result<Option<u64>, u64> {
    if !scan.take(1) {
        return Err(Error::ResourceUnavailable.into_raw());
    }

    let limit = limit.ok_or(Error::InvalidAddress.into_raw())?;
    Ok((start < end && candidate < limit && start < limit).then_some(limit))
}

fn choose_address(
    addr: u64,
    size: u64,
    exact: bool,
    replace: bool,
    base: u64,
    mut conflict_end: impl FnMut(u64) -> Result<Option<u64>, u64>,
) -> Result<u64, u64> {
    let requested = page_align_up(addr).ok_or(Error::InvalidAddress.into_raw())?;

    if exact && !is_user_range(requested, size) {
        return Err(Error::InvalidAddress.into_raw());
    }
    if exact && !replace && conflict_end(requested)?.is_some() {
        return Err(Error::AlreadyExists.into_raw());
    }
    if exact {
        return Ok(requested);
    }

    if addr != 0 && is_user_range(requested, size) && conflict_end(requested)?.is_none() {
        return Ok(requested);
    }

    let mut candidate = page_align_up(base).ok_or(Error::InvalidArgument.into_raw())?;
    if !is_user_range(candidate, size) {
        return Err(Error::ResourceUnavailable.into_raw());
    }

    while let Some(limit) = conflict_end(candidate)? {
        candidate = page_align_up(limit)
            .filter(|&next| is_user_range(next, size))
            .ok_or(Error::ResourceUnavailable.into_raw())?;
    }

    Ok(candidate)
}

fn check_destination(table: u64, start: u64, size: u64) -> Result<(), u64> {
    if !is_user_range(start, size) {
        crate::debug!("process::memory_map out of range");
        return Err(Error::InvalidAddress.into_raw());
    }

    // 置換でもカーネルの入口や記述子のマッピングには触れさせない。
    crate::mem::paging::check_user_mapping_range(table, start, size)
        .map_err(|error| Error::from(error).into_raw())
}

fn prepare_region(
    start: u64,
    size: u64,
    access: u64,
    options: u64,
    backing: Option<Backing>,
) -> Result<MemoryRegion, u64> {
    let Some(Backing {
        object,
        offset,
        max_access,
    }) = backing
    else {
        return anonymous_region(start, size, access, options);
    };

    // 領域の予約だけでは未確保のページにアクセスできない。
    // サイズ変更と競合しないことを確認し、実際の範囲と世代はページ例外時にも検査する。
    object
        .with_memory_generation_native(object.memory_generation(), || Ok(()))
        .map_err(Error::into_raw)?;
    Ok(MemoryRegion::file_backed(
        start, size, access, options, object, offset, max_access,
    ))
}

fn anonymous_region(start: u64, size: u64, access: u64, options: u64) -> Result<MemoryRegion, u64> {
    if options & mnu_abi::MEMORY_MAP_SHARED == 0 {
        return Ok(MemoryRegion::anonymous(start, size, access, options));
    }

    // 未使用のページも複製後に共有できるよう、物理ページの確保前に共有元を決める。
    let memory =
        crate::mem::shared_memory::SharedMemory::new(size, size / 4096).map_err(Error::into_raw)?;
    let memory = Arc::try_new(memory).map_err(|_| Error::ResourceUnavailable.into_raw())?;
    let object = Arc::try_new(VmObject::shared_memory(memory))
        .map_err(|_| Error::ResourceUnavailable.into_raw())?;

    Ok(MemoryRegion::file_backed(
        start,
        size,
        access,
        options,
        object,
        0,
        mnu_abi::MEMORY_ACCESS_ALL,
    ))
}

fn publish_region(
    process: &mut Process,
    region: MemoryRegion,
    replace: bool,
    ceiling: Option<u64>,
) -> Result<Vec<MemoryRegion>, u64> {
    if replace {
        return crate::mem::mapping_replace::replace(process, region, ceiling)
            .map_err(Error::into_raw);
    }
    if !process.add_memory_region(region) {
        return Err(Error::InvalidArgument.into_raw());
    }

    Ok(Vec::new())
}

fn advance_cursor(process: &mut Process, start: u64, size: u64, exact: bool) -> Result<(), u64> {
    if exact {
        return Ok(());
    }

    let next = start
        .checked_add(size)
        .ok_or(Error::InvalidArgument.into_raw())?;
    process.set_mapping_cursor(next);
    Ok(())
}

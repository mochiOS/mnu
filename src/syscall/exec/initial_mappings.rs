//! 呼び出し元の仮想メモリには触れず、非公開の対象ルートで準備する。
use crate::task::{HandleRights, KernelObject, MemoryRegion};
use alloc::vec::Vec;
use mnu_abi::status::Error;

pub(super) fn prepare(
    table: u64,
    startup: mnu_abi::process_image::StartupImage<'_>,
    regions: &mut Vec<MemoryRegion>,
) -> Result<(), Error> {
    regions
        .try_reserve_exact(startup.mappings().count())
        .map_err(|_| Error::ResourceUnavailable)?;
    for mapping in startup.mappings() {
        check_range(table, &mapping, regions)?;
        regions.push(prepare_region(mapping)?);
    }
    Ok(())
}

fn check_range(
    table: u64,
    mapping: &mnu_abi::process_image::InitialMapping,
    regions: &[MemoryRegion],
) -> Result<(), Error> {
    let end = mapping
        .address
        .checked_add(mapping.length)
        .ok_or(Error::InvalidArgument)?;
    if crate::mem::paging::is_user_range_occupied_in_table(table, mapping.address, mapping.length)
        || regions.iter().any(|region| {
            region
                .end()
                .is_none_or(|other_end| mapping.address < other_end && region.start() < end)
        })
    {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

fn prepare_region(mapping: mnu_abi::process_image::InitialMapping) -> Result<MemoryRegion, Error> {
    let writable = mapping.access & mnu_abi::MEMORY_ACCESS_WRITE != 0;
    let shared = mapping.options & mnu_abi::MEMORY_MAP_SHARED != 0;
    if mapping.backing_handle == 0 {
        return Ok(MemoryRegion::anonymous(
            mapping.address,
            mapping.length,
            mapping.access,
            mapping.options,
        ));
    }

    let mut required = HandleRights::MAP.union(HandleRights::READ);
    if shared && writable {
        required = required.union(HandleRights::WRITE);
    }
    let (object, rights) =
        crate::syscall::handle::object_with_rights_native(mapping.backing_handle, required)?;
    let KernelObject::VmObject(object) = object else {
        return Err(Error::InvalidArgument);
    };
    let extent = object.memory_length().ok_or(Error::InvalidArgument)?;
    if mapping
        .backing_offset
        .checked_add(mapping.length)
        .is_none_or(|end| end > extent)
    {
        return Err(Error::InvalidArgument);
    }
    // MemoryMap と同様に、専用 RAM は書き込み可能なコピーを許し、実行は禁止する。
    // 読み取り専用の共有権限は元のハンドルを閉じた後も MemoryProtect で昇格できない。
    let mut maximum = mnu_abi::MEMORY_ACCESS_ALL & !mnu_abi::MEMORY_ACCESS_EXECUTE;
    if shared && !rights.contains(HandleRights::WRITE) {
        maximum &= !mnu_abi::MEMORY_ACCESS_WRITE;
    }
    if mapping.access & !maximum != 0 {
        return Err(Error::AccessDenied);
    }
    Ok(MemoryRegion::file_backed(
        mapping.address,
        mapping.length,
        mapping.access,
        mapping.options,
        object,
        mapping.backing_offset,
        maximum,
    ))
}

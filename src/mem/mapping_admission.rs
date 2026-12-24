//! ページや管理情報を変更する前に範囲全体を検査する。
//! 呼び出し元は確定までプロセスのロックを保持する。ここではメモリ確保や IPC を行わない。

use crate::task::MemoryRegion;
use mnu_abi::status::Error;

pub(crate) fn check_native(regions: &[MemoryRegion], start: u64, end: u64) -> Result<(), Error> {
    check_overlaps(regions, start, end, check_generation)
}

fn check_generation(region: &MemoryRegion) -> Result<(), Error> {
    let Some(object) = region.backing().file_object() else {
        return Ok(());
    };

    object.with_memory_generation_native(object.memory_generation(), || Ok(()))
}

/// 解除時は利用不能なデータも破棄できるが、サイズ変更中のページは除外する。
/// 権限変更やデータへのアクセスにはこの検査を使わない。
pub(crate) fn check_unmap(regions: &[MemoryRegion], start: u64, end: u64) -> Result<(), Error> {
    check_overlaps(regions, start, end, check_removal)
}

fn check_removal(region: &MemoryRegion) -> Result<(), Error> {
    let Some(object) = region.backing().file_object() else {
        return Ok(());
    };

    object.check_mapping_removal()
}

fn check_overlaps(
    regions: &[MemoryRegion],
    start: u64,
    end: u64,
    check: impl Fn(&MemoryRegion) -> Result<(), Error>,
) -> Result<(), Error> {
    if start >= end {
        return Err(Error::InvalidArgument);
    }

    for region in regions {
        let limit = region.end().ok_or(Error::BackingFailure)?;
        if start < limit && region.start() < end {
            check(region)?;
        }
    }

    Ok(())
}

/// 常駐ページへのカーネルからのアクセスでは一時的な競合を Busy として扱う。
pub(crate) fn check_access(
    regions: &[crate::task::MemoryRegion],
    start: u64,
    length: u64,
) -> crate::result::Result<()> {
    use crate::{Kernel, result::Memory};
    if length == 0 {
        return Ok(());
    }
    let end = start
        .checked_add(length)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    check_native(regions, start, end).map_err(|error| {
        Kernel::Memory(if error == mnu_abi::status::Error::NotReady {
            Memory::Busy
        } else {
            Memory::InvalidAddress
        })
    })
}

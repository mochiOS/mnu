//! プロセスのロックを保持したまま解決できるページ例外を扱う。
//! プロバイダーへの問い合わせが必要な場合は呼び出し元に戻す。

use super::MemoryFault;
use crate::mem::paging::{self, TableEdit};
use crate::task::{MemoryRegion, Process};
use mnu_abi::status::Error;

pub(super) struct Fault {
    pub(super) address: u64,
    pub(super) write: bool,
    pub(super) execute: bool,
    pub(super) was_not_present: bool,
}

impl Fault {
    pub(super) fn resolve(
        &self,
        process: &mut Process,
        edit: &mut TableEdit<'_>,
    ) -> Result<bool, MemoryFault> {
        let table = edit.table();
        let page = self.address & !4095;
        let Some(region) = process.find_memory_region_mut(self.address) else {
            crate::debug!("[MEMORY_FAULT] no region for {:#x}", self.address);
            return Err(MemoryFault::Unmapped);
        };

        self.check_access(region)?;

        #[cfg(target_arch = "x86_64")]
        if !self.execute && self.populate_ram(region, edit, page)? {
            return Ok(true);
        }

        if !paging::is_user_range_mapped_in_table(table, page, 1) {
            return Ok(false);
        }

        self.resolve_mapped(region, table, page)?;
        Ok(true)
    }

    fn check_access(&self, region: &MemoryRegion) -> Result<(), MemoryFault> {
        crate::debug!(
            "[MEMORY_FAULT] region start={:#x} len={:#x} writable={} shared={}",
            region.start(),
            region.len(),
            region.allows_write_at(self.address),
            region.is_shared()
        );

        if !region.allows_read_at(self.address) {
            crate::debug!("[MEMORY_FAULT] access fault on inaccessible mapping");
            return Err(MemoryFault::AccessDenied);
        }
        if self.write && !region.allows_write_at(self.address) {
            crate::debug!("[MEMORY_FAULT] write fault on read-only mapping");
            return Err(MemoryFault::AccessDenied);
        }
        if self.execute && !region.allows_execute_at(self.address) {
            crate::debug!("[MEMORY_FAULT] instruction fault on non-executable mapping");
            return Err(MemoryFault::AccessDenied);
        }

        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn populate_ram(
        &self,
        region: &mut MemoryRegion,
        edit: &mut TableEdit<'_>,
        page: u64,
    ) -> Result<bool, MemoryFault> {
        let installed = if region.is_shared() {
            self.populate_shared(region, edit, page)?
        } else {
            self.populate_private(region, edit, page)?
        };

        // 後続の書き込みが例外を起こさないページだけを変更済みとして記録する。
        if self.write && installed != 0 {
            mark_dirty_run(region, page, installed);
        }

        Ok(installed != 0)
    }

    #[cfg(target_arch = "x86_64")]
    fn populate_private(
        &self,
        region: &mut MemoryRegion,
        edit: &mut TableEdit<'_>,
        page: u64,
    ) -> Result<u64, MemoryFault> {
        let pages = if self.write {
            region.private_write_window(page)
        } else {
            region.private_read_window(page)
        };

        edit.try_ram_run(page, pages, self.write, None)
            .map_err(|_| Error::ResourceUnavailable.into())
    }

    #[cfg(target_arch = "x86_64")]
    fn populate_shared(
        &self,
        region: &mut MemoryRegion,
        edit: &mut TableEdit<'_>,
        page: u64,
    ) -> Result<u64, MemoryFault> {
        if !self.was_not_present || !self.write {
            return Ok(0);
        }

        // RAM だけを対象とし、実際の範囲はページ配置時に検査する。
        let pages = region.shared_write_window(page);
        let backing = region.backing();
        let Some(memory) = backing
            .file_object()
            .and_then(|object| object.ram_backing())
        else {
            return Ok(0);
        };
        if pages == 0 {
            return Ok(0);
        }

        let offset = backing
            .file_offset()
            .checked_add(page - region.start())
            .ok_or(Error::InvalidArgument)?;
        edit.try_ram_run(page, pages, true, Some((memory, offset / 4096)))
            .map_err(|_| Error::ResourceUnavailable.into())
    }

    fn resolve_mapped(
        &self,
        region: &mut MemoryRegion,
        table: u64,
        page: u64,
    ) -> Result<(), MemoryFault> {
        // ロック待ちの間に別の CPU が配置したページで、未配置の読み取りだけを再試行する。
        if !self.write && self.was_not_present && !self.execute {
            return Ok(());
        }
        if !self.write {
            crate::debug!("[MEMORY_FAULT] page already mapped {:#x}", page);
            return Err(Error::InvalidArgument.into());
        }

        mark_shared_backing(region, page)?;
        if paging::protect_range_in_table(table, page, 4096, true, true, false).is_err() {
            crate::debug!("[MEMORY_FAULT] remap writable failed for {:#x}", page);
            return Err(Error::ResourceUnavailable.into());
        }

        region.mark_dirty_page((page - region.start()) / 4096);
        crate::debug!("[MEMORY_FAULT] upgraded dirty page {:#x}", page);
        Ok(())
    }
}

#[cfg(target_arch = "x86_64")]
fn mark_dirty_run(region: &mut MemoryRegion, page: u64, count: u64) {
    let first = (page - region.start()) / 4096;
    for i in 0..count {
        region.mark_dirty_page(first + i);
    }
}

fn mark_shared_backing(region: &MemoryRegion, page: u64) -> Result<(), MemoryFault> {
    if !region.is_shared() {
        return Ok(());
    }
    let backing = region.backing();
    let Some(object) = backing.file_object() else {
        return Ok(());
    };

    let offset = page
        .checked_sub(region.start())
        .ok_or(Error::InvalidArgument.into_raw())?;
    let file_offset = backing
        .file_offset()
        .checked_add(offset)
        .ok_or(Error::InvalidArgument.into_raw())?;
    object.mark_page_dirty(file_offset / 4096)?;
    Ok(())
}

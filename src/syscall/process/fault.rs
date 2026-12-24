//! ページ例外の原因を分類し、必要なページを取得して配置する。

use super::resident;
use crate::task::current_thread_id;
use alloc::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemoryFault {
    Unmapped,
    AccessDenied,
    Backing(crate::mem::vm_object::VmPageError),
    Operation(crate::result::OperationError),
}

impl From<u64> for MemoryFault {
    fn from(error: u64) -> Self {
        Self::Operation(crate::result::OperationError::from_wire(error))
    }
}

impl From<mnu_abi::status::Error> for MemoryFault {
    fn from(error: mnu_abi::status::Error) -> Self {
        Self::Operation(error.into())
    }
}

impl MemoryFault {
    /// 予約中の領域や更新前のページを検出した場合はアクセス違反として通知せず、
    /// 仮想メモリとキャッシュのロックを解放して再試行する。
    pub(crate) fn is_retryable(self) -> bool {
        use crate::result::OperationError::Native;
        use mnu_abi::status::Error;

        self.operation() == Some(Native(Error::NotReady))
    }

    fn operation(self) -> Option<crate::result::OperationError> {
        use crate::mem::vm_object::VmPageError;

        match self {
            Self::Operation(error) | Self::Backing(VmPageError::Operation(error)) => Some(error),
            _ => None,
        }
    }

    pub(crate) fn cause(self) -> mnu_abi::MemoryFaultCause {
        use crate::mem::vm_object::VmPageError;
        use crate::result::OperationError::Native;
        use mnu_abi::{MemoryFaultCause, status::Error};

        // 変換できないエラーは発生元で区別し、数値から原因を推測しない。
        match self.operation() {
            Some(Native(Error::ResourceUnavailable)) => {
                return MemoryFaultCause::ResourceUnavailable;
            }
            Some(Native(Error::BackingFailure)) => return MemoryFaultCause::BackingFailure,
            Some(Native(Error::AccessDenied)) => return MemoryFaultCause::AccessDenied,
            _ => {}
        }

        match self {
            Self::Unmapped => MemoryFaultCause::Unmapped,
            Self::AccessDenied => MemoryFaultCause::AccessDenied,
            Self::Backing(VmPageError::OutsideBacking) => MemoryFaultCause::OutsideBacking,
            Self::Backing(VmPageError::Operation(_)) => MemoryFaultCause::BackingFailure,
            Self::Operation(_) => MemoryFaultCause::Unresolved,
        }
    }
}

/// ページ例外を一件解決する。原因は失敗時点で記録し、変化しうる管理情報の再検索を避ける。
pub(crate) fn handle_user_memory_fault(
    fault_addr: u64,
    is_write: bool,
    is_execute: bool,
    was_not_present: bool,
) -> Result<(), MemoryFault> {
    use mnu_abi::status::Error;
    let tid = match current_thread_id() {
        Some(t) => t,
        None => return Err(MemoryFault::Operation(Error::NotFound.into())),
    };
    let pid = match crate::task::with_thread(tid, |t| t.process_id()) {
        Some(p) => p,
        None => return Err(MemoryFault::Operation(Error::NotFound.into())),
    };

    let page_addr = fault_addr & !4095;
    crate::debug!(
        "[MEMORY_FAULT] addr={:#x} page={:#x} write={}",
        fault_addr,
        page_addr,
        is_write
    );
    let fault = resident::Fault {
        address: fault_addr,
        write: is_write,
        execute: is_execute,
        was_not_present,
    };
    let resident =
        crate::task::process::with_process_vm(pid, |process, edit| fault.resolve(process, edit));

    match resident {
        Some(Ok(true)) => return Ok(()),
        Some(Ok(false)) => {}
        Some(Err(error)) => return Err(error),
        None => return Err(MemoryFault::Operation(Error::NotFound.into())),
    }

    let plan = crate::task::with_process(pid, |process| {
        let pt_phys = process
            .page_table()
            .ok_or(Error::InvalidArgument.into_raw())?;
        let region = process
            .find_memory_region(fault_addr)
            .ok_or(MemoryFault::Unmapped)?;
        if !region.allows_read_at(fault_addr)
            || (is_write && !region.allows_write_at(fault_addr))
            || (is_execute && !region.allows_execute_at(fault_addr))
        {
            return Err(MemoryFault::AccessDenied);
        }
        let page_offset = page_addr
            .checked_sub(region.start())
            .ok_or(Error::InvalidArgument.into_raw())?;
        let pager = match region.backing().file_object() {
            Some(object) => {
                let file_offset = region
                    .backing()
                    .file_offset()
                    .checked_add(page_offset)
                    .ok_or(Error::InvalidArgument.into_raw())?;
                Some((object.clone(), file_offset / 4096))
            }
            None => None,
        };
        let shared_file = region.is_shared() && pager.is_some();
        let generation = pager
            .as_ref()
            .and_then(|(object, _)| object.memory_generation());
        Ok((pt_phys, region.start(), shared_file, pager, generation))
    });
    let (pt_phys, region_start, shared_file, pager, generation) =
        plan.ok_or(MemoryFault::Operation(Error::NotFound.into()))??;

    // ページ取得中にサイズが変わった場合は、古い世代のエラーを返さず再試行する。
    let page = match pager.as_ref() {
        Some((object, page_index)) if !shared_file => Some(object.page(*page_index)),
        _ => None,
    };
    let page = match page.transpose() {
        Ok(page) => page,
        Err(_)
            if pager
                .as_ref()
                .and_then(|(object, _)| object.memory_generation())
                != generation =>
        {
            return Ok(());
        }
        Err(error) => return Err(MemoryFault::Backing(error)),
    };

    // 共有ページの取得には IPC が必要な場合がある。ロックの外で取得し、配置まで固定する。
    let shared_page = match pager.as_ref() {
        Some((object, page_index)) if shared_file => {
            let page = object.prepare_shared_page(*page_index);
            Some(page.map_err(MemoryFault::Backing)?)
        }
        _ => None,
    };

    let result = crate::task::process::with_process_vm(pid, |process, edit| {
        if process.page_table() != Some(pt_phys) {
            return Err(MemoryFault::Operation(Error::InvalidArgument.into()));
        }
        let region = process
            .find_memory_region_mut(fault_addr)
            .ok_or(MemoryFault::Unmapped)?;
        if region.start() != region_start
            || !region.allows_read_at(fault_addr)
            || (is_write && !region.allows_write_at(fault_addr))
            || (is_execute && !region.allows_execute_at(fault_addr))
        {
            return Err(MemoryFault::AccessDenied);
        }
        let same_backing = match (pager.as_ref(), region.backing().file_object()) {
            (Some((planned, page_index)), Some(current)) => {
                Arc::ptr_eq(planned, current)
                    && region
                        .backing()
                        .file_offset()
                        .checked_add(page_addr - region.start())
                        .is_some_and(|offset| offset / 4096 == *page_index)
                    && region.is_shared() == shared_file
            }
            (None, None) => true,
            _ => false,
        };
        if !same_backing {
            return Err(MemoryFault::Operation(Error::InvalidArgument.into()));
        }
        let executable = region.allows_execute_at(fault_addr);
        if crate::mem::paging::is_user_range_mapped_in_table(pt_phys, page_addr, 1) {
            return Ok(());
        }
        if shared_file {
            install_shared_page(
                edit,
                pt_phys,
                page_addr,
                executable,
                is_write,
                pager.as_ref(),
                shared_page.as_ref(),
            )?;
        } else {
            let writable = is_write && region.allows_write_at(fault_addr);
            install_private_page(
                edit, page_addr, executable, writable, &pager, &page, generation,
            )?;
        }

        if is_write {
            region.mark_dirty_page((page_addr - region.start()) / 4096);
        }
        crate::debug!("[MEMORY_FAULT] mapped page {:#x}", page_addr);
        Ok(())
    });

    // サイズ変更で準備済みのページが無効になった。古いページを設置せず、命令の再試行時に準備し直す。
    match result {
        Some(Ok(())) => Ok(()),
        Some(Err(error)) => Err(error),
        None => Err(MemoryFault::Operation(Error::NotFound.into())),
    }
}

type Pager = (Arc<crate::mem::vm_object::VmObject>, u64);

fn install_shared_page(
    edit: &mut crate::mem::paging::TableEdit<'_>,
    table: u64,
    page_addr: u64,
    executable: bool,
    write: bool,
    pager: Option<&Pager>,
    page: Option<&crate::mem::vm_object::PreparedSharedPage>,
) -> Result<(), MemoryFault> {
    use mnu_abi::status::Error;

    let (object, index) = pager.ok_or(Error::InvalidArgument)?;
    page.ok_or(Error::InvalidArgument.into_raw())?
        .map_to(table, page_addr, false, executable)?;
    if !write {
        return Ok(());
    }

    // 共有元に変更を記録してから書き込みを許可する。
    object.mark_page_dirty(*index)?;
    let mut protection = edit
        .prepare_protection(page_addr, true, true, executable)
        .map_err(Error::from)?
        .ok_or(Error::BackingFailure)?;
    protection.apply();
    protection.commit();
    Ok(())
}

fn install_private_page(
    edit: &mut crate::mem::paging::TableEdit<'_>,
    page_addr: u64,
    executable: bool,
    writable: bool,
    pager: &Option<Pager>,
    page: &Option<Arc<[u8; crate::mem::vm_object::PAGE_BYTES]>>,
    generation: Option<u64>,
) -> Result<(), MemoryFault> {
    use mnu_abi::status::Error;

    // 新規フレームはマッピング時にゼロ初期化するため、匿名ページ用にもう一枚確保する必要はない。
    let source: &[u8] = match (pager.as_ref(), page.as_ref()) {
        (None, None) => &[],
        (Some(_), Some(page)) => page.as_slice(),
        _ => return Err(MemoryFault::Operation(Error::InvalidArgument.into())),
    };
    let mut install = || {
        edit.map_segment(
            page_addr,
            source.len() as u64,
            4096,
            source,
            writable,
            executable,
        )
        .map_err(|_| mnu_abi::status::Error::ResourceUnavailable)
    };
    match pager.as_ref() {
        Some((object, _)) => object.with_memory_generation_native(generation, install)?,
        None => install()?,
    }
    Ok(())
}

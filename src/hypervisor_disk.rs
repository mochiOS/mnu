//! mBoot が検証した起動ディスク。読み取り時だけ私有バッファを貸し出す。

use super::{buffer_address, hypercall, transport, Ordering, BACKEND};
use core::sync::atomic::{AtomicBool, AtomicU64};
use mnu_abi::hypervisor::HYPERCALL_SUCCESS;
use mnu_abi::status::Error;

#[cfg(target_arch = "x86_64")]
const INFO: u64 = 0x4541_011c;
const READ: u64 = 0x4541_011d;
const SUBMIT: u64 = 0x4541_0120;
const DATA_SECTORS: u64 = 262144;
static DATA_FIRST: AtomicU64 = AtomicU64::new(0);
static PRESENT: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
pub(super) fn attach(link: super::Transport) -> bool {
    // 署名済みの初期プロセスが承認された直後に一度だけ照会する。
    match unsafe { hypercall::invoke(link, INFO, [0; 3]) } {
        Some(mnu_abi::hypervisor::HYPERCALL_UNSUPPORTED) => true,
        Some(value) if (1..=4_194_304).contains(&(value as u32)) && value >> 32 <= 1 => {
            if value >> 32 == 1 {
                DATA_FIRST.store(2048 + u64::from(value as u32), Ordering::Release);
            }
            PRESENT.store(true, Ordering::Release);
            true
        }
        _ => false,
    }
}

pub(crate) fn owns(id: u32) -> bool {
    id == 0 && PRESENT.load(Ordering::Acquire)
}

pub(crate) fn data_offset(lba: u64, bytes: usize) -> Option<u64> {
    let first = DATA_FIRST.load(Ordering::Acquire);
    let offset = lba.checked_sub(first)?;
    let sectors = (bytes / 512) as u64;
    (first != 0 && bytes % 512 == 0 && sectors > 0 && offset < DATA_SECTORS
        && sectors <= DATA_SECTORS - offset).then_some(offset)
}

pub(crate) fn flush() -> Result<(), Error> {
    if DATA_FIRST.load(Ordering::Acquire) == 0 {
        return Err(Error::AccessDenied);
    }
    let link = transport(BACKEND.load(Ordering::Acquire)).ok_or(Error::NotReady)?;
    if unsafe { hypercall::invoke(link, SUBMIT, [0, 0, 4 << 32]) } != Some(HYPERCALL_SUCCESS) {
        return Err(Error::BackingFailure);
    }
    Ok(())
}

pub(crate) fn transfer(lba: u64, bytes: &mut [u8], write: bool) -> Result<(), Error> {
    let mut sector = data_offset(lba, bytes.len()).ok_or(Error::AccessDenied)?;
    let link = transport(BACKEND.load(Ordering::Acquire)).ok_or(Error::NotReady)?;
    let mut storage = crate::util::object_snapshot::zeroed_native(8192)?;
    let offset = storage.as_ptr().align_offset(4096);
    let page = &mut storage[offset..offset + 4096];
    let physical = buffer_address(page.as_ptr() as u64, 4096).ok_or(Error::InvalidAddress)?;
    let operation = if write { 2u64 } else { 1 };

    for chunk in bytes.chunks_mut(4096) {
        let count = (chunk.len() / 512) as u64;
        if write {
            page[..chunk.len()].copy_from_slice(chunk);
        }
        let args = [sector, physical, operation << 32 | count];
        if unsafe { hypercall::invoke(link, SUBMIT, args) } != Some(HYPERCALL_SUCCESS) {
            return Err(Error::BackingFailure);
        }
        if !write {
            chunk.copy_from_slice(&page[..chunk.len()]);
        }
        sector += count;
    }
    Ok(())
}

pub(crate) fn read(lba: u64, mut output: &mut [u8]) -> Result<(), Error> {
    if data_offset(lba, output.len()).is_some() {
        return transfer(lba, output, false);
    }
    let mut offset = lba.checked_mul(512).ok_or(Error::InvalidArgument)?;
    offset
        .checked_add(output.len() as u64)
        .ok_or(Error::InvalidArgument)?;
    let link = transport(BACKEND.load(Ordering::Acquire)).ok_or(Error::NotReady)?;

    while !output.is_empty() {
        let address = output.as_mut_ptr() as usize;
        let count = output.len().min(4096 - (address & 4095));
        let physical = buffer_address(address as u64, count).ok_or(Error::InvalidAddress)?;
        let args = [offset, physical, count as u64];
        // この呼び出しの間、書き込み先のページはカーネルが保持している。
        if unsafe { hypercall::invoke(link, READ, args) } != Some(HYPERCALL_SUCCESS) {
            return Err(Error::BackingFailure);
        }
        output = &mut output[count..];
        offset += count as u64;
    }
    Ok(())
}

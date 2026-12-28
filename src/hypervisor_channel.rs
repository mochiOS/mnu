//! 検証済みの初期イメージに一つの接続を渡す。通信先と転送ページは
//! ホスト側が決める。ゲストから渡される二つの語は相手のプロトコルに属する。
use super::{BACKEND, Ordering, buffer_address, hypercall, transport};
use mnu_abi::cext::{OUTCOME_UNKNOWN, Status};
use mnu_abi::status::Error;

const EXCHANGE: u64 = 0x4541_0150;

fn exchange(operation: u64, frame: &mut [u8]) -> Result<(), Status> {
    let error = |code: Error| code.into_raw() as Status;
    let link = transport(BACKEND.load(Ordering::Acquire)).ok_or(error(Error::NotReady))?;
    if !(8..=4104).contains(&frame.len()) || operation > u32::MAX as u64 {
        return Err(error(Error::InvalidArgument));
    }
    let (argument, data) = frame.split_at_mut(8);
    let value = u64::from_le_bytes(
        (&*argument)
            .try_into()
            .map_err(|_| error(Error::InvalidArgument))?,
    );
    let mut pages = crate::util::object_snapshot::zeroed_native(8192).map_err(error)?;
    let offset = pages.as_ptr().align_offset(4096);
    let page = &mut pages[offset..offset + 4096];
    let address = if data.is_empty() {
        0
    } else {
        page[..data.len()].copy_from_slice(data);
        buffer_address(page.as_ptr() as u64, 4096).ok_or(error(Error::InvalidAddress))?
    };
    let args = [value, address, operation | (data.len() as u64) << 32];
    // 同期呼出しが返るまで一時領域の所有権を保持する。
    let result = unsafe { hypercall::invoke(link, EXCHANGE, args) }.ok_or(OUTCOME_UNKNOWN)?;
    if result > i64::MAX as u64 {
        return Err(error(Error::BackingFailure));
    }
    argument.copy_from_slice(&result.to_le_bytes());
    data.copy_from_slice(&page[..data.len()]);
    Ok(())
}

pub(crate) fn install(
    process: &mut crate::task::Process,
) -> Result<crate::cext::worker::Registration, Error> {
    let mut result = [0; 8];
    exchange(0, &mut result).map_err(|_| Error::NotReady)?;
    if u64::from_le_bytes(result) != 1 {
        return Err(Error::Unsupported);
    }
    crate::cext::worker::install(process, mnu_abi::domain::BOOT_CONNECTION, exchange)
}

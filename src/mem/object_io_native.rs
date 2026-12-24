//! 失敗しうるカーネルの領域確保を共通の入出力の排他制御から分離する。
use alloc::sync::Arc;
use mnu_abi::status::Error;

pub(crate) fn new_lock() -> Result<super::object_io::IoLock, Error> {
    Arc::try_new(super::object_io::State::new(|waiter| {
        crate::task::wake_registered_waiter(crate::task::ThreadId::from_u64(waiter));
    }))
    .map(super::object_io::IoLock::from_allocated)
    .map_err(|_| Error::ResourceUnavailable)
}

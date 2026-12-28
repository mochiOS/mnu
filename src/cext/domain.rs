//! 事前リンク型のDomain通信アダプター。接続先を起動時に固定し、
//! アドレスやハイパーコール番号を要求メッセージに含めない。

use super::runtime;
use alloc::{collections::BTreeMap, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use mnu_abi::cext::OUTCOME_UNKNOWN;
use mnu_abi::cext::{ABI, Extension, Grant, Host, Instance, Request, Status};
use mnu_abi::status::Error;
use spin::Mutex;

pub type Exchange = fn(u64, &mut [u8]) -> Result<(), Status>;
const MAX_BYTES: usize = mnu_abi::domain::MAX_PAYLOAD + 8;
const INVALID: Status = Error::InvalidArgument.into_raw() as Status;
const BUSY: Status = Error::ResourceUnavailable.into_raw() as Status;

/// コピーだけを貸し出す。処理中は登録表のロックを保持しない。
struct Frame {
    request: u64,
    exchange: Option<Exchange>,
    bytes: Vec<u8>,
}

static FRAMES: Mutex<BTreeMap<Instance, Frame>> = Mutex::new(BTreeMap::new());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Rejected(Status),
    Completed(Status),
    Unknown,
}

impl From<Status> for Failure {
    fn from(status: Status) -> Self {
        Self::Rejected(status)
    }
}

pub struct Channel {
    id: Instance,
    exchange: Option<Exchange>,
    next: AtomicU64,
    busy: Mutex<()>,
}

impl Channel {
    pub fn open(exchange: Exchange) -> Result<Self, Status> {
        Ok(Self {
            id: runtime::start_private(ADAPTER)?,
            exchange: Some(exchange),
            next: AtomicU64::new(1),
            busy: Mutex::new(()),
        })
    }

    pub(super) fn published(interface: u64) -> Option<Self> {
        Some(Self {
            id: runtime::published(interface)?,
            exchange: None,
            next: AtomicU64::new(1),
            busy: Mutex::new(()),
        })
    }

    /// 一つの接続の同期要求は直列化し、相手に渡す前の失敗と応答喪失を区別する。
    pub fn call(&self, offset: u64, buffer: &mut [u8]) -> Result<(), Failure> {
        if buffer.len() > MAX_BYTES || offset.checked_add(buffer.len() as u64).is_none() {
            return Err(Failure::Rejected(INVALID));
        }
        let _guard = self.busy.try_lock().ok_or(BUSY)?;
        let id = self
            .next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| BUSY)?;
        let request = Request {
            id,
            generation: self.id,
            buffer: id,
            offset,
            length: buffer.len() as u32,
            operation: 0,
        };
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(buffer.len()).map_err(|_| BUSY)?;
        bytes.extend_from_slice(buffer);
        {
            let mut frames = FRAMES.lock();
            let alloc::collections::btree_map::Entry::Vacant(slot) = frames.entry(self.id) else {
                return Err(Failure::Rejected(BUSY));
            };
            slot.insert(Frame {
                request: id,
                exchange: self.exchange,
                bytes,
            });
        }
        let result = runtime::submit(self.id, &request);
        let frame = FRAMES.lock().remove(&self.id);
        result?;
        let frame = frame.ok_or(Failure::Unknown)?;
        let (status, length) = runtime::take_result(self.id, id).ok_or(Failure::Unknown)?;
        if status == OUTCOME_UNKNOWN {
            return Err(Failure::Unknown);
        }
        if status != 0 {
            return Err(Failure::Completed(status));
        }
        if length != request.length {
            return Err(Failure::Unknown);
        }
        buffer.copy_from_slice(&frame.bytes);
        Ok(())
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let _ = runtime::stop(self.id);
    }
}

/// Only a synchronous extension can borrow the current private frame. The
/// channel lock excludes removal until submit returns to its caller.
pub(super) extern "C" fn borrow(id: Instance, request: u64, length: u32) -> *mut u8 {
    FRAMES
        .lock()
        .get_mut(&id)
        .filter(|frame| {
            frame.exchange.is_none()
                && frame.request == request
                && frame.bytes.len() == length as usize
        })
        .map_or(core::ptr::null_mut(), |frame| frame.bytes.as_mut_ptr())
}

unsafe extern "C" fn start(_: Instance, _: *const Host, _: *const Grant, count: u32) -> Status {
    if count == 0 { 0 } else { INVALID }
}

unsafe extern "C" fn submit(id: Instance, request: *const Request) -> Status {
    let Some(request) = (unsafe { request.as_ref() }) else {
        return INVALID;
    };
    if request.generation != id || request.buffer != request.id || request.operation != 0 {
        return INVALID;
    }
    let Some(mut frame) = FRAMES.lock().remove(&id) else {
        return INVALID;
    };
    let result = if frame.bytes.len() == request.length as usize {
        frame
            .exchange
            .ok_or(INVALID)
            .and_then(|exchange| exchange(request.offset, &mut frame.bytes))
    } else {
        Err(INVALID)
    };
    FRAMES.lock().insert(id, frame);
    let (status, length) = match result {
        Ok(()) => (0, request.length),
        Err(0) => (INVALID, 0),
        Err(status) => (status, 0),
    };
    runtime::complete(id, id, request.id, status, length)
}

extern "C" fn cancel(_: Instance, _: u64) -> Status {
    BUSY
}

extern "C" fn idle(id: Instance) -> Status {
    if FRAMES.lock().contains_key(&id) {
        BUSY
    } else {
        0
    }
}

const ADAPTER: Extension = Extension {
    abi: ABI,
    size: Extension::SIZE,
    reserved: 0,
    start,
    submit,
    cancel,
    quiesce: idle,
    stop: idle,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_endpoints_and_private_replies() {
        let first = Channel::open(|offset, bytes| {
            bytes.fill(offset as u8);
            Ok(())
        })
        .unwrap();
        let second = Channel::open(|_, bytes| {
            bytes.fill(9);
            Err(-5)
        })
        .unwrap();
        let mut out = [0; 8];
        first.call(3, &mut out).unwrap();
        assert_eq!(out, [3; 8]);
        assert_eq!(second.call(4, &mut out), Err(Failure::Completed(-5)));
        assert_eq!(out, [3; 8]);
        assert_eq!(
            first.call(u64::MAX, &mut out),
            Err(Failure::Rejected(INVALID))
        );
        assert_eq!(
            first.call(0, &mut [0; MAX_BYTES + 1]),
            Err(Failure::Rejected(INVALID))
        );
        drop(first);
        assert_eq!(second.call(5, &mut out), Err(Failure::Completed(-5)));
    }
}

#[cfg(test)]
#[test]
fn lost_reply_is_never_replayed_or_copied_out() {
    static ATTEMPTS: AtomicU64 = AtomicU64::new(0);
    let link = Channel::open(|_, payload| {
        ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        payload.fill(0);
        Err(OUTCOME_UNKNOWN)
    })
    .unwrap();
    let mut original = [7; 32];
    assert_eq!(link.call(0, &mut original), Err(Failure::Unknown));
    assert_eq!(original, [7; 32]);
    assert_eq!(ATTEMPTS.load(Ordering::Relaxed), 1);
}

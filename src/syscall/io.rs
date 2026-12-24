//! I/O関連のシステムコール

use super::types::SUCCESS;
use crate::capability::Capability;
use crate::util::console;
use mnu_abi::status::Error;

fn caller_has_port_io_access(port: u64, width: u64) -> bool {
    use crate::capability::{KernelAuthority, KernelCapability, KernelObjectRef};
    if !matches!(width, 1 | 2 | 4) || port.checked_add(width).is_none_or(|end| end > 65536) {
        return false;
    }
    crate::syscall::security::current_process_id().is_some_and(|pid| {
        crate::task::process_has_kernel_authority(
            pid,
            &KernelAuthority::new(
                KernelCapability::PortIo,
                KernelObjectRef::IoPortRange {
                    base: port,
                    size: width,
                },
            ),
        )
    })
}

/// 初期診断用コンソールに生のバイト列を書き込む。
/// POSIX のファイル記述子や標準ストリームとは独立したデバッグ機構で、通常の I/O はハンドルを使う。
pub fn debug_write(buf_ptr: u64, len: u64) -> u64 {
    if !crate::syscall::security::caller_has_any_capability(&[Capability::KernelDebug]) {
        return Error::AccessDenied.into_raw();
    }
    const MAX_DEBUG_WRITE: u64 = 4096;
    if len > MAX_DEBUG_WRITE {
        return Error::LimitExceeded.into_raw();
    }
    if len == 0 {
        return SUCCESS;
    }
    if buf_ptr == 0 || buf_ptr.checked_add(len).is_none() {
        return Error::InvalidAddress.into_raw();
    }
    // 固定バッファが物理ページをまたがないよう境界を揃える。
    // ガード付きカーネルスタックでもハイパーコールにはゲスト物理アドレスを渡す。
    #[repr(align(32))]
    struct DebugBuffer([u8; 32]);
    let mut buffer = DebugBuffer([0u8; 32]);
    let bytes = &mut buffer.0;
    let mut done = 0usize;
    while done < len as usize {
        let count = bytes.len().min(len as usize - done);
        let chunk = &mut bytes[..count];
        let result = crate::syscall::copy_from_user_native(buf_ptr + done as u64, chunk)
            .and_then(|()| write_debug_chunk(chunk));
        let written = match result {
            Ok(written) => written,
            Err(error) => return debug_progress(done, error),
        };

        done += written;
        if written != count {
            return debug_progress(done, Error::NotReady);
        }

        // スケジューリング前に UART ロックとユーザーコピー用の固定を解除する。
        if done < len as usize {
            crate::task::yield_now();
        }
    }
    done as u64
}

fn debug_progress(done: usize, error: Error) -> u64 {
    if done == 0 {
        error.into_raw()
    } else {
        done as u64
    }
}

fn write_debug_chunk(bytes: &[u8]) -> Result<usize, Error> {
    if !crate::hypervisor_guest::is_active() {
        return console::try_write_direct(bytes);
    }

    let address = crate::arch::memory::VirtAddr::new(bytes.as_ptr() as u64);
    let physical = crate::mem::paging::translate_addr(address).ok_or(Error::BackingFailure)?;
    let result = crate::hypervisor_guest::invoke(
        mnu_abi::hypervisor::HypercallNumber::ConsoleWrite,
        physical.as_u64(),
        bytes.len() as u64,
        0,
    );
    if result != mnu_abi::hypervisor::HYPERCALL_SUCCESS {
        return Err(Error::BackingFailure);
    }
    Ok(bytes.len())
}

pub fn port_in(port: u64, width: u64) -> u64 {
    if !caller_has_port_io_access(port, width) {
        return Error::AccessDenied.into_raw();
    }
    let port = match u16::try_from(port) {
        Ok(port) => port,
        Err(_) => return Error::InvalidArgument.into_raw(),
    };
    // 安全性：共通の権限検査で範囲全体を確認済み。
    unsafe { crate::arch::port_io::read(port, width) }.unwrap_or_else(Error::into_raw)
}

pub fn port_out(port: u64, value: u64, width: u64) -> u64 {
    if !caller_has_port_io_access(port, width) {
        return Error::AccessDenied.into_raw();
    }
    let port = match u16::try_from(port) {
        Ok(port) => port,
        Err(_) => return Error::InvalidArgument.into_raw(),
    };
    // 安全性：共通の権限検査で範囲全体を確認済み。
    match unsafe { crate::arch::port_io::write(port, value, width) } {
        Ok(()) => SUCCESS,
        Err(error) => error.into_raw(),
    }
}

//! 専用ページの共有状態と書き込み権限を分ける。
//! 読み取り専用やアクセス禁止の間も書き込み時複製の参照を保持できる。
pub(crate) const COPY_ON_WRITE: u64 = 1 << 9;
pub(crate) const WRITE_DISABLED: u64 = 1 << 10;
const WRITABLE: u64 = 1 << 1;
const PRESENT_USER: u64 = 1 | (1 << 2);
const NO_EXECUTE: u64 = 1 << 63;

pub(crate) const fn may_resolve(flags: u64) -> bool {
    flags & PRESENT_USER == PRESENT_USER
        && flags & COPY_ON_WRITE != 0
        && flags & (WRITE_DISABLED | WRITABLE) == 0
        && flags & NO_EXECUTE != 0
}

pub(crate) const fn with_write_access(flags: u64, writable: bool) -> u64 {
    if flags & COPY_ON_WRITE != 0 && !writable {
        flags | WRITE_DISABLED
    } else {
        flags & !WRITE_DISABLED
    }
}

pub(crate) const fn clone_private(flags: u64, write_authorized: bool) -> u64 {
    let writable = write_authorized && flags & NO_EXECUTE != 0;
    with_write_access((flags | COPY_ON_WRITE) & !WRITABLE, writable)
}

/// 即時複製したページはフレームを所有する。権限は書き込み時複製と同じく現在の許可だけを使う。
pub(crate) const fn copy_private(flags: u64, write_authorized: bool) -> u64 {
    let copied = flags & !(COPY_ON_WRITE | WRITE_DISABLED | WRITABLE);
    if write_authorized && flags & NO_EXECUTE != 0 {
        copied | WRITABLE
    } else {
        copied
    }
}

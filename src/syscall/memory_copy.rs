//! ユーザー空間の例外処理に入らず、自アドレス空間内でバイト列をコピーする。

use mnu_abi::status::Error;

pub fn copy(destination: u64, source: u64, length: u64) -> u64 {
    let Ok(length) = usize::try_from(length) else {
        return Error::LimitExceeded.into_raw();
    };
    if length > mnu_abi::memory_copy::MAX_BYTES {
        return Error::LimitExceeded.into_raw();
    }
    if length == 0 {
        return 0;
    }
    // 長さを制限したスナップショットで重複範囲にも対応する。既存のユーザーコピーで
    // 裏付けの読み込みと COW を処理し、常駐領域のコピーごとにプロセスロック下で
    // 現在のルートと末端ページの権限を再検証する。
    let mut snapshot = [0u8; mnu_abi::memory_copy::MAX_BYTES];
    let snapshot = &mut snapshot[..length];
    if let Err(error) = super::copy_from_user_native(source, snapshot) {
        return error.into_raw();
    }
    if let Err(error) = super::copy_to_user_native(destination, snapshot) {
        return error.into_raw();
    }
    length as u64
}

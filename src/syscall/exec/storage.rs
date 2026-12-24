//! 既存イメージを破棄する前にシステムコール入力の所有権を確保する。
use alloc::string::String;
use alloc::vec::Vec;

/// イメージの作成・確定前に文字列を用意する。置換時に認可情報がすでに
/// 文字列を所有している場合は、その所有権を移す。
pub(super) fn text(value: &str) -> Result<String, mnu_abi::status::Error> {
    let mut owned = String::new();
    owned
        .try_reserve_exact(value.len())
        .map_err(|_| mnu_abi::status::Error::ResourceUnavailable)?;
    owned.push_str(value);
    Ok(owned)
}

pub(super) fn from_user_native(
    pointer: u64,
    length: usize,
) -> Result<Vec<u8>, mnu_abi::status::Error> {
    let mut bytes = crate::util::object_snapshot::zeroed_native(length)?;
    crate::syscall::copy_from_user_native(pointer, &mut bytes)?;
    Ok(bytes)
}

//! AArch64 のデバイスは別途所有する MMIO を使う。CPU のポート空間がないため、x86 用の操作に架空の結果を返さない。
use mnu_abi::status::Error;

/// # 安全条件
/// 共通の呼び出し元が実装の選択前にポート権限を確認すること。
pub unsafe fn read(_port: u16, _width: u64) -> Result<u64, Error> {
    Err(Error::Unsupported)
}

/// # 安全条件
/// 共通の呼び出し元が実装の選択前にポート権限を確認すること。
pub unsafe fn write(_port: u16, _value: u64, _width: u64) -> Result<(), Error> {
    Err(Error::Unsupported)
}

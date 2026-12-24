//! 起動時に選択したモジュールを不変バイト列として借用する。ファイルシステム形式とパスはカーネル外で解釈する。
use mnu_abi::status::Error;

static MODULE: spin::Once<&'static [u8]> = spin::Once::new();

/// ユーザープロセスの起動前に保持範囲を登録する。同じ範囲の再登録は許し、別の範囲への置換を拒否する。
///
/// # 安全条件
/// 空でない領域をマップし、初期化後は変更せずカーネルの存続中は常駐させる。固定は起動メモリの準備側が担う。
pub(crate) unsafe fn install(address: u64, length: usize) -> Result<(), Error> {
    if address == 0
        || length == 0
        || length > isize::MAX as usize
        || address.checked_add(length as u64).is_none()
    {
        return Err(Error::InvalidArgument);
    }
    let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length) };
    let installed = MODULE.call_once(|| bytes);
    if core::ptr::eq(*installed, bytes) {
        Ok(())
    } else {
        Err(Error::AlreadyExists)
    }
}

pub(crate) fn boot_module_bytes() -> &'static [u8] {
    MODULE.get().copied().unwrap_or(&[])
}

/// プラットフォーム向けに選択した不透明なデータ。空の範囲を含め、パス検索や形式の解釈は行わない。
pub fn platform_data() -> Option<&'static [u8]> {
    mnu_abi::boot_module::decode(boot_module_bytes())
        .ok()
        .map(|module| module.platform_data)
}

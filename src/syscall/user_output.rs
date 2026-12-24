//! 資源のロック前にフォルトを処理する。長さを制限した常駐領域への書き込みは、
//! 元のプロセスルートを保持するコールバック中だけ許す。
use mnu_abi::status::Error;

pub(crate) fn with_user_output_native<T>(
    address: u64,
    maximum: usize,
    operation: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<(), Error>) -> Result<T, Error>,
) -> Result<T, Error> {
    if maximum == 0 {
        return Err(Error::InvalidArgument);
    }
    let table = super::current_user_page_table().ok_or(Error::InvalidAddress)?;
    let end = address
        .checked_add(maximum as u64)
        .ok_or(Error::InvalidAddress)?;
    // COW の解決やプロバイダ呼び出しが起こり得る。資源はまだロックしていない。
    super::fault_in_user_range(table, address, maximum as u64, true)?;
    let pid = super::security::current_process_id().ok_or(Error::InvalidAddress)?;
    let mut copy = |bytes: &[u8]| {
        if bytes.len() > maximum {
            return Err(Error::InvalidArgument);
        }
        // 全ページが書き込み可能なので COW やプロバイダの準備に入らない。
        // コールバックが終わるまでマッピングの排他を保持する。
        crate::mem::paging::copy_to_user_in_table(table, address, bytes)
            .map_err(super::usercopy_error::resident)
    };

    crate::task::with_process_mut(pid, |process| {
        if process.page_table() != Some(table) {
            return Err(Error::InvalidAddress);
        }
        crate::mem::mapping_admission::check_native(process.memory_regions(), address, end)?;
        // フォルト準備後に並行するマップ解除、更新、保護変更が先行した場合は、
        // 資源のコールバックを呼び出さない。
        if !crate::mem::paging::is_user_range_writable_in_table(table, address, maximum as u64) {
            return Err(Error::NotReady);
        }
        operation(&mut copy)
    })
    .unwrap_or(Err(Error::InvalidAddress))
}

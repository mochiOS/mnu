//! 初期起動用の空の書き込み可能ページを用意する。ベクタ、文字列、補助キー、
//! 実行名の規約は設けず、ページの解釈はランタイムに委ねる。
use super::InitialUserStack;
use mnu_abi::status::Error;

pub(super) fn empty(stack_end: u64, pages: usize) -> Result<InitialUserStack, Error> {
    let bytes = u64::try_from(pages)
        .ok()
        .and_then(|pages| pages.checked_mul(4096))
        .ok_or(Error::InvalidArgument)?;
    let base = stack_end
        .checked_sub(bytes)
        .filter(|&base| base != 0)
        .ok_or(Error::InvalidArgument)?;
    // 最初のネイティブ呼び出し用に空のページの下に少なくとも 1 ページ残す。
    // 減算がアンダーフローする起動設定は拒否する。
    if pages < 2 || stack_end & 4095 != 0 || stack_end > (1u64 << 47) {
        return Err(Error::InvalidArgument);
    }
    Ok(InitialUserStack {
        stack_base_vaddr: base,
        stack_end_vaddr: stack_end,
        initial_rsp: stack_end - 4096,
        page_data: crate::util::object_snapshot::zeroed_native(4096)?,
    })
}

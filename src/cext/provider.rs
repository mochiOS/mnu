#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CextKind {
    BlockDevice,
    DeviceService,
    Other,
}

/// 起動時に数値で選択されたアダプターだけがカーネル拡張コードを実行できる。
pub(super) fn provider_kind(adapter: u32) -> Option<CextKind> {
    match adapter {
        mnu_abi::boot_extensions::ADAPTER_BLOCK => Some(CextKind::BlockDevice),
        _ => None,
    }
}

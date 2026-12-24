//! 初期スタックの状態照会と拡張の許可条件を共有する。

/// 下向きに拡張する初期スタックの上限を保つ。POSIX の方針は解釈せず、
/// 通常のワーカースタックは呼び出し元が用意して所有する。
pub(crate) const MAX_INITIAL_STACK_BYTES: u64 = 8 * 1024 * 1024;

/// 拡張先の予約領域、デバイス、既存マッピングとの衝突を調べる。
/// 呼び出し元は配置、解除、ページ例外で使うものと同じロックを保持する。
pub(crate) fn collides(process: &crate::task::Process, base: u64, length: u64) -> bool {
    if length == 0 {
        return false;
    }
    let Some(end) = base.checked_add(length) else {
        return true;
    };
    let Some(table) = process.page_table() else {
        return true;
    };
    process.memory_regions().iter().any(|region| {
        region
            .end()
            .is_none_or(|limit| base < limit && region.start() < end)
    }) || process.find_mmio_mapping_by_addr(base, length).is_some()
        || process.find_dma_buffer_by_addr(base, length).is_some()
        || crate::mem::paging::is_user_range_occupied_in_table(table, base, length)
}

/// 現在確保可能な最大の連続範囲を二分探索で求める。ページの配置や読み取りは行わない。
/// 予約上端は初期イメージの規約に従い、利用可能範囲の終端より保護ページ一枚分だけ高い。
/// 処理中は呼び出し側でアドレス空間を固定する。
pub(crate) fn bounds(
    committed: u64,
    reserved_top: u64,
    page_size: u64,
    mut collides: impl FnMut(u64, u64) -> bool,
) -> Option<mnu_abi::ProcessInitialStackInfo> {
    if !page_size.is_power_of_two()
        || committed == 0
        || committed & (page_size - 1) != 0
        || reserved_top & (page_size - 1) != 0
    {
        return None;
    }
    let upper = reserved_top.checked_sub(page_size)?;
    if committed >= upper {
        return None;
    }
    let floor = reserved_top.saturating_sub(MAX_INITIAL_STACK_BYTES);
    let floor = floor.checked_add(page_size - 1)? & !(page_size - 1);
    // 確保済みの範囲は拡張上限を超えても有効とする。
    let mut low = floor.min(committed);
    let mut high = committed;
    while low < high {
        let middle = low + ((high - low) / page_size / 2) * page_size;
        if collides(middle, committed - middle) {
            low = middle.checked_add(page_size)?;
        } else {
            high = middle;
        }
    }
    Some(mnu_abi::ProcessInitialStackInfo {
        lower_bound: low,
        committed_lower_bound: committed,
        upper_bound: upper,
    })
}

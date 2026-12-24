//! 仮想メモリ領域の削除に使う境界検査付きの区間演算。

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Range {
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cut {
    pub before: Option<Range>,
    pub removed: Option<Range>,
    pub after: Option<Range>,
}

pub(crate) fn cut(region: Range, removal: Range) -> Option<Cut> {
    if region.start >= region.end || removal.start >= removal.end {
        return None;
    }
    let start = region.start.max(removal.start);
    let end = region.end.min(removal.end);
    if start >= end {
        return Some(Cut {
            before: Some(region),
            removed: None,
            after: None,
        });
    }
    Some(Cut {
        before: (region.start < start).then_some(Range {
            start: region.start,
            end: start,
        }),
        removed: Some(Range { start, end }),
        after: (end < region.end).then_some(Range {
            start: end,
            end: region.end,
        }),
    })
}

/// 区間全体の常駐を条件とせず、交差するページを一つずつ調べる。
pub(crate) fn any_page(
    start: u64,
    len: u64,
    mut occupied: impl FnMut(u64) -> bool,
) -> Option<bool> {
    if len == 0 {
        return Some(false);
    }
    let last = start.checked_add(len - 1)? & !4095;
    let mut page = start & !4095;
    loop {
        if occupied(page) {
            return Some(true);
        }
        if page == last {
            return Some(false);
        }
        page = page.checked_add(4096)?;
    }
}

/// 予約領域内の全ページを走査せずに、区間が予約済みまたは常駐しているか検証する。
/// 領域の末尾は完全なページだけを数える。領域間の隙間には ELF イメージやスタックなど、
/// 個別に保持された末端のページテーブル項目が必要。
pub(crate) fn covers_pages(
    start: u64,
    end: u64,
    mut region_end: impl FnMut(u64) -> Option<u64>,
    mut retained: impl FnMut(u64) -> bool,
) -> bool {
    if start > end || start & 4095 != 0 || end & 4095 != 0 {
        return false;
    }
    let mut page = start;
    while page < end {
        let next = page + 4096;
        if let Some(limit) = region_end(page).filter(|&limit| limit >= next) {
            page = (limit & !4095).min(end);
        } else if retained(page) {
            page = next;
        } else {
            return false;
        }
    }
    true
}

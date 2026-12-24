//! 重ならない予約領域とユーザーページ表に保持されたページの合計を、追加確保なしで求める。
//! 呼び出し元が管理情報とページ表の書き換えを排除する。

const PAGE: u64 = 4096;
const USER_END: u64 = 1 << 47;
use super::scan_budget::Budget;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error<E> {
    InvalidRange,
    WorkLimit,
    Backend(E),
}

pub(crate) fn bytes<E, I>(
    regions: I,
    mut next_leaf: impl FnMut(u64, u64) -> Result<Option<u64>, E>,
) -> Result<u64, Error<E>>
where
    I: Iterator<Item = (u64, u64)> + Clone,
{
    bytes_bounded(regions, &mut Budget::new(), |start, end, _| {
        next_leaf(start, end)
    })
}

pub(crate) fn bytes_bounded<E, I>(
    regions: I,
    budget: &mut Budget,
    mut next_leaf: impl FnMut(u64, u64, &mut Budget) -> Result<Option<u64>, E>,
) -> Result<u64, Error<E>>
where
    I: Iterator<Item = (u64, u64)> + Clone,
{
    let mut total = 0u64;
    for (index, (start, end)) in regions.clone().enumerate() {
        if !budget.take(1) {
            return Err(Error::WorkLimit);
        }
        if start >= end || start & (PAGE - 1) != 0 || end & (PAGE - 1) != 0 || end > USER_END {
            return Err(Error::InvalidRange);
        }
        check_disjoint(regions.clone().take(index), start, end, budget)?;
        total = total.checked_add(end - start).ok_or(Error::InvalidRange)?;
    }
    let mut cursor = 0;
    loop {
        if !budget.take(1) {
            return Err(Error::WorkLimit);
        }
        let Some(page) = next_leaf(cursor, USER_END, budget).map_err(Error::Backend)? else {
            break;
        };
        if page < cursor || page >= USER_END || page & (PAGE - 1) != 0 {
            return Err(Error::InvalidRange);
        }
        if let Some(end) = covered_until(regions.clone(), page, budget)? {
            // 予約済みの範囲は集計済み。常駐ページを一枚ずつ走査せず、終端まで進める。
            cursor = end;
        } else {
            total = total.checked_add(PAGE).ok_or(Error::InvalidRange)?;
            cursor = page + PAGE;
        }
    }
    Ok(total)
}

fn check_disjoint<E>(
    previous: impl Iterator<Item = (u64, u64)>,
    start: u64,
    end: u64,
    budget: &mut Budget,
) -> Result<(), Error<E>> {
    for (other_start, other_end) in previous {
        if !budget.take(1) {
            return Err(Error::WorkLimit);
        }
        if start < other_end && other_start < end {
            return Err(Error::InvalidRange);
        }
    }
    Ok(())
}

fn covered_until<E>(
    regions: impl Iterator<Item = (u64, u64)>,
    page: u64,
    budget: &mut Budget,
) -> Result<Option<u64>, Error<E>> {
    for (start, end) in regions {
        if !budget.take(1) {
            return Err(Error::WorkLimit);
        }
        if start <= page && page < end {
            return Ok(Some(end));
        }
    }
    Ok(None)
}

/// 既存マッピングを置き換えない追加分だけを検査する。引数と操作権限は別途確認する。
pub(crate) fn permits(used: u64, additional: u64, ceiling: u64) -> bool {
    used.checked_add(additional)
        .is_some_and(|total| total <= ceiling)
}

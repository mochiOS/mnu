use super::shared_pages::SizeError;
use core::ops::Range;

/// 範囲の計算だけを行う。呼び出し元はマッピング解除、境界の消去、保存領域の変更を
/// 直列化し、すべて完了してから新しい長さを公開する。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ResizePlan {
    pub(crate) length: u64,
    pub(crate) capacity: u64,
    pub(crate) invalidate: Option<Range<u64>>,
    pub(crate) zero: Option<Range<u64>>,
}

fn capacity(length: u64, page_bytes: u64, maximum_pages: u64) -> Result<u64, SizeError> {
    if !page_bytes.is_power_of_two() {
        return Err(SizeError::Invalid);
    }
    // 除算前の切り上げで長さがあふれないようにする。
    let pages = (length / page_bytes)
        .checked_add(u64::from(length % page_bytes != 0))
        .ok_or(SizeError::LimitExceeded)?;
    if pages > maximum_pages {
        return Err(SizeError::LimitExceeded);
    }
    pages
        .checked_mul(page_bytes)
        .ok_or(SizeError::LimitExceeded)
}

pub(crate) fn plan(
    old_length: u64,
    length: u64,
    page_bytes: u64,
    maximum_pages: u64,
) -> Result<ResizePlan, SizeError> {
    let old_capacity = capacity(old_length, page_bytes, maximum_pages)?;
    let capacity = capacity(length, page_bytes, maximum_pages)?;
    let mut result = ResizePlan {
        length,
        capacity,
        invalidate: None,
        zero: None,
    };
    if length < old_length {
        // ページ全体を削除しない場合も専用の複製に範囲外のデータが残りうるため、境界ページも解除する。
        result.invalidate = Some((length / page_bytes * page_bytes)..old_capacity);
        if length < capacity {
            result.zero = Some(length..capacity);
        }
    } else if length > old_length && old_length < old_capacity {
        // 拡張時に余白への書き込みが有効なデータとして現れないようにする。新規ページはゼロ初期化済み。
        result.invalidate = Some((old_length / page_bytes * page_bytes)..old_capacity);
        result.zero = Some(old_length..old_capacity);
    }
    Ok(result)
}

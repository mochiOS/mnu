//! 未配置の部分木をまとめて飛ばし、ページ表を変更せずに走査する。
#[derive(Clone, Copy)]
pub(crate) enum Entry {
    Absent,
    Branch(u64),
    Leaf,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error<E> {
    InvalidRange,
    InvalidTree,
    Backend(E),
}

/// 検索から返されたアドレスを使い終えるまで、呼び出し元はルートを保持し、ページ表の変更を排除する。
pub(crate) fn next<E>(
    root: u64,
    start: u64,
    end: u64,
    inspect: impl FnMut(u64, usize, u8) -> Result<Entry, E>,
) -> Result<Option<u64>, Error<E>> {
    find(root, start, end, false, inspect).map(|span| span.map(|(address, _)| address))
}

/// 配置時は使用済みの巨大ページをまとめて飛ばせる。
/// 解除時は 4 KiB 単位の記録で扱えない巨大ページを引き続き拒否する。
pub(crate) fn next_span<E>(
    root: u64,
    start: u64,
    end: u64,
    inspect: impl FnMut(u64, usize, u8) -> Result<Entry, E>,
) -> Result<Option<(u64, u64)>, Error<E>> {
    find(root, start, end, true, inspect)
}

fn find<E>(
    root: u64,
    start: u64,
    end: u64,
    huge_leaves: bool,
    mut inspect: impl FnMut(u64, usize, u8) -> Result<Entry, E>,
) -> Result<Option<(u64, u64)>, Error<E>> {
    if root == 0
        || root & 4095 != 0
        || start & 4095 != 0
        || end & 4095 != 0
        || start > end
        || end > (1 << 47)
    {
        return Err(Error::InvalidRange);
    }
    let mut address = start;
    while address < end {
        let (next, present) = inspect_path(root, address, huge_leaves, &mut inspect)?;
        if present {
            return Ok(Some((address, next)));
        }
        address = next;
    }
    Ok(None)
}

/// 経路上で最初に見つけた空き範囲または末端の終端と、配置の有無を返す。
fn inspect_path<E>(
    mut table: u64,
    address: u64,
    huge_leaves: bool,
    inspect: &mut impl FnMut(u64, usize, u8) -> Result<Entry, E>,
) -> Result<(u64, bool), Error<E>> {
    for level in (1..=4).rev() {
        let shift = 12 + 9 * (level - 1);
        let index = ((address >> shift) & 511) as usize;
        let end = ((address >> shift) + 1) << shift;
        let entry = inspect(table, index, level).map_err(Error::Backend)?;
        if matches!(entry, Entry::Absent) {
            return Ok((end, false));
        }
        if matches!(entry, Entry::Leaf) && (level == 1 || (huge_leaves && level < 4)) {
            return Ok((end, true));
        }

        let Entry::Branch(child) = entry else {
            return Err(Error::InvalidTree);
        };
        if level == 1 || child == 0 || child & 4095 != 0 {
            return Err(Error::InvalidTree);
        }
        table = child;
    }
    Err(Error::InvalidTree)
}

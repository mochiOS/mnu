//! 解釈前に内容を検証するための上限付きバイト列。パス、カーソル変更、オブジェクト検索、ELF 方針は扱わない。

use alloc::vec::Vec;

/// 割り当てエラーハンドラを呼ばずに初期化済みの領域を確保する。呼び出し元で長さと上限を検証しておく。
pub fn zeroed_native(length: usize) -> Result<Vec<u8>, mnu_abi::status::Error> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| mnu_abi::status::Error::ResourceUnavailable)?;
    bytes.resize(length, 0);
    Ok(bytes)
}

pub fn read(
    length: u64,
    maximum: usize,
    copy: impl FnOnce(&mut [u8]) -> Result<usize, u64>,
) -> Result<Vec<u8>, u64> {
    let length = usize::try_from(length)
        .ok()
        .filter(|length| *length <= maximum)
        .ok_or(mnu_abi::status::Error::LimitExceeded.into_raw())?;
    let mut bytes = zeroed_native(length).map_err(mnu_abi::status::Error::into_raw)?;
    if copy(&mut bytes)? != length {
        return Err(mnu_abi::status::Error::BackingFailure.into_raw());
    }
    Ok(bytes)
}

/// 指定範囲を一度の割り当てで複製し、複製元の参照を残さない。必要に応じて呼び出し側で更新を排除する。
/// 提供側の長さは観測値にすぎないため、早期 EOF とデータの増加をどちらも拒否する。
pub fn read_extent(
    length: u64,
    maximum: usize,
    chunk: usize,
    mut copy: impl FnMut(u64, &mut [u8]) -> Result<usize, u64>,
) -> Result<Vec<u8>, u64> {
    use mnu_abi::status::Error;
    if chunk == 0 {
        return Err(Error::InvalidArgument.into_raw());
    }
    read(length, maximum, |bytes| {
        let done = copy_extent(bytes, chunk, &mut copy)?;
        let mut probe = [0];
        if copy(length, &mut probe)? != 0 {
            return Err(Error::BackingFailure.into_raw());
        }
        Ok(done)
    })
}

fn copy_extent(
    bytes: &mut [u8],
    chunk: usize,
    copy: &mut impl FnMut(u64, &mut [u8]) -> Result<usize, u64>,
) -> Result<usize, u64> {
    use mnu_abi::status::Error;
    let mut done = 0;
    while done < bytes.len() {
        let count = chunk.min(bytes.len() - done);
        let copied = copy(done as u64, &mut bytes[done..done + count])?;
        if copied == 0 || copied > count {
            return Err(Error::BackingFailure.into_raw());
        }
        done += copied;
    }
    Ok(done)
}

/// カーソルやメタデータの権限を使わず位置指定で読み取る。短い読み取りも進捗として扱う。
/// 上限到達時はさらに 1 バイトを調べ、ちょうど収まった場合と切り詰めが必要な場合を区別する。
pub fn read_to_end(
    maximum: usize,
    chunk: usize,
    mut copy: impl FnMut(u64, &mut [u8]) -> Result<usize, u64>,
) -> Result<Vec<u8>, u64> {
    use mnu_abi::status::Error;
    if chunk == 0 {
        return Err(Error::InvalidArgument.into_raw());
    }
    let mut bytes = Vec::new();
    loop {
        let start = bytes.len();
        let offset = u64::try_from(start).map_err(|_| Error::LimitExceeded.into_raw())?;
        if start == maximum {
            let mut probe = [0];
            return match copy(offset, &mut probe)? {
                0 => Ok(bytes),
                1 => Err(Error::LimitExceeded.into_raw()),
                _ => Err(Error::BackingFailure.into_raw()),
            };
        }
        let count = chunk.min(maximum - start);
        if bytes.capacity() - start < count {
            let capacity = bytes.capacity().max(chunk).saturating_mul(2).min(maximum);
            bytes
                .try_reserve_exact(capacity - start)
                .map_err(|_| Error::ResourceUnavailable.into_raw())?;
        }
        bytes.resize(start + count, 0);
        let copied = copy(offset, &mut bytes[start..])?;
        if copied > count {
            return Err(Error::BackingFailure.into_raw());
        }
        bytes.truncate(start + copied);
        if copied == 0 {
            return Ok(bytes);
        }
    }
}

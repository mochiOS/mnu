//! 自アドレス空間の RAM 観測と非共有匿名メモリの破棄。
use super::{current_pid, memory_range_is_mapped};
use mnu_abi::{status::Error, SUCCESS};

/// 呼び出し元の RAM の常駐状態を範囲を限定して調べる。対象ページを読み込まず、
/// 他プロセスを参照せず、物理アドレスも公開しない。出力のコピーは PROC 解放後に行い、
/// 出力先でのフォルトを許す。
/// 開始位置はページ境界、長さは非ゼロ。出力容量は切り上げたページ数と等しく最大 256。
/// 各バイトが観測時点の 1 ページの状態を表し、固定や将来の常駐は保証しない。
/// アクセス不能な末端ページでも保持された RAM は数える。
pub fn residency(address: u64, length: u64, output: u64, capacity: u64) -> u64 {
    if address & 4095 != 0 || length == 0 {
        return Error::InvalidArgument.into_raw();
    }
    if !crate::syscall::is_canonical_user_range(address, length) {
        return Error::InvalidAddress.into_raw();
    }
    let count = (length - 1) / 4096 + 1;
    if count > 256 || capacity != count {
        return Error::InvalidArgument.into_raw();
    }
    let end = address + count * 4096;
    let Some(pid) = current_pid() else {
        return Error::NotReady.into_raw();
    };
    let mut snapshot = [0u8; 256];
    let output_bytes = &mut snapshot[..count as usize];
    let observed = crate::task::with_process(pid, |process| {
        observe_pages(process, address, end, output_bytes)
    });
    match observed {
        Some(Ok(())) => crate::syscall::copy_to_user_native(output, output_bytes)
            .map_or_else(Error::into_raw, |()| count),
        Some(Err(error)) => error.into_raw(),
        None => Error::NotReady.into_raw(),
    }
}

fn observe_pages(
    process: &crate::task::Process,
    address: u64,
    end: u64,
    snapshot: &mut [u8],
) -> Result<(), Error> {
    let table = process.page_table().ok_or(Error::NotReady)?;
    if !memory_range_is_mapped(process, table, address, end) {
        return Err(Error::InvalidAddress);
    }

    for (index, byte) in snapshot.iter_mut().enumerate() {
        let page = address + index as u64 * 4096;
        let resident = crate::mem::paging::user_page_is_resident(table, page)
            || process
                .find_memory_region(page)
                .map(|region| region.backing_page_is_resident(page))
                .transpose()?
                .unwrap_or(false);
        *byte = u8::from(resident);
    }
    Ok(())
}

/// 既存の PTE 失効と TLB 確認応答の仕組みで RAM 参照を解放する。
/// 予約とアクセス方針は維持し、共有・ファイル・デバイスのマッピングは対象外とする。
/// 両端はページ境界に揃える。穴や非対応の裏付けがあるときに先頭部分だけを破棄しないよう、
/// 全範囲を検証してから失効させる。保存済みの匿名データは失効成功後にだけ初期化する。
/// アクセス方針の変更は別操作とする。
pub fn discard(address: u64, length: u64) -> u64 {
    use crate::mem::{mapping_revocation as transaction, mapping_revocation_native::Native};

    if address & 4095 != 0 || length & 4095 != 0 {
        return Error::InvalidArgument.into_raw();
    }
    if length == 0 {
        return SUCCESS;
    }
    if !crate::syscall::is_canonical_user_range(address, length) {
        return Error::InvalidAddress.into_raw();
    }
    let end = address + length;
    let Some(pid) = current_pid() else {
        return Error::NotReady.into_raw();
    };
    let result = crate::task::with_process_mut(pid, |process| -> Result<(), Error> {
        let table = process.page_table().ok_or(Error::NotReady)?;
        check_private_pages(process, address, end)?;
        crate::mem::mapping_admission::check_native(process.memory_regions(), address, end)?;
        // 安全性：失効、他 CPU の TLB 確認応答、RAM 参照解放が終わるまで
        // PROC がルートを保持し、他の PTE 書き込みを排除する。
        let mut backend = unsafe { Native::for_process(process, true) };
        transaction::revoke([(table, address, end)], &mut backend).map_err(
            |error| match error {
                transaction::Error::InvalidRange => Error::InvalidArgument,
                transaction::Error::Allocation => Error::ResourceUnavailable,
                transaction::Error::Backend(error) => error,
            },
        )?;

        clear_captured_bytes(process, address, end);
        Ok(())
    });
    match result {
        Some(Ok(())) => SUCCESS,
        Some(Err(error)) => error.into_raw(),
        None => Error::NotReady.into_raw(),
    }
}

fn check_private_pages(
    process: &crate::task::Process,
    address: u64,
    end: u64,
) -> Result<(), Error> {
    use crate::task::process::MemoryBacking;
    // 全ページが通常の非共有匿名領域に属する必要がある。
    // 追跡外の ELF ページ、DMA 領域、MMIO マッピングは認めない。
    let mut cursor = address;
    while cursor < end {
        let region = process
            .find_memory_region(cursor)
            .ok_or(Error::InvalidAddress)?;
        if region.is_shared() || !matches!(region.backing(), MemoryBacking::Anonymous { .. }) {
            return Err(Error::Unsupported);
        }
        cursor = region.end().ok_or(Error::InvalidAddress)?.min(end);
    }
    Ok(())
}

fn clear_captured_bytes(process: &mut crate::task::Process, address: u64, end: u64) {
    use crate::task::process::MemoryBacking;
    // 次回のフォルトで破棄前の内容が復元されないようにする。
    // 失効後の処理では領域確保も失敗も起きない。
    for region in process.memory_regions_mut() {
        let start = address.max(region.start());
        let limit = end.min(region.end().unwrap_or(0));
        if start >= limit {
            continue;
        }
        let offset = (start - region.start()) as usize;
        let count = (limit - start) as usize;
        let MemoryBacking::Anonymous { data, .. } = region.backing_mut() else {
            continue;
        };
        let first = offset.min(data.len());
        let last = offset.saturating_add(count).min(data.len());
        data[first..last].fill(0);
    }
}

//! マッピングを一括で退避する。サイズ変更の確定までマッピングのロックを保持し、
//! 共有元のページの新規配置を排除する。
use alloc::vec::Vec;

pub(crate) trait Backend {
    type Page;
    type Error;
    /// 未配置の部分木を飛ばし、割り当て済みの末端を変更せずに探す。
    /// 現在はアクセスできなくてもフレームを所有するエントリーは含める。
    fn next_page(&mut self, table: u64, start: u64, end: u64) -> Result<Option<u64>, Self::Error>;
    /// フレームの所有権を保ってハードウェアの存在ビットだけを消す。失敗時はこのエントリーを変更しない。
    fn suspend(&mut self, table: u64, address: u64) -> Result<Option<Self::Page>, Self::Error>;
    fn restore(&mut self, page: Self::Page);
    /// 古い変換を保持しうる全 CPU の応答を待つ。
    fn synchronize(&mut self) -> Result<(), Self::Error>;
    /// 同期成功後に排他を維持したまま、退避したエントリーを消して保持中の参照を解放する。
    fn release(&mut self, page: Self::Page);
}

impl<B: Backend + ?Sized> Backend for &mut B {
    type Page = B::Page;
    type Error = B::Error;
    fn next_page(&mut self, table: u64, start: u64, end: u64) -> Result<Option<u64>, B::Error> {
        (**self).next_page(table, start, end)
    }
    fn suspend(&mut self, table: u64, address: u64) -> Result<Option<B::Page>, B::Error> {
        (**self).suspend(table, address)
    }
    fn restore(&mut self, page: B::Page) {
        (**self).restore(page);
    }
    fn synchronize(&mut self) -> Result<(), B::Error> {
        (**self).synchronize()
    }
    fn release(&mut self, page: B::Page) {
        (**self).release(page);
    }
}

/// 確定または取り消しまで、退避したマッピングと操作対象を保持する。
/// 途中で破棄した場合は所有権を復元してから参照を手放す。
/// 処理中はルートと排他を保持し、仮想メモリのロック解除や外部入出力待機を行わない。
#[must_use = "drop restores the original mappings; commit explicitly to release them"]
pub(crate) struct Suspension<B: Backend> {
    backend: B,
    pages: Vec<B::Page>,
}

impl<B: Backend> Drop for Suspension<B> {
    fn drop(&mut self) {
        while let Some(page) = self.pages.pop() {
            self.backend.restore(page);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error<E> {
    InvalidRange,
    Allocation,
    Backend(E),
}

/// 範囲はページ表の識別子、仮想開始アドレス、終端の順に指定する。
/// 編集前に計画と確保を終え、同期後の解放では領域確保や失敗しうる編集を行わない。
pub(crate) fn revoke<B: Backend>(
    ranges: impl IntoIterator<Item = (u64, u64, u64)>,
    backend: &mut B,
) -> Result<(), Error<B::Error>> {
    revoke_with(ranges, backend, || Ok(()))
}

/// 全変換の退避と他の CPU による無効化の確認後、フレームを解放する前に共有元を更新する。
/// 失敗時は共有元を変更せず、全マッピングを復元してエラーを返す。
///
/// 処理中はマッピングとページ配置の排他を保つ。領域確保と外部入出力は事前に済ませ、
/// 確定時はローカル状態だけを変更する。IPC 待ち、再入、退避済みのアドレスへのアクセスは禁止する。
pub(crate) fn revoke_with<B: Backend, T>(
    ranges: impl IntoIterator<Item = (u64, u64, u64)>,
    backend: &mut B,
    commit: impl FnOnce() -> Result<T, B::Error>,
) -> Result<T, Error<B::Error>> {
    Suspension::new(ranges, backend)?.commit_with(|_| commit())
}

fn checked_plan<E>(
    ranges: impl IntoIterator<Item = (u64, u64, u64)>,
) -> Result<Vec<(u64, u64, u64)>, Error<E>> {
    let mut plan = Vec::new();
    for (table, start, end) in ranges {
        if start >= end || table & 4095 != 0 || start & 4095 != 0 || end & 4095 != 0 {
            return Err(Error::InvalidRange);
        }
        plan.try_reserve(1).map_err(|_| Error::Allocation)?;
        plan.push((table, start, end));
    }
    // 同じエントリーの二重処理を防ぐ。異なるページ表で同じアドレスを使用することは許可する。
    plan.sort_unstable();
    if plan
        .windows(2)
        .any(|pair| pair[0].0 == pair[1].0 && pair[1].1 < pair[0].2)
    {
        return Err(Error::InvalidRange);
    }
    Ok(plan)
}

fn collect_pages<B: Backend>(
    backend: &mut B,
    table: u64,
    start: u64,
    end: u64,
    pages: &mut Vec<(u64, u64)>,
) -> Result<(), Error<B::Error>> {
    let mut cursor = start;
    while cursor < end {
        let Some(address) = backend
            .next_page(table, cursor, end)
            .map_err(Error::Backend)?
        else {
            break;
        };
        if address < cursor || address >= end || address & 4095 != 0 {
            return Err(Error::InvalidRange);
        }
        pages.try_reserve(1).map_err(|_| Error::Allocation)?;
        pages.push((table, address));
        cursor = address + 4096;
    }
    Ok(())
}

impl<B: Backend> Suspension<B> {
    /// 編集前に記録領域を確保し、対象の変換をすべて退避して無効化を確認してから所有権を渡す。
    pub(crate) fn new(
        ranges: impl IntoIterator<Item = (u64, u64, u64)>,
        mut backend: B,
    ) -> Result<Self, Error<B::Error>> {
        let plan = checked_plan(ranges)?;

        // 先に全対象を調べ、走査や確保の失敗時にページ表を変更しない。
        // 予約サイズによらず、割り当て済みの末端に応じた記録領域だけを確保する。
        let mut pages = Vec::new();
        for (table, start, end) in plan {
            collect_pages(&mut backend, table, start, end, &mut pages)?;
        }
        let mut suspended = Vec::new();
        suspended
            .try_reserve_exact(pages.len())
            .map_err(|_| Error::Allocation)?;
        let mut journal = Self {
            backend,
            pages: suspended,
        };
        for (table, address) in pages {
            journal.suspend_page(table, address)?;
        }
        if !journal.pages.is_empty() {
            journal.backend.synchronize().map_err(Error::Backend)?;
        }
        Ok(journal)
    }

    fn suspend_page(&mut self, table: u64, address: u64) -> Result<(), Error<B::Error>> {
        if let Some(page) = self
            .backend
            .suspend(table, address)
            .map_err(Error::Backend)?
        {
            self.pages.push(page);
        }
        Ok(())
    }

    /// 全変換の退避と同期が完了している。確定に失敗した場合は共有元を変更せず全エントリーを復元する。
    /// 確定処理と最終解放の両方で排他を保持する。
    pub(crate) fn commit_with<T>(
        mut self,
        commit: impl FnOnce(&mut B) -> Result<T, B::Error>,
    ) -> Result<T, Error<B::Error>> {
        let result = commit(&mut self.backend).map_err(Error::Backend)?;
        for page in self.pages.drain(..) {
            self.backend.release(page);
        }
        Ok(result)
    }
}

/// アドレスの加算をすべて検査してから共有元と重なる仮想範囲を選ぶ。サービス名やパスには依存しない。
pub(crate) fn virtual_overlap(
    virtual_start: u64,
    length: u64,
    backing_offset: u64,
    start: u64,
    end: u64,
) -> Result<Option<(u64, u64)>, ()> {
    if start > end {
        return Err(());
    }
    let mapping_end = backing_offset.checked_add(length).ok_or(())?;
    virtual_start.checked_add(length).ok_or(())?;
    let low = backing_offset.max(start);
    let high = mapping_end.min(end);
    if low >= high {
        return Ok(None);
    }
    Ok(Some((
        virtual_start + (low - backing_offset),
        virtual_start + (high - backing_offset),
    )))
}

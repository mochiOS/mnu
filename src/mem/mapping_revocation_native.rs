//! プロセス表とマッピングのロック中にだけ使用するページ表操作。
use super::{mapping_revocation::Backend, paging, tlb_shootdown};
use mnu_abi::status::Error;

pub(crate) struct Native<'a> {
    // 退避から同期完了まで参照を保つ。
    roots: Roots<'a>,
    release_frames: bool,
}

enum Roots<'a> {
    All(
        &'a crate::task::process::ProcessTable,
        &'a [alloc::sync::Arc<super::detached_roots::Root>],
    ),
    One(&'a crate::task::process::Process),
    Targets {
        _table: &'a crate::task::process::ProcessTable,
        targets: &'a super::mapping_targets::Targets,
    },
}

impl<'a> Native<'a> {
    pub(crate) fn owns_ram_frames(&self) -> bool {
        self.release_frames
    }

    fn owns(&self, table: u64, start: u64, end: u64) -> bool {
        match self.roots {
            Roots::All(table_guard, roots) => {
                table_guard
                    .iter()
                    .any(|process| process.page_table() == Some(table))
                    || roots
                        .iter()
                        .any(|root| !root.published() && root.table() == table)
            }
            Roots::One(process) => process.page_table() == Some(table),
            Roots::Targets { targets, .. } => targets.contains(table, start, end),
        }
    }
    /// # 安全性
    /// 復元または解放の完了までマッピングをロックし、対象テーブルを保持してすべての変更を排除する。
    pub(crate) unsafe fn new(table: &'a crate::task::process::ProcessTable) -> Self {
        Self {
            roots: Roots::All(table, &[]),
            release_frames: true,
        }
    }

    /// # 安全性
    /// 作成時と同じ排他条件を守り、退避した全エントリーの処理が終わるまで未公開ルートを保持する。
    pub(crate) unsafe fn with_detached(
        table: &'a crate::task::process::ProcessTable,
        roots: &'a [alloc::sync::Arc<super::detached_roots::Root>],
    ) -> Self {
        Self {
            roots: Roots::All(table, roots),
            release_frames: true,
        }
    }

    /// # 安全性
    /// 対象が使用を終えたルートを保持していても、処理中は仮想メモリのロックが必要。
    pub(crate) unsafe fn for_targets(
        table: &'a crate::task::process::ProcessTable,
        targets: &'a super::mapping_targets::Targets,
    ) -> Self {
        Self {
            roots: Roots::Targets {
                _table: table,
                targets,
            },
            release_frames: true,
        }
    }

    /// # 安全性
    /// ロックで対象プロセスのマッピングを保護する。RAM フレームを所有する場合だけ解放を指定する。
    pub(crate) unsafe fn for_process(
        process: &'a crate::task::process::Process,
        release_frames: bool,
    ) -> Self {
        Self {
            roots: Roots::One(process),
            release_frames,
        }
    }
}

impl Backend for Native<'_> {
    type Page = paging::SuspendedUserPage;
    type Error = Error;

    fn next_page(&mut self, table: u64, start: u64, end: u64) -> Result<Option<u64>, Error> {
        if !self.owns(table, start, end) {
            return Err(Error::InvalidAddress);
        }
        // マッピングのロックによって全ての書き込みと破棄を排除している。
        unsafe { paging::next_user_page_entry(table, start, end) }
            .map_err(|_| Error::InvalidAddress)
    }

    fn suspend(&mut self, table: u64, address: u64) -> Result<Option<Self::Page>, Error> {
        // 指定アドレスを走査する前に、ロック中のプロセス表で保持しているアドレス空間に属することを確認する。
        if !address
            .checked_add(4096)
            .is_some_and(|end| self.owns(table, address, end))
        {
            return Err(Error::InvalidAddress);
        }
        // 呼び出し元がプロセス表をロックし、変更、ページ例外、破棄を排除している。
        unsafe { paging::suspend_user_page(table, address) }.map_err(|_| Error::InvalidAddress)
    }

    fn restore(&mut self, page: Self::Page) {
        // 退避時から同じテーブルとマッピングのロックを保持している。
        unsafe {
            page.restore();
        }
    }

    fn synchronize(&mut self) -> Result<(), Error> {
        tlb_shootdown::invalidate_all().map_err(|_| Error::BackingFailure)
    }

    fn release(&mut self, page: Self::Page) {
        // 全 CPU の同期成功後に限り呼ばれる。プロセス表の参照がページ表のエントリーを保持している。
        if self.release_frames {
            unsafe { page.release() };
        } else {
            unsafe { page.detach() };
        }
    }
}

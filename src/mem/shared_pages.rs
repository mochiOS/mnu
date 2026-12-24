use alloc::collections::BTreeMap;
use alloc::sync::Arc;

/// プロセスの仮想アドレスから独立し、資源が所有するページ群。
/// 操作はメモリオブジェクトのロックで直列化する。オブジェクトやハンドルが
/// 破棄されてもページ参照が残っている間は実体を保持する。
pub(crate) struct SharedPages<Page> {
    length: u64,
    page_bytes: u64,
    maximum_pages: u64,
    pages: BTreeMap<u64, Arc<Page>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SizeError {
    Invalid,
    LimitExceeded,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PageError<Error> {
    OutOfBounds,
    Allocation(Error),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResizeError<Error> {
    Size(SizeError),
    Preparation(Error),
    Revocation(Error),
}

/// スタック上で一度だけ消費できる確定権。VM 管理側は呼び出し前に変換を停止し、
/// 保持した PTE の復元は戻った後に行う。確定時にメモリ確保や外部 I/O は行わない。
/// 管理側がエラーを返せるのは確定権を消費する前だけ。
pub(crate) struct ResizeCommit<'a> {
    run: &'a mut dyn FnMut(),
}

pub(crate) struct ResizeCommitted<'a>(core::marker::PhantomData<&'a mut ()>);

impl<'a> ResizeCommit<'a> {
    pub(crate) fn commit(self) -> ResizeCommitted<'a> {
        (self.run)();
        ResizeCommitted(core::marker::PhantomData)
    }
}

impl<Page> SharedPages<Page> {
    /// 論理長はバイト単位で、実体はページ単位で遅延割り当てする。作成時の上限を維持する。
    pub(crate) fn new_bytes(
        length: u64,
        page_bytes: u64,
        maximum_pages: u64,
    ) -> Result<Self, SizeError> {
        super::byte_extent::plan(0, length, page_bytes, maximum_pages)?;
        Ok(Self {
            length,
            page_bytes,
            maximum_pages,
            pages: BTreeMap::new(),
        })
    }

    /// 固定長のネイティブオブジェクトはページ単位とする。確保前に作成者の上限を検査し、
    /// 未検証のサイズ切り上げは行わない。
    pub(crate) fn new(length: u64, page_bytes: u64, maximum_pages: u64) -> Result<Self, SizeError> {
        if length == 0 {
            return Err(SizeError::Invalid);
        }
        Self::new_resizable(length, page_bytes, maximum_pages)
    }

    /// サイズ変更可能な場合は空の実体を許す。固定長は空にできない。バイト単位なら new_bytes を使う。
    pub(crate) fn new_resizable(
        length: u64,
        page_bytes: u64,
        maximum_pages: u64,
    ) -> Result<Self, SizeError> {
        if !page_bytes.is_power_of_two() || length % page_bytes != 0 {
            return Err(SizeError::Invalid);
        }
        if length / page_bytes > maximum_pages {
            return Err(SizeError::LimitExceeded);
        }
        Ok(Self {
            length,
            page_bytes,
            maximum_pages,
            pages: BTreeMap::new(),
        })
    }

    pub(crate) fn length(&self) -> u64 {
        self.length
    }

    /// ページ番号の昇順で返す。借用中は所有者が実体をロックしているため、
    /// スナップショット用に追加でページを固定する必要はない。
    pub(crate) fn resident_pages(&self) -> impl Iterator<Item = (u64, &Page)> {
        self.pages
            .iter()
            .map(|(&index, page)| (index, page.as_ref()))
    }

    /// 配置状況の参照のみで、ページの確保や複製は行わない。
    pub(crate) fn is_resident(&self, index: u64) -> bool {
        self.pages.contains_key(&index)
    }

    pub(crate) fn contains_range(&self, offset: u64, length: u64) -> bool {
        offset
            .checked_add(length)
            .is_some_and(|end| end <= self.length)
    }

    /// オブジェクトのロックでフォルトやページ配置と直列化する。
    /// 縮小で実体を切り離す前に VM 管理側が [新しい長さ, 元の長さ) の全マッピングを
    /// 他 CPU の TLB も含めて無効化する。失敗時は実体の所有権も長さも変えない。
    /// 拡張時には保持するページの既存マッピングを置き換えない。
    pub(crate) fn resize_with<Error>(
        &mut self,
        length: u64,
        revoke: impl FnOnce(u64, u64) -> Result<(), Error>,
    ) -> Result<(), ResizeError<Error>> {
        if length % self.page_bytes != 0 || self.length % self.page_bytes != 0 {
            return Err(ResizeError::Size(SizeError::Invalid));
        }
        self.resize_bytes_with(length, |_, _| Ok(()), revoke, |_, _| {})
    }

    /// 内容を変更せずに境界へのアクセスを準備し、別名マッピングを無効化してから確実にゼロ化する。
    /// 三つのコールバックを通じてフォルト、入出力、サイズ変更をオブジェクトのロックで排他する。
    pub(crate) fn resize_bytes_with<Token, Error>(
        &mut self,
        length: u64,
        prepare: impl FnOnce(&Page, core::ops::Range<u64>) -> Result<Token, Error>,
        revoke: impl FnOnce(u64, u64) -> Result<(), Error>,
        zero: impl FnOnce(&Page, Token),
    ) -> Result<(), ResizeError<Error>> {
        self.resize_bytes_transaction(
            length,
            prepare,
            |start, end, commit| {
                revoke(start, end)?;
                Ok(commit.commit())
            },
            zero,
        )
    }

    fn prepare_boundary<Token, Error>(
        &self,
        range: Option<core::ops::Range<u64>>,
        prepare: impl FnOnce(&Page, core::ops::Range<u64>) -> Result<Token, Error>,
    ) -> Result<Option<(Arc<Page>, Token)>, ResizeError<Error>> {
        let Some(range) = range else { return Ok(None) };
        let index = range.start / self.page_bytes;

        // 未配置のページは後でゼロ初期化されるため、ここでの確保は不要。
        let Some(page) = self.pages.get(&index) else {
            return Ok(None);
        };
        let base = index * self.page_bytes;
        let token = prepare(page, (range.start - base)..(range.end - base))
            .map_err(ResizeError::Preparation)?;
        Ok(Some((page.clone(), token)))
    }

    fn remove_tail(&mut self, capacity: u64) {
        let first_removed = capacity / self.page_bytes;
        // 無効化後に別の木を確保しない。ここの Arc を削除しても、
        // 準備中のページや別の所有者が保持する実体は解放されない。
        while self
            .pages
            .last_key_value()
            .is_some_and(|(&index, _)| index >= first_removed)
        {
            drop(self.pages.pop_last());
        }
    }

    pub(crate) fn resize_bytes_transaction<Token, Error>(
        &mut self,
        length: u64,
        prepare: impl FnOnce(&Page, core::ops::Range<u64>) -> Result<Token, Error>,
        coordinate: impl for<'a> FnOnce(
            u64,
            u64,
            ResizeCommit<'a>,
        ) -> Result<ResizeCommitted<'a>, Error>,
        zero: impl FnOnce(&Page, Token),
    ) -> Result<(), ResizeError<Error>> {
        let plan =
            super::byte_extent::plan(self.length, length, self.page_bytes, self.maximum_pages)
                .map_err(ResizeError::Size)?;
        let boundary = self.prepare_boundary(plan.zero, prepare)?;

        let invalidation = plan.invalidate;
        let mut action = Some(move || {
            if let Some((page, token)) = boundary {
                zero(&page, token);
            }
            if length < self.length {
                self.remove_tail(plan.capacity);
            }
            self.length = plan.length;
        });
        let mut run = || {
            // ResizeCommit は複製できず自身を消費するため、クロージャをヒープに置かず一度だけ実行できる。
            if let Some(action) = action.take() {
                action();
            }
        };
        let commit = ResizeCommit { run: &mut run };
        match invalidation {
            Some(range) => {
                let _ =
                    coordinate(range.start, range.end, commit).map_err(ResizeError::Revocation)?;
            }
            None => {
                let _ = commit.commit();
            }
        }
        Ok(())
    }

    /// 割り当て側は初期化を完了した所有ページを返す。失敗時は未配置のままにし、
    /// 次のフォルトで未初期化部分や再利用前の内容を見せずに再試行できるようにする。
    pub(crate) fn page_or_try_insert<Error>(
        &mut self,
        index: u64,
        allocate: impl FnOnce() -> Result<Page, Error>,
    ) -> Result<Arc<Page>, PageError<Error>> {
        let count = self.length / self.page_bytes + u64::from(self.length % self.page_bytes != 0);
        if index >= count {
            return Err(PageError::OutOfBounds);
        }
        use alloc::collections::btree_map::Entry;
        match self.pages.entry(index) {
            Entry::Occupied(entry) => Ok(entry.get().clone()),
            Entry::Vacant(entry) => {
                let page = Arc::new(allocate().map_err(PageError::Allocation)?);
                Ok(entry.insert(page).clone())
            }
        }
    }
}

//! 共有元の変更を反映し、退避したマッピングを処理する。仮想メモリのロックはページ表と管理情報の操作中だけ保持する。
//! 外部のサイズ変更では全対象を退避し、結果が不明なまま所有者が消えた場合は共有元を隔離する。
//! キャッシュ更新ではロック外で書き戻し、失敗時に変更済みのマッピングを復元できる。
use super::{
    mapping_targets::Targets,
    paging, tlb_shootdown,
    vm_object::{ObjectKey, PreparedExtent, PreparedRefresh, VmObject},
};
use crate::task::{
    deferred::{Deferred, Queue, Ticket},
    process,
};
use alloc::{sync::Arc, vec::Vec};
use mnu_abi::status::Error;

struct Page {
    record: paging::RecordedUserPage,
    zero: Option<(u64, usize)>,
    affected: bool,
}

struct Work {
    pages: Vec<Page>,
    // 記録をすべて処理するまでルートと共有元を保持できるよう、フィールドの破棄順を保つ。
    // このモジュールでは処理途中の状態を破棄しない。
    targets: Targets,
    extent: PreparedBacking,
    publication: Publication,
    external: bool,
}

// ルートとページ表の後処理は共通。キャッシュの書き戻しは既存の範囲だけを扱うため、
// 失敗しても変更済みのマッピングを復元できる。
enum PreparedBacking {
    Extent(PreparedExtent),
    Refresh(PreparedRefresh),
}

impl PreparedBacking {
    fn is_refresh(&self) -> bool {
        matches!(self, Self::Refresh(_))
    }
    fn revocation(&self) -> Option<(u64, u64)> {
        match self {
            Self::Extent(owner) => owner.revocation(),
            Self::Refresh(owner) => Some(owner.range()),
        }
    }
    fn boundary(&self) -> u64 {
        match self {
            Self::Extent(owner) => owner.boundary(),
            Self::Refresh(_) => 0,
        }
    }
    fn preflight(&mut self) -> Result<(), u64> {
        match self {
            Self::Extent(owner) => owner.preflight(),
            Self::Refresh(owner) => owner.preflight(),
        }
    }
    fn publish(&mut self) -> Result<(), u64> {
        match self {
            Self::Extent(owner) => owner.publish(),
            Self::Refresh(owner) => owner.publish(),
        }
    }
    fn mark_unavailable(&self) -> Result<(), u64> {
        match self {
            Self::Extent(owner) => {
                owner.mark_unavailable();
                Ok(())
            }
            Self::Refresh(_) => Err(Error::InvalidArgument.into_raw()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Publication {
    Prepared,
    InFlight,
    Unchanged,
    Unavailable,
    Requested,
    Published,
}

static PENDING: Queue<Option<Work>> = Queue::new();

#[must_use = "drop schedules cancellation or completion without taking the VM lock"]
pub(crate) struct ExtentTransaction {
    owner: Option<Deferred<'static, Option<Work>>>,
}

impl ExtentTransaction {
    /// 呼び出し元が資源への権限を確認した後に行う内部更新。ユーザーアドレスを持ち越さない。
    pub(crate) fn prepare_refresh(object: &VmObject, start: u64, length: u64) -> Result<Self, u64> {
        Self::prepare_backing(object.object_key(), false, || {
            object
                .prepare_refresh(start, length)
                .map(PreparedBacking::Refresh)
        })
    }

    /// 全共有マッピングを退避し、すべての CPU から応答を受けた後に呼ぶ。
    /// ルートと共有元の予約を保ったまま仮想メモリのロックを外し、失敗時は変更内容と復元に必要な記録を残す。
    pub(crate) fn writeback_refresh(&mut self) -> Result<(), u64> {
        let owner = self
            .owner
            .as_mut()
            .ok_or(Error::InvalidArgument.into_raw())?;
        let work = owner
            .value_mut()
            .as_mut()
            .ok_or(Error::InvalidArgument.into_raw())?;
        if work.external || work.publication != Publication::Prepared || !work.extent.is_refresh() {
            return Err(Error::InvalidArgument.into_raw());
        }
        process::with_mapping_table(|_| work.check_pages())?;
        match &mut work.extent {
            PreparedBacking::Refresh(refresh) => refresh.writeback(),
            PreparedBacking::Extent(_) => Err(Error::InvalidArgument.into_raw()),
        }
    }

    /// 内部処理専用。プロセス番号、パス、プロバイダーの識別情報から権限を推測しない。
    /// 外部からの要求では作成前に資源の操作権限を確認する。
    pub(crate) fn prepare(object: &VmObject, old_length: u64, length: u64) -> Result<Self, u64> {
        Self::prepare_with_scope(object, old_length, length, false)
    }

    /// 外部操作の前に変更対象外の先頭部分も含めて全マッピングを退避する。
    /// 外部操作の開始までは取り消せる。この処理で呼び出し元に権限は付与しない。
    pub(crate) fn prepare_external(
        object: &VmObject,
        old_length: u64,
        length: u64,
    ) -> Result<Self, u64> {
        Self::prepare_with_scope(object, old_length, length, true)
    }

    fn prepare_with_scope(
        object: &VmObject,
        old_length: u64,
        length: u64,
        external: bool,
    ) -> Result<Self, u64> {
        Self::prepare_extent(object.object_key(), external, || {
            object.prepare_extent(old_length, length, |bytes| {
                Arc::try_new(bytes).map_err(|_| Error::ResourceUnavailable.into_raw())
            })
        })
    }

    /// 受信ハンドルの所有権を検査した後に限り呼ぶ。識別子だけでは更新できない。
    pub(crate) fn prepare_provider(
        key: ObjectKey,
        old_length: u64,
        length: u64,
    ) -> Result<Self, u64> {
        Self::prepare_extent(key, true, || {
            PreparedExtent::prepare_provider(key, old_length, length, |bytes| {
                Arc::try_new(bytes).map_err(|_| Error::ResourceUnavailable.into_raw())
            })
        })
    }

    pub(crate) fn prepare_admitted(
        guard: super::vm_object::ProviderIoGuard,
        old_length: u64,
        length: u64,
    ) -> Result<Self, u64> {
        Self::prepare_extent(guard.key(), true, || {
            PreparedExtent::prepare_admitted(guard, old_length, length, |bytes| {
                Arc::try_new(bytes).map_err(|_| Error::ResourceUnavailable.into_raw())
            })
        })
    }

    fn prepare_extent(
        key: ObjectKey,
        external: bool,
        prepare: impl FnOnce() -> Result<PreparedExtent, u64>,
    ) -> Result<Self, u64> {
        Self::prepare_backing(key, external, || prepare().map(PreparedBacking::Extent))
    }

    fn prepare_backing(
        key: ObjectKey,
        external: bool,
        prepare: impl FnOnce() -> Result<PreparedBacking, u64>,
    ) -> Result<Self, u64> {
        // 準備中の失敗でも取り消せるよう、編集前に記録用の領域を確保する。
        let ticket = Ticket::new(None).map_err(|_| Error::ResourceUnavailable.into_raw())?;
        let mut owner = ticket.defer_on_drop(&PENDING);
        process::with_mapping_table(|table| {
            let extent = prepare()?;
            let (start, end) = extent.revocation().unwrap_or((0, 0));
            let affected = external
                .then(|| Targets::capture(table, key, start, end, extent.boundary()))
                .transpose()
                .map_err(mnu_abi::status::Error::into_raw)?;
            let (low, high) = if external {
                (0, u64::MAX & !4095)
            } else {
                (start, end)
            };
            let targets = if extent.is_refresh() {
                Targets::capture_shared(table, key, low, high)
            } else {
                Targets::capture(table, key, low, high, extent.boundary())
            }
            .map_err(mnu_abi::status::Error::into_raw)?;
            let locations = collect_locations(&targets, affected.as_ref())?;

            let mut pages = Vec::new();
            pages
                .try_reserve_exact(locations.len())
                .map_err(|_| Error::ResourceUnavailable.into_raw())?;
            *owner.value_mut() = Some(Work {
                pages,
                targets,
                extent,
                publication: Publication::Prepared,
                external,
            });
            let work = owner
                .value_mut()
                .as_mut()
                .ok_or(Error::InvalidArgument.into_raw())?;
            work.suspend(locations)
        })?;
        Ok(Self { owner: Some(owner) })
    }

    /// 外部操作の発行前に結果が未確定であることを記録する。操作中は仮想メモリをロックしない。
    /// 開始後に所有者が消えた場合は退避した全マッピングを破棄する。
    pub(crate) fn begin_external(&mut self) -> Result<(), u64> {
        let owner = self
            .owner
            .as_mut()
            .ok_or(Error::InvalidArgument.into_raw())?;
        process::with_mapping_table(|_| {
            let work = owner
                .value_mut()
                .as_mut()
                .ok_or(Error::InvalidArgument.into_raw())?;
            work.begin_external()
        })
    }

    /// 入出力エラーだけでは変更の有無は分からない。所有者が変更なしと確認した結果を再試行時にも保つ。
    pub(crate) fn confirm_unchanged(&mut self) -> Result<(), u64> {
        let owner = self
            .owner
            .as_mut()
            .ok_or(Error::InvalidArgument.into_raw())?;
        process::with_mapping_table(|_| {
            let work = owner
                .value_mut()
                .as_mut()
                .ok_or(Error::InvalidArgument.into_raw())?;
            work.confirm_unchanged()
        })?;
        self.release_completed();
        Ok(())
    }

    /// ローカルでの反映に失敗しても予約を保持する。キャッシュ反映後は再試行や所有者の破棄時にも
    /// 新しい範囲への移行を完了し、削除済みのマッピングは復元しない。
    pub(crate) fn publish_local(&mut self) -> Result<(), u64> {
        self.finish(false)
    }

    /// キャッシュやページ表の検査前に、撤回できない反映要求を記録する。
    /// 失敗や所有者の破棄時も反映を再試行し、旧範囲へ戻さない。
    /// 外部入出力の結果は呼び出し側で確定させる。プロバイダーの更新には所有者確認後に専用の反映要求を使う。
    pub(crate) fn request_publication(&mut self) -> Result<(), u64> {
        self.finish(true)
    }

    /// プロバイダーの更新では外部操作の開始を明示する。ローカル反映で代用しない。
    pub(crate) fn request_external_publication(&mut self) -> Result<(), u64> {
        let owner = self
            .owner
            .as_mut()
            .ok_or(Error::InvalidArgument.into_raw())?;
        let work = owner
            .value_mut()
            .as_ref()
            .ok_or(Error::InvalidArgument.into_raw())?;
        if !work.external
            || !matches!(
                work.publication,
                Publication::InFlight | Publication::Requested | Publication::Published
            )
        {
            return Err(Error::InvalidArgument.into_raw());
        }
        self.finish(true)
    }

    fn finish(&mut self, request_publication: bool) -> Result<(), u64> {
        let owner = self
            .owner
            .as_mut()
            .ok_or(Error::InvalidArgument.into_raw())?;
        process::with_mapping_table(|_| {
            let work = owner
                .value_mut()
                .as_mut()
                .ok_or(Error::InvalidArgument.into_raw())?;
            work.finish(request_publication)
        })?;
        self.release_completed();
        Ok(())
    }

    fn release_completed(&mut self) {
        // ページ表の処理は完了済み。ルートやプロバイダーの破棄で別の後処理が走るためロック外で保持を解く。
        if let Some(owner) = self.owner.take() {
            drop(owner.into_ticket());
        }
    }
}

struct Location {
    root: u64,
    address: u64,
    affected: bool,
}

// 対象ルートを保持し、マッピングのロックと共有元の予約でページ表の変更を排除する。
fn collect_locations(targets: &Targets, affected: Option<&Targets>) -> Result<Vec<Location>, u64> {
    let mut locations = Vec::new();
    for (root, start, end) in targets.ranges() {
        collect_range(&mut locations, root, start, end, affected)?;
    }
    Ok(locations)
}

fn collect_range(
    locations: &mut Vec<Location>,
    root: u64,
    mut cursor: u64,
    end: u64,
    affected: Option<&Targets>,
) -> Result<(), u64> {
    while cursor < end {
        let Some(address) = (unsafe { paging::next_user_page_entry(root, cursor, end) })
            .map_err(|_| Error::BackingFailure.into_raw())?
        else {
            break;
        };
        if address < cursor || address >= end || address & 4095 != 0 {
            return Err(Error::BackingFailure.into_raw());
        }

        locations
            .try_reserve(1)
            .map_err(|_| Error::ResourceUnavailable.into_raw())?;
        let affected =
            affected.is_none_or(|targets| targets.contains(root, address, address + 4096));
        locations.push(Location {
            root,
            address,
            affected,
        });
        cursor = address + 4096;
    }
    Ok(())
}

impl Work {
    fn suspend(&mut self, locations: Vec<Location>) -> Result<(), u64> {
        for location in locations {
            self.suspend_page(location)?;
        }
        if !self.pages.is_empty() {
            tlb_shootdown::invalidate_all().map_err(|_| Error::BackingFailure.into_raw())?;
        }

        // 排他を解除する前にキャッシュのアドレスやバッファを検査する。
        self.extent.preflight()
    }

    fn suspend_page(&mut self, location: Location) -> Result<(), u64> {
        let Location {
            root,
            address,
            affected,
        } = location;
        // 対象ルートの保持と共有元の予約はページの列挙時から継続している。
        let Some(page) = (unsafe { paging::suspend_user_page(root, address) })
            .map_err(|_| Error::BackingFailure.into_raw())?
        else {
            return Ok(());
        };

        // 以降の検査に失敗しても復元できるよう、確保済みの領域へ先に記録する。
        self.pages.push(Page {
            record: page.into_record(),
            zero: None,
            affected,
        });
        let page = self
            .pages
            .last_mut()
            .ok_or(Error::InvalidArgument.into_raw())?;
        let boundary = self
            .targets
            .preserved()
            .iter()
            .find(|boundary| affected && boundary.table == root && boundary.address == address);
        if let Some(boundary) = boundary {
            page.zero = Some(
                page.record
                    .suffix_address(boundary.zero_from)
                    .map_err(|_| Error::BackingFailure.into_raw())?,
            );
        }
        Ok(())
    }

    fn check_pages(&self) -> Result<(), u64> {
        if !self.pages.iter().all(|page| self.current(page)) {
            return Err(Error::BackingFailure.into_raw());
        }
        Ok(())
    }

    fn begin_external(&mut self) -> Result<(), u64> {
        if !self.external || self.publication != Publication::Prepared {
            return Err(Error::InvalidArgument.into_raw());
        }
        self.check_pages()?;
        self.extent.preflight()?;
        self.publication = Publication::InFlight;
        Ok(())
    }

    fn confirm_unchanged(&mut self) -> Result<(), u64> {
        if !matches!(
            self.publication,
            Publication::InFlight | Publication::Unchanged
        ) {
            return Err(Error::InvalidArgument.into_raw());
        }
        self.publication = Publication::Unchanged;
        self.resolve()
    }

    fn finish(&mut self, request_publication: bool) -> Result<(), u64> {
        if (request_publication && self.extent.is_refresh())
            || self.publication == Publication::Unchanged
            || (self.publication == Publication::InFlight && !request_publication)
        {
            return Err(Error::InvalidArgument.into_raw());
        }
        if self.publication == Publication::Unavailable {
            return Err(Error::BackingFailure.into_raw());
        }
        if request_publication
            && matches!(
                self.publication,
                Publication::Prepared | Publication::InFlight
            )
        {
            self.publication = Publication::Requested;
        }

        self.publish_cache()?;
        self.resolve()
    }

    fn publish_cache(&mut self) -> Result<(), u64> {
        if self.publication == Publication::Published {
            return Ok(());
        }
        self.check_pages()?;
        self.extent.publish()?;
        self.publication = Publication::Published;
        Ok(())
    }

    fn progress(&mut self) -> Result<(), u64> {
        match self.publication {
            Publication::InFlight => {
                // 全対象を退避し、全 CPU から変換の無効化を確認した外部操作だけがこの状態に入る。
                self.extent.mark_unavailable()?;
                self.publication = Publication::Unavailable;
                self.resolve()
            }
            Publication::Prepared | Publication::Unchanged | Publication::Unavailable => {
                self.resolve()
            }
            Publication::Requested | Publication::Published => {
                self.publish_cache()?;
                self.resolve()
            }
        }
    }

    // 仮想メモリの排他中に呼ぶ。予約とルートの保持は継続している。
    fn current(&self, page: &Page) -> bool {
        let (root, address) = page.record.location();
        address.checked_add(4096).is_some_and(|end| self.targets.contains(root, address, end))
            // 仮想メモリのロックと対象ルートの保持、共有元の予約によって参照先は固定されている。
            && unsafe { page.record.is_current() }
    }

    fn resolve(&mut self) -> Result<(), u64> {
        let published = match self.publication {
            Publication::Prepared | Publication::Unchanged | Publication::Unavailable => false,
            Publication::Published => true,
            // 結果が不明な操作や撤回できない反映要求を取り消しとして扱わない。
            Publication::InFlight | Publication::Requested => {
                return Err(Error::NotReady.into_raw());
            }
        };
        while let Some(page) = self.pages.pop() {
            self.resolve_page(page, published)?;
        }
        Ok(())
    }

    fn resolve_page(&mut self, page: Page, published: bool) -> Result<(), u64> {
        if !self.current(&page) {
            self.pages.push(page);
            return Err(Error::BackingFailure.into_raw());
        }

        // 物理アドレスは変換の無効化前に検査済み。取り消し時には末尾を消去しない。
        if published {
            page.zero_suffix();
        }
        let Page {
            record,
            zero,
            affected,
        } = page;
        let restore = self.publication != Publication::Unavailable
            && (!published || !affected || zero.is_some());

        // ルートを保持したまま排他中に処理する。解放は全 CPU の応答後に限る。
        let result = if restore {
            unsafe { record.try_restore() }
        } else {
            unsafe { record.try_release() }
        };
        if let Err(record) = result {
            self.pages.push(Page {
                record,
                zero,
                affected,
            });
            return Err(Error::BackingFailure.into_raw());
        }
        Ok(())
    }
}

impl Page {
    fn zero_suffix(&self) {
        let Some((start, length)) = self.zero else {
            return;
        };
        for offset in 0..length {
            unsafe {
                core::ptr::write_volatile((start + offset as u64) as *mut u8, 0);
            }
        }
    }
}

/// キューから取り出した後で仮想メモリにアクセスし、ロック外で資源を解放する。
/// ロックを取得できない場合やページ表の処理に失敗した場合は元の予約を再利用する。
pub(crate) fn flush() {
    let mut batch = PENDING.take();
    while let Some(mut ticket) = batch.pop() {
        let complete = match ticket.value_mut().as_mut() {
            None => true,
            Some(work) => process::try_with_mapping_table(|_| work.progress())
                .is_some_and(|result| result.is_ok()),
        };
        if !complete {
            PENDING.push(ticket);
        }
        // 仮想メモリのロックを外してから処理済みの記録を破棄する。
    }
}

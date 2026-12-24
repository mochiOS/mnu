//! 仮想メモリのロック中にサイズ変更の対象を選択する。ルートの保持は物理テーブルの寿命だけを保証する。
//! エントリーへのアクセスにはロックを、ロックを外す間も共有元の予約を必要とする。
use super::{
    mapping_preservation_native::PreservedPage, mapping_revocation::virtual_overlap,
    root_lifetime::Pin, vm_object::ObjectKey,
};
use alloc::vec::Vec;
use mnu_abi::status::Error;

pub(crate) struct Targets {
    identity: ObjectKey,
    roots: Vec<(u64, Pin)>,
    ranges: Vec<(u64, u64, u64)>,
    preserved: Vec<PreservedPage>,
}

struct Selection {
    start: u64,
    end: u64,
    boundary: u64,
    shared_only: bool,
}

impl Targets {
    /// 呼び出し元がプロセス表をロックしている間に対象を取得する。検査や確保の失敗時はページ表と共有元を変更しない。
    pub(crate) fn capture(
        table: &crate::task::process::ProcessTable,
        identity: ObjectKey,
        start: u64,
        end: u64,
        boundary: u64,
    ) -> Result<Self, Error> {
        Self::capture_filtered(table, identity, start, end, boundary, false)
    }

    /// キャッシュ更新の対象は共有マッピングだけ。未公開のルートでも専用ページと書き込み時複製の内容を保つ。
    pub(crate) fn capture_shared(
        table: &crate::task::process::ProcessTable,
        identity: ObjectKey,
        start: u64,
        end: u64,
    ) -> Result<Self, Error> {
        Self::capture_filtered(table, identity, start, end, 0, true)
    }

    fn capture_filtered(
        table: &crate::task::process::ProcessTable,
        identity: ObjectKey,
        start: u64,
        end: u64,
        boundary: u64,
        shared_only: bool,
    ) -> Result<Self, Error> {
        if start > end || start & 4095 != 0 || end & 4095 != 0 {
            return Err(Error::InvalidArgument);
        }
        let mut targets = Self {
            identity,
            roots: Vec::new(),
            ranges: Vec::new(),
            preserved: Vec::new(),
        };
        if start == end {
            return Ok(targets);
        }
        let detached = super::detached_roots::snapshot().map_err(|_| Error::ResourceUnavailable)?;
        let selection = Selection {
            start,
            end,
            boundary,
            shared_only,
        };
        for root in &detached {
            targets.add_detached(root, &selection)?;
        }
        for process in table.iter() {
            let Some(root) = process.page_table() else {
                continue;
            };
            targets.add_regions(root, process.memory_regions(), &selection)?;
        }

        // 退避前に仮想範囲の所有権の重複を拒否する。
        targets.ranges.sort_unstable();
        if targets
            .ranges
            .windows(2)
            .any(|pair| pair[0].0 == pair[1].0 && pair[1].1 < pair[0].2)
        {
            return Err(Error::InvalidArgument);
        }
        Ok(targets)
    }

    fn add_detached(
        &mut self,
        root: &super::detached_roots::Root,
        selection: &Selection,
    ) -> Result<(), Error> {
        let identity = self.identity;
        let mappings = root.mappings().iter().filter(|mapping| {
            mapping.identity == identity && (!selection.shared_only || mapping.shared)
        });
        for mapping in mappings {
            self.add(
                root.table(),
                mapping.start,
                mapping.length,
                mapping.offset,
                selection,
            )?;
        }
        Ok(())
    }

    fn add_regions(
        &mut self,
        root: u64,
        regions: &[crate::task::MemoryRegion],
        selection: &Selection,
    ) -> Result<(), Error> {
        let identity = self.identity;
        let selected = regions.iter().filter(|region| {
            (!selection.shared_only || region.is_shared())
                && region
                    .backing()
                    .file_object()
                    .map(|object| object.object_key())
                    == Some(identity)
        });
        for region in selected {
            self.add(
                root,
                region.start(),
                region.len(),
                region.backing().file_offset(),
                selection,
            )?;
        }
        Ok(())
    }

    fn add(
        &mut self,
        table: u64,
        address: u64,
        length: u64,
        offset: u64,
        selection: &Selection,
    ) -> Result<(), Error> {
        let Selection {
            start,
            end,
            boundary,
            ..
        } = *selection;
        if table == 0
            || (table | address | length | offset) & 4095 != 0
            || !address
                .checked_add(length)
                .is_some_and(|end| end <= 0x0000_8000_0000_0000)
        {
            return Err(Error::InvalidArgument);
        }
        let Some((low, high)) = virtual_overlap(address, length, offset, start, end)
            .map_err(|_| Error::InvalidArgument)?
        else {
            return Ok(());
        };
        let preserved = PreservedPage::for_mapping(table, address, length, offset, boundary)?
            .filter(|page| page.address >= low && page.address < high);
        self.ranges
            .try_reserve(1)
            .map_err(|_| Error::ResourceUnavailable)?;
        if preserved.is_some() {
            self.preserved
                .try_reserve(1)
                .map_err(|_| Error::ResourceUnavailable)?;
        }
        if !self.roots.iter().any(|(root, _)| *root == table) {
            self.roots
                .try_reserve(1)
                .map_err(|_| Error::ResourceUnavailable)?;
            let pin =
                super::root_lifetime_native::pin(table).map_err(|_| Error::ResourceUnavailable)?;
            self.roots.push((table, pin));
        }
        self.ranges.push((table, low, high));
        if let Some(page) = preserved {
            self.preserved.push(page);
        }
        Ok(())
    }

    pub(crate) fn identity(&self) -> ObjectKey {
        self.identity
    }

    pub(crate) fn ranges(&self) -> impl Iterator<Item = (u64, u64, u64)> + '_ {
        self.ranges.iter().copied()
    }

    pub(crate) fn preserved(&self) -> &[PreservedPage] {
        &self.preserved
    }

    /// 取得した範囲に限って判定する。ルートの保持だけでページ表の操作は許可されない。
    pub(crate) fn contains(&self, table: u64, start: u64, end: u64) -> bool {
        start < end
            && self
                .ranges
                .iter()
                .any(|&(root, low, high)| root == table && low <= start && end <= high)
    }
}

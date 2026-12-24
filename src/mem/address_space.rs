//! 未公開のアドレス空間イメージ。取得元の権限上限を固定し、イメージから新たな権限を付与しない。

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::interrupt::spinlock::SpinLock;
use crate::task::{MemoryRegion, Process};

fn check_backing(regions: &[MemoryRegion]) -> Result<(), mnu_abi::status::Error> {
    for object in regions.iter().filter_map(|region| region.backing().file_object()) {
        object.with_memory_generation_native(object.memory_generation(), || Ok(()))?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConsumeError {
    Consumed,
    Authorization,
    /// 原因を保持する。共有元との一時的な競合は NotReady だけ。
    Backing(mnu_abi::status::Error),
    Context,
}

/// 複製・移譲された全ハンドルで一回限りの所有権を共有する。
/// 検査に失敗してもイメージは残る。取得成功時は実行主体の公開前にすべての別名を無効にする。
pub struct AddressSpaceObject {
    image: SpinLock<Option<AddressSpaceImage>>,
}

impl AddressSpaceObject {
    pub fn new(image: AddressSpaceImage) -> Self {
        Self {
            image: SpinLock::new(Some(image)),
        }
    }

    pub fn consume(
        &self,
        authorization: &crate::task::process::PendingExecSecurity,
        context: &mnu_abi::ThreadCreateContext,
    ) -> Result<AddressSpaceImage, ConsumeError> {
        let mut slot = self.image.lock();
        let image = slot.as_ref().ok_or(ConsumeError::Consumed)?;
        if !image.permits(authorization) {
            return Err(ConsumeError::Authorization);
        }
        // イメージ取得後に共有元が予約される場合がある。呼び出し側のロックを事前検査から取得まで維持し、
        // 一時的なページ表の退避を不正な実行状態と取り違えない。
        check_backing(&image.regions).map_err(ConsumeError::Backing)?;
        let table = image.table.ok_or(ConsumeError::Consumed)?;
        if !super::paging::is_user_initial_context_in_table(table, context) {
            return Err(ConsumeError::Context);
        }
        slot.take().ok_or(ConsumeError::Consumed)
    }
}

impl core::fmt::Debug for AddressSpaceObject {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AddressSpaceObject")
            .finish_non_exhaustive()
    }
}

pub enum CloneError {
    MissingPageTable,
    BorrowedMapping,
    /// 原因を保持する。共有元との一時的な競合は NotReady だけ。
    Backing(mnu_abi::status::Error),
    Allocation,
}

/// 複製完了まで元の実行を停止する。元のページ表を変更する間はマッピングや共有元の解除を排除し、
/// 処理を戻す前に他の CPU が古い変換を無効化したことを確認する。
pub struct CloneSource {
    table: u64,
    regions: Vec<MemoryRegion>,
    excluded: Vec<(u64, u64)>,
    mapping_cursor: u64,
    ipc_mapping_end: u64,
    stack_bottom: u64,
    stack_top: u64,
    origin: Option<crate::task::image_origin::ImageOrigin>,
}

impl CloneSource {
    pub fn capture(process: &Process) -> Result<Self, CloneError> {
        if process.has_mmio_mappings() {
            return Err(CloneError::BorrowedMapping);
        }
        let table = process.page_table().ok_or(CloneError::MissingPageTable)?;
        // 書き込み時複製の公開まで呼び出し元がロックを保持する。共有元の予約も同じロック中に開始し、
        // 解除対象の選択後に新しい未公開ルートが対象から漏れるのを防ぐ。
        check_backing(process.memory_regions()).map_err(CloneError::Backing)?;
        let mut excluded = Vec::new();
        for buffer in process.dma_buffers() {
            let end = buffer.end().ok_or(CloneError::BorrowedMapping)?;
            excluded
                .try_reserve(1)
                .map_err(|_| CloneError::Allocation)?;
            excluded.push((buffer.virt_start(), end));
        }
        let mut regions = Vec::new();
        regions
            .try_reserve_exact(process.memory_regions().len())
            .map_err(|_| CloneError::Allocation)?;
        for region in process.memory_regions() {
            regions.push(region.try_clone().map_err(CloneError::Backing)?);
        }
        Ok(Self {
            table,
            regions,
            excluded,
            mapping_cursor: process.mapping_cursor(),
            ipc_mapping_end: process.ipc_mapping_end(),
            stack_bottom: process.stack_bottom(),
            stack_top: process.stack_top(),
            origin: crate::task::image_origin::ImageOrigin::capture(process)
                .map_err(CloneError::Backing)?,
        })
    }

    fn page_policy(&self, address: u64) -> super::paging::ForkPagePolicy {
        use super::paging::ForkPagePolicy;

        if self.excluded.iter().any(|&(start, end)| (start..end).contains(&address)) {
            return ForkPagePolicy::Exclude;
        }
        let Some(region) = self.regions.iter().find(|region| region.contains(address)) else {
            return ForkPagePolicy::Private;
        };
        if region.is_shared() {
            return ForkPagePolicy::Shared;
        }
        if region.allows_write_at(address) && !region.allows_execute_at(address) {
            return ForkPagePolicy::PrivateWritable;
        }
        ForkPagePolicy::PrivateReadOnly
    }

    pub fn clone_image(self) -> Result<AddressSpaceImage, CloneError> {
        let table = super::paging::clone_user_page_table(self.table, |address| self.page_policy(address))
        .map_err(|_| CloneError::Allocation)?;
        let root = super::detached_roots::Root::new(table, &self.regions)
            .map_err(|_| CloneError::Allocation)?;
        Ok(AddressSpaceImage {
            table: Some(table),
            root,
            regions: self.regions,
            mapping_cursor: self.mapping_cursor,
            ipc_mapping_end: self.ipc_mapping_end,
            stack_bottom: self.stack_bottom,
            stack_top: self.stack_top,
            origin: self.origin,
        })
    }
}

/// 未公開のページ表と共有元の参照を所有する。プロセスを生成しなくても最後のハンドルを閉じると解放する。
pub struct AddressSpaceImage {
    table: Option<u64>,
    root: Arc<super::detached_roots::Root>,
    regions: Vec<MemoryRegion>,
    mapping_cursor: u64,
    ipc_mapping_end: u64,
    stack_bottom: u64,
    stack_top: u64,
    origin: Option<crate::task::image_origin::ImageOrigin>,
}

impl AddressSpaceImage {
    /// 未測定または匿名のイメージを認可済み実行ファイルの代わりに使うことはできない。
    /// 呼び出し元は認可の所有者を検査し、通常の生成経路で認可を消費する。
    pub fn permits(&self, authorization: &crate::task::process::PendingExecSecurity) -> bool {
        self.origin
            .as_ref()
            .is_some_and(|origin| origin.permits(authorization))
    }

    /// 空の未公開プロセスに所有権を移す。既存のアドレス空間を暗黙に置換しない。
    pub fn install(mut self, process: &mut Process) -> Result<(), Self> {
        if process.page_table().is_some() {
            return Err(self);
        }
        let Some(table) = self.table.take() else {
            return Err(self);
        };
        process.set_page_table(table);
        process.set_pending_image_root(self.root.clone());
        process.set_memory_regions(core::mem::take(&mut self.regions));
        process.set_mapping_cursor(self.mapping_cursor);
        process.set_ipc_mapping_end(self.ipc_mapping_end);
        process.set_stack_bottom(self.stack_bottom);
        process.set_stack_top(self.stack_top);
        Ok(())
    }
}

impl core::fmt::Debug for AddressSpaceImage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AddressSpaceImage")
            .finish_non_exhaustive()
    }
}

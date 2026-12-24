//! 排他中のページ表ルートに限定して編集権限を貸し出す。
use super::{Kernel, Memory, Result};
use core::marker::PhantomData;

pub(crate) struct TableEdit<'owner> {
    table: u64,
    _owner: PhantomData<&'owner mut ()>,
    _not_send: PhantomData<*mut ()>,
}

impl<'owner> TableEdit<'owner> {
    /// # 安全性
    /// 参照中は所有者がルートを保持し、階層と末端への書き込みを排除する。
    /// 所有者は未公開ルートの所有者か仮想メモリ表のロックに限る。
    /// 物理アドレスや寿命の保持だけでは不十分で、公開後に権限を持ち越してはならない。
    pub(crate) unsafe fn new<T: ?Sized>(table: u64, _owner: &'owner mut T) -> Result<Self> {
        if table == 0 || table & 4095 != 0 {
            return Err(Kernel::Memory(Memory::InvalidAddress));
        }
        Ok(Self {
            table,
            _owner: PhantomData,
            _not_send: PhantomData,
        })
    }
    pub(crate) fn table(&self) -> u64 {
        self.table
    }

    /// 許可された一つの RAM 区間にある未使用の末端に配置する。
    /// 共有元はプロセスのロック中にページ例外の処理から渡す。上位階層がない場合や、
    /// 保持済みのページ、書き込み時の複製は通常の処理に任せる。先行確保に失敗したら打ち切る。
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn try_ram_run(
        &mut self,
        page: u64,
        pages: u64,
        write: bool,
        shared: Option<(&crate::mem::shared_memory::SharedMemory, u64)>,
    ) -> Result<u64> {
        use super::PageTableFlags as Flags;
        if pages == 0 {
            return Ok(0);
        }
        let bytes = pages.checked_mul(4096).ok_or(Kernel::InvalidParam)?;
        if super::check_user_mapping_range(self.table, page, bytes).is_err() {
            return Ok(0);
        }
        // 特権側の直接マッピングだけを参照し、初期化済みのフレームを最終権限とともに一度で公開する。
        let mut flags =
            Flags::PRESENT | Flags::USER_ACCESSIBLE | Flags::NO_EXECUTE | super::RESIDENT_RAM;
        if write {
            flags |= Flags::WRITABLE;
        }
        let installed = super::with_user_leaf_table(
            self.table,
            page,
            super::LeafLookup::PopulateRam,
            |l1, first| populate_ram(l1, first, pages, write, shared, flags),
        )
        .unwrap_or(Ok(0))?;
        // 既存の変換は置換していない。命令を再試行する前に例外アドレスの変換をこの CPU で無効化する。
        if installed != 0 {
            crate::mem::residency_native::transition_run(self.table, 0, flags.bits(), installed);
            super::flush_page_if_active(self.table, page);
        }
        Ok(installed)
    }

    pub(crate) fn map_segment(
        &mut self,
        address: u64,
        file_size: u64,
        memory_size: u64,
        source: &[u8],
        writable: bool,
        executable: bool,
    ) -> Result<()> {
        // 作成時にルートの保持と変更の排他を確認している。
        unsafe {
            super::map_and_copy_segment_to(
                self.table,
                address,
                file_size,
                memory_size,
                source,
                writable,
                executable,
                None,
            )
        }
    }

    /// 認可済みの測定済み ELF から、重複しない読み取り・実行セグメントを配置する。
    pub(crate) fn map_verified_readonly(
        &mut self,
        address: u64,
        memory_size: u64,
        source: &[u8],
        executable: bool,
        signer: &[u8; 32],
        builtin: bool,
    ) -> Result<()> {
        // 通常のセグメント配置と同じくルートを保持し変更を排除している。
        unsafe {
            super::map_and_copy_segment_to(
                self.table,
                address,
                source.len() as u64,
                memory_size,
                source,
                false,
                executable,
                Some((signer, builtin)),
            )
        }
    }
    pub(crate) fn map_frame(
        &mut self,
        address: u64,
        physical: u64,
        writable: bool,
        user_accessible: bool,
    ) -> Result<()> {
        // 階層の確保も同じルートの保持と排他の範囲に含まれる。
        unsafe {
            super::map_page_in_table(self.table, address, physical, writable, user_accessible)
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn populate_ram(
    l1: &mut super::PageTable,
    first: usize,
    pages: u64,
    write: bool,
    shared: Option<(&crate::mem::shared_memory::SharedMemory, u64)>,
    flags: super::PageTableFlags,
) -> Result<u64> {
    use super::PageTableFlags as Flags;

    // 次の末端テーブルまでは進まない。
    let mut count = pages.min((512 - first) as u64) as usize;
    if let Some((memory, index)) = shared {
        if !write || !super::frame::has_fault_headroom() {
            return Ok(0);
        }
        let vacant = l1
            .iter_mut()
            .skip(first)
            .take(count)
            .take_while(|e| e.is_unused());
        return Ok(memory.install_write_run(index, vacant, |entry, frame| {
            entry.set_addr(crate::arch::memory::PhysAddr::new(frame), flags);
        }));
    }

    // 単発の読み取りでは先読みしない。直前の二ページが常駐し読み取り専用であることを確認する。
    if !write
        && count > 1
        && (first < 2
            || (first - 2..first).any(|i| {
                let prior = l1[i].flags();
                !prior.contains(flags) || prior.intersects(Flags::WRITABLE | super::COPY_ON_WRITE)
            }))
    {
        count = 1;
    }

    for i in 0..count {
        let entry = &mut l1[first + i];
        if !entry.is_unused() || (i == 1 && !super::frame::has_fault_headroom()) {
            return Ok(i as u64);
        }
        let frame = super::frame::allocate_zeroed_frame();
        if i != 0 && frame.is_err() {
            return Ok(i as u64);
        }
        entry.set_addr(frame?.start_address(), flags);
    }
    Ok(count as u64)
}

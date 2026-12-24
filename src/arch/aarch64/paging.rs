//! AArch64 EL1 のステージ 1 変換。4 KiB ページ、48 ビット仮想アドレス、基本 FP/SIMD を使う。
//! 割り当て、マッピングの所有権、裏付けオブジェクト、許可判定は mem が担う。
pub use super::memory::paging::PageTable;
use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

pub const PAGE_SIZE: u64 = 4096;
const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
const VALID_TABLE_OR_PAGE: u64 = 3;
const TABLE_IGNORED: u64 = (0x3ff << 2) | (0x7f << 52);
const AF: u64 = 1 << 10;
const INNER_SHAREABLE: u64 = 3 << 8;
const USER: u64 = 1 << 6;
const READ_ONLY: u64 = 1 << 7;
const NOT_GLOBAL: u64 = 1 << 11;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnsupportedCpu,
    InvalidAddress,
    InvalidDescriptor,
    InvalidPermissions,
    AlreadyMapped,
    NotMapped,
    OutOfMemory,
    MmuAlreadyEnabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryType {
    Normal,
    Device,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub user: bool,
    pub writable: bool,
    pub executable: bool,
    pub memory: MemoryType,
}

impl Access {
    fn descriptor(self, physical: u64) -> Result<u64, Error> {
        if self.executable && (self.writable || self.memory == MemoryType::Device) {
            return Err(Error::InvalidPermissions);
        }
        let mut value = physical | VALID_TABLE_OR_PAGE | AF | INNER_SHAREABLE;
        if self.user {
            value |= USER | NOT_GLOBAL;
        }
        if !self.writable {
            value |= READ_ONLY;
        }
        if self.user || !self.executable {
            value |= PXN;
        }
        if !self.user || !self.executable {
            value |= UXN;
        }
        if self.memory == MemoryType::Device {
            value |= 1 << 2;
        }
        Ok(value)
    }
}

/// 排他的に所有するページテーブル用フレームへのアクセス。
///
/// # 安全条件
/// 各フレームを重複なく割り当て、ゼロ初期化、整列、解放までの固定を保証する。
/// 各ルートと子テーブルを table_ptr で書き込み可能なカーネル領域に変換でき、無関係なフレームと重ならないこと。
/// 変更時には VM のマッピングロックを保持し、対象の利用を停止する。
/// CPU、ハードウェアのテーブルウォーカー、別のアドレス空間が使用中のテーブルを解放してはならない。
pub unsafe trait TableMemory {
    fn allocate_table(&mut self) -> Result<u64, Error>;
    unsafe fn free_table(&mut self, physical: u64);
    unsafe fn table_ptr(&self, physical: u64) -> *mut PageTable;
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    physical_bits: u8,
    ips: u64,
}

impl Config {
    /// この CPU で利用可能な 4 KiB のステージ 1 変換設定を調べる。
    pub fn detect() -> Result<Self, Error> {
        let features: u64;
        // アーキテクチャの初期化は EL1 で実行する。
        unsafe {
            asm!("mrs {}, id_aa64mmfr0_el1", out(reg) features, options(nomem, nostack));
        }
        if (features >> 28) & 15 > 1 {
            return Err(Error::UnsupportedCpu);
        }
        let ips = features & 15;
        let bits = match ips {
            0 => 32,
            1 => 36,
            2 => 40,
            3 => 42,
            4 => 44,
            5 | 6 => 48,
            _ => return Err(Error::UnsupportedCpu),
        };
        Ok(Self {
            physical_bits: bits,
            ips: ips.min(5),
        })
    }

    fn check_frame(self, physical: u64) -> Result<(), Error> {
        if physical & (PAGE_SIZE - 1) != 0 || physical >= 1u64 << self.physical_bits {
            return Err(Error::InvalidAddress);
        }
        Ok(())
    }

    /// ステージ 1 変換を新たに有効にする。メモリやデバイスの探索は行わない。
    ///
    /// # 安全条件
    /// 例外をマスクし MMU を無効にした EL1h で実行する。両ルートと全中間テーブルを固定すること。
    /// 現在の PC、スタック、ベクターと有効化後に使う全メモリが現在の仮想アドレスに適切にマップされていること。
    /// テーブルを共有する全 CPU で MAIR と TCR の設定を統一する。
    pub unsafe fn enable(self, lower_root: u64, upper_root: u64) -> Result<(), Error> {
        self.check_frame(lower_root)?;
        self.check_frame(upper_root)?;
        let mut control: u64;
        unsafe {
            asm!("mrs {}, sctlr_el1", out(reg) control, options(nomem, nostack));
        }
        if control & 1 != 0 {
            return Err(Error::MmuAlreadyEnabled);
        }
        if control & ((1 << 24) | (1 << 25)) != 0 {
            return Err(Error::UnsupportedCpu);
        }
        // TTBR0/TTBR1 は 48 ビット、ページは 4 KiB、テーブル参照は内部共有 WBWA、ASID は 8 ビット。
        let tcr = 16u64
            | (1 << 8)
            | (1 << 10)
            | (3 << 12)
            | (16 << 16)
            | (1 << 24)
            | (1 << 26)
            | (3 << 28)
            | (2 << 30)
            | (self.ips << 32);
        // RES1 と既存の制御ビットを保ち、WXN とスタック整列を強制する。
        // 既定で EL0 の WFI、WFE、キャッシュ操作をトラップする。
        control |= 1 | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 12) | (1 << 19);
        control &= !((1 << 16) | (1 << 18) | (1 << 26));
        unsafe {
            asm!(
                "dsb sy", "msr mair_el1, {mair}", "msr tcr_el1, {tcr}", "isb",
                "msr ttbr0_el1, {lower}", "msr ttbr1_el1, {upper}",
                "tlbi vmalle1is", "dsb ish", "isb", "msr sctlr_el1, {control}", "isb",
                mair = in(reg) 0xbb44_00ffu64, tcr = in(reg) tcr,
                lower = in(reg) lower_root, upper = in(reg) upper_root,
                control = in(reg) control, options(nostack),
            );
        }
        Ok(())
    }

    /// 他の有効な ASID を無効化せず TTBR0 を切り替える。
    ///
    /// # 安全条件
    /// カーネルの現在のマッピングと実行中のスタックを維持する。
    /// ルートと ASID を所有する呼び出し元は、共有する全 CPU で無効化が終わってから再利用する。
    /// マッピングの所有権と寿命は VM が管理する。
    pub unsafe fn switch_lower_root(self, root: u64, asid: u8) -> Result<(), Error> {
        self.check_frame(root)?;
        unsafe {
            asm!("dsb ishst", "msr ttbr0_el1, {}", "isb", in(reg) root | (u64::from(asid) << 48), options(nostack));
        }
        Ok(())
    }
}

fn indices(address: u64) -> Result<[usize; 4], Error> {
    if address & 0xfff != 0 || !(address < 1u64 << 48 || address >= 0xffff_0000_0000_0000) {
        return Err(Error::InvalidAddress);
    }
    Ok([
        ((address >> 39) & 511) as usize,
        ((address >> 30) & 511) as usize,
        ((address >> 21) & 511) as usize,
        ((address >> 12) & 511) as usize,
    ])
}

/// 末端の削除・置換後にグローバル項目を含めて一斉に無効化し、完了を待つ。
/// # 安全条件
/// 利用側と同じ内部共有ドメインの EL1 で実行する。
pub unsafe fn invalidate_page(address: u64) {
    unsafe {
        asm!("dsb ishst", "tlbi vaae1is, {}", "dsb ish", "isb",
            in(reg) (address >> 12) & ((1u64 << 44) - 1), options(nostack));
    }
}

/// # 安全条件
/// 無効化完了まで、この ASID の新たな利用を禁止すること。
pub unsafe fn invalidate_asid(asid: u8) {
    unsafe {
        asm!("dsb ishst", "tlbi aside1is, {}", "dsb ish", "isb",
            in(reg) u64::from(asid) << 48, options(nostack));
    }
}

/// VM が割り当てとマッピングを所有するページテーブルの編集機構。
pub struct Mapper<'a, M: TableMemory> {
    root: u64,
    config: Config,
    memory: &'a mut M,
}

impl<'a, M: TableMemory> Mapper<'a, M> {
    /// # 安全条件
    /// ルートは memory が所有し、排他的に編集できる有効なテーブルであること。
    /// 呼び出し元は対象の利用を止め、全フレームを保持する。
    pub unsafe fn new(root: u64, config: Config, memory: &'a mut M) -> Result<Self, Error> {
        config.check_frame(root)?;
        Ok(Self {
            root,
            config,
            memory,
        })
    }

    fn entry(&self, table: u64, index: usize) -> *mut u64 {
        // 所有するテーブルを契約に従って解決する。添字は仮想アドレスの 9 ビット分で、512 項目の範囲内に収まる。
        unsafe { PageTable::raw_entry(self.memory.table_ptr(table), index) }
    }

    fn child(&self, value: u64) -> Result<u64, Error> {
        if value & 3 != VALID_TABLE_OR_PAGE
            || value & !(ADDRESS_MASK | VALID_TABLE_OR_PAGE | TABLE_IGNORED) != 0
        {
            return Err(Error::InvalidDescriptor);
        }
        let address = value & ADDRESS_MASK;
        self.config.check_frame(address)?;
        Ok(address)
    }

    /// 4 KiB の末端を追加する。割り当て失敗時には途中の経路を公開しない。
    pub fn map(&mut self, address: u64, physical: u64, access: Access) -> Result<(), Error> {
        let index = indices(address)?;
        self.config.check_frame(physical)?;
        let leaf = access.descriptor(physical)?;
        let mut table = self.root;
        for level in 0..3 {
            let slot = self.entry(table, index[level]);
            // VM ロックと TableMemory の契約で他の書き込みを排除している。
            let value = unsafe { read_volatile(slot) };
            if value == 0 {
                return self.install_path(slot, &index[level + 1..], leaf, address);
            }
            table = self.child(value)?;
        }
        let slot = self.entry(table, index[3]);
        unsafe {
            if read_volatile(slot) != 0 {
                return Err(Error::AlreadyMapped);
            }
            write_volatile(slot, leaf);
            invalidate_page(address);
        }
        Ok(())
    }

    fn install_path(
        &mut self,
        slot: *mut u64,
        indices: &[usize],
        leaf: u64,
        address: u64,
    ) -> Result<(), Error> {
        let first = self.build_path(indices, leaf)?;
        // 親の空きスロットを公開する前に下位テーブルへの書き込みを完了する。
        unsafe {
            asm!("dsb ishst", options(nostack));
            write_volatile(slot, first);
            invalidate_page(address);
        }
        Ok(())
    }

    /// 未公開の経路を完成させ、親に書き込む記述子を返す。
    fn build_path(&mut self, indices: &[usize], leaf: u64) -> Result<u64, Error> {
        let mut frames = [0; 3];
        let frames = &mut frames[..indices.len()];
        let mut allocated = 0;
        let result = self.allocate_path(frames, &mut allocated);
        if let Err(error) = result {
            // 検証に失敗した最後のフレームも未公開のまま返す。
            self.release_path(&frames[..allocated]);
            return Err(error);
        }

        for (offset, &part) in indices.iter().enumerate() {
            let value = frames
                .get(offset + 1)
                .copied()
                .map(table_descriptor)
                .unwrap_or(leaf);
            unsafe { write_volatile(self.entry(frames[offset], part), value) };
        }

        frames
            .first()
            .copied()
            .map(table_descriptor)
            .ok_or(Error::OutOfMemory)
    }

    fn allocate_path(&mut self, frames: &mut [u64], allocated: &mut usize) -> Result<(), Error> {
        for frame in frames {
            *frame = self.memory.allocate_table()?;
            *allocated += 1;
            self.config.check_frame(*frame)?;
        }
        Ok(())
    }

    fn release_path(&mut self, frames: &[u64]) {
        for &frame in frames {
            unsafe { self.memory.free_table(frame) };
        }
    }

    fn leaf(&self, address: u64) -> Result<*mut u64, Error> {
        let index = indices(address)?;
        let mut table = self.root;
        for &part in &index[..3] {
            let value = unsafe { read_volatile(self.entry(table, part)) };
            if value == 0 {
                return Err(Error::NotMapped);
            }
            table = self.child(value)?;
        }
        let slot = self.entry(table, index[3]);
        if unsafe { read_volatile(slot) } & 3 != 3 {
            return Err(Error::NotMapped);
        }
        Ok(slot)
    }

    /// 旧記述子を無効にし、全 CPU の TLBI 完了後に新しい権限を設定する。
    pub fn protect(&mut self, address: u64, access: Access) -> Result<(), Error> {
        let slot = self.leaf(address)?;
        let old = unsafe { read_volatile(slot) };
        let replacement = access.descriptor(old & ADDRESS_MASK)?;
        unsafe {
            write_volatile(slot, 0);
            invalidate_page(address);
            write_volatile(slot, replacement);
            asm!("dsb ishst", "isb", options(nostack));
        }
        Ok(())
    }

    /// 末端を削除する。データフレームの管理は VM に残す。
    pub fn unmap(&mut self, address: u64) -> Result<u64, Error> {
        let slot = self.leaf(address)?;
        let old = unsafe { read_volatile(slot) };
        unsafe {
            write_volatile(slot, 0);
            invalidate_page(address);
        }
        Ok(old & ADDRESS_MASK)
    }
}

const _: () = {
    assert!(core::mem::size_of::<PageTable>() == PAGE_SIZE as usize);
    assert!(core::mem::align_of::<PageTable>() == PAGE_SIZE as usize);
};

fn table_descriptor(frame: u64) -> u64 {
    frame | VALID_TABLE_OR_PAGE | AF | INNER_SHAREABLE
}

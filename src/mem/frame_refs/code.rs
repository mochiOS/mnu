//! 認証済みの変更できない実行ページを一ページ単位で探す弱参照の索引。
//! 登録できるのはカーネルの ELF 配置処理だけ。索引と所有数を同じロックで保護し、索引だけでページを常駐させない。
use super::FrameReferenceTable;

const WAYS: usize = 4;
const SETS: usize = 16384;
const SLOTS: usize = SETS * WAYS;

#[derive(Clone, Copy)]
pub(super) struct Entry {
    phys: u64,
    signer: [u8; 32],
    tag: u32,
    builtin: bool,
}

impl Entry {
    pub(super) const EMPTY: Self = Self {
        phys: 0,
        signer: [0; 32],
        tag: 0,
        builtin: false,
    };
}

pub(in crate::mem) struct CodePage<'a> {
    bytes: &'a [u8; 4096],
    signer: &'a [u8; 32],
    builtin: bool,
    tag: u32,
}

impl<'a> CodePage<'a> {
    pub(in crate::mem) fn new(bytes: &'a [u8; 4096], signer: &'a [u8; 32], builtin: bool) -> Self {
        // 抜き出した値は候補の選択にだけ使う。衝突してもドメインと全 4096 バイトが一致しない限り再利用しない。
        let mut tag = 0x9e37_79b9u32;
        for at in [0, 48, 512, 1024, 2048, 3072, 4000, 4092] {
            let word = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
            tag = (tag ^ word).wrapping_mul(0x85eb_ca6b).rotate_left(13);
        }
        Self {
            bytes,
            signer,
            builtin,
            tag,
        }
    }

    fn set(&self) -> core::ops::Range<usize> {
        let first = (self.tag as usize & (SETS - 1)) * WAYS;
        first..first + WAYS
    }
}

impl FrameReferenceTable {
    /// 呼び出し元がフレームのロックを外す前に実際のマッピング用の参照を一つ取得する。
    pub(in crate::mem) fn reuse_code(
        &mut self,
        page: &CodePage<'_>,
        mut matches: impl FnMut(u64, &[u8; 4096]) -> bool,
    ) -> Option<u64> {
        let phys = self
            .code
            .get(page.set())?
            .iter()
            .find(|e| {
                e.phys != 0
                    && e.tag == page.tag
                    && e.builtin == page.builtin
                    && &e.signer == page.signer
                    && matches(e.phys, page.bytes)
            })?
            .phys;
        self.retain(phys).ok()?;
        Some(phys)
    }

    /// 初期化済みフレームを登録する。索引の満杯や領域確保の失敗で専用マッピングを変更しない。
    pub(in crate::mem) fn index_code(&mut self, page: &CodePage<'_>, phys: u64) -> bool {
        if phys == 0 || phys & 4095 != 0 {
            return false;
        }
        if self.code.is_empty() && self.code.try_reserve_exact(SLOTS).is_err() {
            return false;
        }
        if self.code.is_empty() {
            self.code.resize(SLOTS, Entry::EMPTY);
        }
        let Some(slot) = page.set().find(|&i| self.code[i].phys == 0) else {
            return false;
        };
        let Ok(owner) = self.add_reference(phys) else {
            return false;
        };
        if self.slots[owner].refs != 2 || self.slots[owner].code_slot != 0 {
            self.release(phys);
            return false;
        }
        self.slots[owner].code_slot = (slot + 1) as u32;
        self.code[slot] = Entry {
            phys,
            signer: *page.signer,
            tag: page.tag,
            builtin: page.builtin,
        };
        true
    }
}

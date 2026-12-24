//! ユーザー領域の配置時にはカーネルに移行するためのマッピングを保持する。
use super::{Kernel, Memory, PageTable, PageTableFlags as Flags, Result};
use crate::mem::scan_budget::Budget;
use crate::mem::sparse_page_walk::{self, Entry};

/// 起動時に先頭 1 GiB の特権側の恒等マッピングを各ルートに複製する。
/// 必須のカーネル範囲を除き、これらは仮の配置として扱う。それ以外の特権マッピングは保持する。
fn bootstrap_identity(address: u64, physical: u64) -> bool {
    // 仮の配置を作るのは x86 だけ。ARM で明示した特権 TTBR0 マッピングを仮の配置として扱わない。
    cfg!(target_arch = "x86_64") && address < (1 << 30) && address == physical
}

/// 確保やページ表の変更前に範囲全体を検査する。公開までルートを保持し他の編集を排除する。
pub(crate) fn check_user_mapping_range(table: u64, start: u64, length: u64) -> Result<()> {
    if first_conflict(table, start, length, true, &mut Budget::new())?.is_some() {
        return Err(Kernel::Memory(Memory::PermissionDenied));
    }
    Ok(())
}

/// 特権領域や非表示のまま保持しているユーザーページを含め、使用中の範囲の終端を返す。
/// 処理中は呼び出し元が仮想メモリの変更を排除する。
pub(crate) fn user_mapping_conflict(
    table: u64,
    start: u64,
    length: u64,
    budget: &mut Budget,
) -> Result<Option<u64>> {
    first_conflict(table, start, length, false, budget)
}

fn first_conflict(
    table: u64,
    start: u64,
    length: u64,
    allow_user: bool,
    budget: &mut Budget,
) -> Result<Option<u64>> {
    if length == 0 {
        return Ok(None);
    }
    let last = start
        .checked_add(length - 1)
        .filter(|&last| last <= super::USER_SPACE_END)
        .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
    let start = start & !4095;
    let end = (last & !4095) + 4096;
    if let Some((_, limit)) = super::required_kernel_ranges()
        .into_iter()
        .find(|&(base, limit)| base < limit && start < limit && base < end)
    {
        return Ok(Some(limit));
    }
    let offset = super::physical_memory_offset().ok_or(Kernel::Memory(Memory::NotMapped))?;
    // ユーザーに公開する末端を検査する場合も、特権側の直接マッピングだけを参照する。
    #[cfg(not(target_arch = "x86_64"))]
    let _smap = crate::cpu::SmapSmepGuard::new();
    let mut prefix = 0;
    let mut user_path = true;
    let occupied = sparse_page_walk::next_span(table, start, end, |table, index, level| {
        if !budget.take(1) {
            return Err(Kernel::Memory(Memory::OutOfMemory));
        }
        let pointer = table
            .checked_add(offset)
            .ok_or(Kernel::Memory(Memory::InvalidAddress))?;
        // 呼び出し元はルートを保持し、仮想メモリの変更を排除している。
        let entries = unsafe { &*(pointer as *const PageTable) };
        let entry = &entries[index];
        let flags = entry.flags();
        prefix = if level == 4 { 0 } else { prefix } | ((index as u64) << (12 + 9 * (level - 1)));
        user_path = (level == 4 || user_path) && flags.contains(Flags::USER_ACCESSIBLE);
        if entry.is_unused() {
            return Ok(Entry::Absent);
        }
        if flags.contains(super::KERNEL_MAPPING) {
            return Ok(Entry::Leaf);
        }
        if level > 1 && !flags.contains(Flags::PRESENT) {
            return Err(Kernel::Memory(Memory::NotMapped));
        }
        if level > 1 && flags.contains(Flags::HUGE_PAGE) {
            // 2 MiB の末端ではビット 12 は物理アドレスの一部ではなく PAT を示す。
            let physical = entry.addr().as_u64() & !((1 << 21) - 1);
            return if !flags.contains(Flags::USER_ACCESSIBLE)
                && level == 2
                && bootstrap_identity(prefix, physical)
            {
                Ok(Entry::Absent)
            } else {
                Ok(Entry::Leaf)
            };
        }
        if level == 1 {
            let replaceable = (allow_user && user_path)
                || (!flags.contains(Flags::USER_ACCESSIBLE)
                    && bootstrap_identity(prefix, entry.addr().as_u64()));
            return Ok(if replaceable {
                Entry::Absent
            } else {
                Entry::Leaf
            });
        }
        Ok(Entry::Branch(entry.addr().as_u64()))
    })
    .map_err(|error| match error {
        sparse_page_walk::Error::Backend(error) => error,
        _ => Kernel::Memory(Memory::InvalidAddress),
    })?;
    Ok(occupied.map(|(_, end)| end))
}

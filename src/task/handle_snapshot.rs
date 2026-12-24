//! 後で明示的に権限を制限して委譲するため、呼び出し元の表から取得した参照を不変に保つ。
//! 仮想メモリのイメージとは独立しており、ファイル記述子や起動のポリシーは扱わない。

use super::handle_table::{HandleRights, ObjectHandle, ObjectHandleEntry};
use alloc::vec::Vec;

struct CapturedHandle {
    handle: ObjectHandle,
    rights: HandleRights,
    // 転送できないオブジェクトはメタデータだけを残す。
    // 特に、非公開のスナップショット内に別のスナップショットを保持させない。
    exportable: Option<ObjectHandleEntry>,
}

pub struct HandleSnapshot {
    entries: Vec<CapturedHandle>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExportError {
    Missing,
    Denied,
}

impl HandleSnapshot {
    /// 呼び出し側が通常のロックを保持したソート済みの表を渡す。
    pub(super) fn capture(
        entries: impl ExactSizeIterator<Item = (ObjectHandle, ObjectHandleEntry)>,
    ) -> Result<Self, ()> {
        let mut captured = Vec::new();
        captured.try_reserve_exact(entries.len()).map_err(|_| ())?;
        for (handle, entry) in entries {
            let rights = entry.rights();
            let exportable = if rights.contains(HandleRights::TRANSFER) {
                Some(entry)
            } else {
                None
            };
            captured.push(CapturedHandle {
                handle,
                rights,
                exportable,
            });
        }
        Ok(Self { entries: captured })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn read_at(&self, offset: u64, output: &mut [u8]) -> usize {
        use mnu_abi::handle_snapshot as wire;
        let Ok(offset) = usize::try_from(offset) else {
            return 0;
        };
        let length = wire::HEADER_LEN + self.entries.len() * wire::RECORD_LEN;
        let count = output.len().min(length.saturating_sub(offset));
        let mut header = [0u8; wire::HEADER_LEN];
        header[..4].copy_from_slice(&wire::VERSION.to_le_bytes());
        header[4..8].copy_from_slice(&(self.entries.len() as u32).to_le_bytes());
        header[8..12].copy_from_slice(&(wire::RECORD_LEN as u32).to_le_bytes());
        let mut done = 0;
        while done < count {
            let position = offset + done;
            let (record, within) = self.record_at(position, header);
            let chunk = (record.len() - within).min(count - done);
            output[done..done + chunk].copy_from_slice(&record[within..within + chunk]);
            done += chunk;
        }
        count
    }

    fn record_at(
        &self,
        position: usize,
        header: [u8; mnu_abi::handle_snapshot::HEADER_LEN],
    ) -> ([u8; mnu_abi::handle_snapshot::RECORD_LEN], usize) {
        use mnu_abi::handle_snapshot as wire;

        if position < wire::HEADER_LEN {
            return (header, position);
        }

        let position = position - wire::HEADER_LEN;
        let entry = &self.entries[position / wire::RECORD_LEN];
        let mut record = [0u8; wire::RECORD_LEN];
        record[..4].copy_from_slice(&entry.handle.raw().to_le_bytes());
        record[8..].copy_from_slice(&entry.rights.bits().to_le_bytes());
        (record, position % wire::RECORD_LEN)
    }

    pub fn describe(&self) -> impl ExactSizeIterator<Item = mnu_abi::HandleInfo> + '_ {
        self.entries.iter().map(|entry| mnu_abi::HandleInfo {
            handle: entry.handle.raw(),
            reserved: 0,
            rights: entry.rights.bits(),
        })
    }

    /// 再利用され得る元のスロットは参照せず、取得済みの参照を解決する。
    /// 要求権限が空でも TRANSFER が必要で、DUPLICATE では代用できない。
    /// 元の表から転送する場合と同様に、要求権限は取得時の権限の範囲に限る。
    pub fn export_restricted(
        &self,
        source: ObjectHandle,
        requested: HandleRights,
    ) -> Result<ObjectHandleEntry, ExportError> {
        let index = self
            .entries
            .binary_search_by_key(&source, |entry| entry.handle)
            .map_err(|_| ExportError::Missing)?;
        self.entries[index]
            .exportable
            .as_ref()
            .and_then(|entry| entry.restricted(requested))
            .ok_or(ExportError::Denied)
    }
}

//! 裏付けの再読み込みに伴うキャッシュ更新。使用中のマッピングを更新するには、VM 側で書き戻し前に
//! 対象 PTE を停止し、他 CPU の TLB 無効化完了を確認する。公開または取り消しまで変更記録を保持すること。
//! ここには POSIX フラグや呼び出し元のアドレスを保存しない。
use super::*;

pub(crate) struct PreparedRefresh {
    object: VmObject,
    start: u64,
    end: u64,
    epoch: u64,
    gate: super::super::object_io::IoLock,
    _reservation: super::super::object_io::Reservation,
    flushed: bool,
    published: bool,
}

impl VmObject {
    /// 準備中は VM 側で排他する。I/O が進行中なら待機せず、マッピング、キャッシュ、世代を変更せずに NotReady を返す。
    pub(crate) fn prepare_refresh(&self, start: u64, length: u64) -> Result<PreparedRefresh, u64> {
        if length == 0 || (start | length) & (PAGE_BYTES as u64 - 1) != 0 {
            return Err(Error::InvalidArgument.into_raw());
        }
        let end = start
            .checked_add(length)
            .ok_or(Error::InvalidArgument.into_raw())?;

        let VmObjectSource::Provider { _io_lock: gate, .. } = &self.source else {
            return Err(Error::InvalidArgument.into_raw());
        };
        let guard = gate
            .try_lock()
            .map_err(|_| Error::BackingFailure.into_raw())?
            .ok_or(Error::NotReady.into_raw())?;

        // サイズ変更の準備と同様に、ページフォルトでの公開と同じロックを使う。
        let cache = PAGE_CACHE.lock();
        let reservation = guard.reserve();
        let epoch = gate.generation();
        drop(cache);

        Ok(PreparedRefresh {
            object: self.clone(),
            start,
            end,
            epoch,
            gate: gate.clone(),
            _reservation: reservation,
            flushed: false,
            published: false,
        })
    }
}

impl PreparedRefresh {
    pub(crate) fn range(&self) -> (u64, u64) {
        (self.start, self.end)
    }

    pub(crate) fn preflight(&self) -> Result<(), u64> {
        self.check()
    }

    fn check(&self) -> Result<(), u64> {
        if self.published {
            return Err(Error::InvalidArgument.into_raw());
        }
        if self.gate.is_unavailable() {
            return Err(Error::BackingFailure.into_raw());
        }
        if !self.gate.is_reserved() || self.gate.generation() != self.epoch {
            return Err(Error::NotReady.into_raw());
        }
        Ok(())
    }

    /// 書き込み可能な別名を停止し、全 CPU の TLB 無効化完了を確認してから呼ぶ。VM ロックは保持しない。
    /// 下位ストレージに一部だけ書き込んで失敗した場合も、復元や再試行に備えキャッシュと未書き戻し範囲を保つ。
    pub(crate) fn writeback(&mut self) -> Result<(), u64> {
        self.check()?;
        self.flushed = false;
        self.object.flush_provider_range(self.start, self.end)?;
        self.flushed = true;
        Ok(())
    }

    /// VM 側で排他し、保持している PTE 記録を先に検証する。キャッシュ変更前にすべての検査を終える。
    /// PTE の復元または解放まで予約を維持し、以前のページフォルトで準備した内容が新しい世代に公開されるのを防ぐ。
    pub(crate) fn publish(&mut self) -> Result<(), u64> {
        let mut cache = PAGE_CACHE.lock();
        self.check()?;
        if !self.flushed {
            return Err(Error::NotReady.into_raw());
        }

        let key = self.object.object_key();
        validate_offsets(&cache, key)?;

        cache.retain(|entry| {
            if entry.key.object != key {
                return true;
            }
            let offset = entry.key.page_index * PAGE_BYTES as u64;
            offset < self.start || offset >= self.end
        });

        bump_cache_mutation_epoch(key);
        self.published = true;
        Ok(())
    }
}

// 対象の全オフセットを確認してからキャッシュの削除を始める。
fn validate_offsets(cache: &[CachedPage], key: ObjectKey) -> Result<(), u64> {
    for entry in cache.iter().filter(|entry| entry.key.object == key) {
        entry
            .key
            .page_index
            .checked_mul(PAGE_BYTES as u64)
            .ok_or(Error::BackingFailure.into_raw())?;
    }
    Ok(())
}

//! キャッシュにサイズ変更を反映する。準備時には待機せずに裏付けの I/O を予約する。
//! VM 側は commit の前に対象の PTE を無効化し、他 CPU の TLB 無効化完了を確認する。
use super::*;
use crate::mem::{byte_extent, shared_pages::SizeError};
use mnu_abi::status::Error;

pub(crate) struct PreparedExtent {
    object: ObjectKey,
    epoch: u64,
    gate: super::super::object_io::IoLock,
    // 確定または取り消しまで、先行する書き込みの遅延応答の公開も含めて I/O を排他する。
    // 提供側の要求処理中には待機しない。
    _io_guard: super::super::object_io::Reservation,
    // VM からの要求では公開まで提供元を保持する。エンドポイント所有者の更新では既存の排他機構を使い、
    // 架空のオープン記述やそれに伴う OP_RELEASE を発生させない。
    _provider: Option<Arc<ProviderObject>>,
    old_length: u64,
    old_capacity: u64,
    plan: byte_extent::ResizePlan,
    boundary: Option<Arc<[u8; PAGE_BYTES]>>,
    published: bool,
}

// エントリーの借用により、検査結果の寿命を呼び出し側の PAGE_CACHE ガードに結び付ける。
// 外部処理やロック解放をまたいで添字や参照を保持してはならない。
struct BoundaryCheck<'a> {
    index: usize,
    entry: &'a CachedPage,
    zero_start: usize,
    physical: Option<u64>,
    within: usize,
}

impl BoundaryCheck<'_> {
    fn replacement(
        self,
        boundary: &mut Arc<[u8; PAGE_BYTES]>,
    ) -> Result<Arc<[u8; PAGE_BYTES]>, u64> {
        let Self {
            entry,
            zero_start,
            physical,
            ..
        } = self;
        let bytes = Arc::get_mut(boundary).ok_or(Error::BackingFailure.into_raw())?;
        if let Some(address) = physical {
            for (offset, byte) in bytes.iter_mut().enumerate() {
                // マッピングと共有する領域には Rust の参照を作らず 1 バイトずつ読む。
                *byte = unsafe { core::ptr::read_volatile((address + offset as u64) as *const u8) };
            }
        } else {
            bytes.copy_from_slice(entry.bytes.as_slice());
        }
        bytes[zero_start..].fill(0);

        // Arc の複製では割り当てが発生しない。検査失敗時も再利用できるよう元の所有権を残す。
        let replacement = boundary.clone();

        let Some(address) = physical else {
            return Ok(replacement);
        };

        // 全検査が完了し、呼び出し元がプライベート COW の別名を含めて PTE を停止し、TLB 無効化の応答を確認済み。
        for offset in zero_start..PAGE_BYTES {
            unsafe { core::ptr::write_volatile((address + offset as u64) as *mut u8, 0) };
        }

        Ok(replacement)
    }
}

impl VmObject {
    /// 外部ストレージやマッピングの変更前に、境界ページ用のバッファを専有する。
    /// 割り当て方法は呼び出し側で決めるため、テストではキャッシュ処理を差し替えずに割り当て失敗を再現できる。
    /// 新規・切り離し済みアドレス空間の許可判定との競合を防ぐため、準備中は VM 側でマッピングとプロセスのロックを保持する。
    pub(crate) fn prepare_extent(
        &self,
        old_length: u64,
        length: u64,
        allocate: impl FnOnce([u8; PAGE_BYTES]) -> Result<Arc<[u8; PAGE_BYTES]>, u64>,
    ) -> Result<PreparedExtent, u64> {
        let VmObjectSource::Provider {
            object, _io_lock, ..
        } = &self.source
        else {
            return Err(Error::InvalidArgument.into_raw());
        };
        PreparedExtent::prepare(
            self.object_key(),
            _io_lock.clone(),
            Some(object.clone()),
            old_length,
            length,
            allocate,
            None,
        )
    }
}

impl PreparedExtent {
    /// 提供元の所有者用の内部経路。呼び出し元は対象エンドポイントの名前空間で RECEIVE 権限を確認しておくこと。
    /// 架空のオープン記述を作らず、提供元への不要な解放通知を送らない。
    pub(crate) fn prepare_provider(
        key: ObjectKey,
        old_length: u64,
        length: u64,
        allocate: impl FnOnce([u8; PAGE_BYTES]) -> Result<Arc<[u8; PAGE_BYTES]>, u64>,
    ) -> Result<Self, u64> {
        if !matches!(key, ObjectKey::Provider { identity, .. } if identity != 0) {
            return Err(Error::InvalidArgument.into_raw());
        }
        let gate = PROVIDER_IO
            .lock()
            .try_get(
                key,
                crate::mem::object_io_native::new_lock,
                mnu_abi::status::Error::ResourceUnavailable,
            )
            .map_err(mnu_abi::status::Error::into_raw)?;
        Self::prepare(key, gate, None, old_length, length, allocate, None)
    }

    pub(crate) fn prepare_admitted(
        guard: ProviderIoGuard,
        old_length: u64,
        length: u64,
        allocate: impl FnOnce([u8; PAGE_BYTES]) -> Result<Arc<[u8; PAGE_BYTES]>, u64>,
    ) -> Result<Self, u64> {
        let gate = retain_cache_gate(guard.key)?;
        Self::prepare(
            guard.key,
            gate,
            None,
            old_length,
            length,
            allocate,
            Some(guard._guard),
        )
    }

    fn prepare(
        key: ObjectKey,
        gate: super::super::object_io::IoLock,
        provider: Option<Arc<ProviderObject>>,
        old_length: u64,
        length: u64,
        allocate: impl FnOnce([u8; PAGE_BYTES]) -> Result<Arc<[u8; PAGE_BYTES]>, u64>,
        admitted: Option<super::super::object_io::IoGuard>,
    ) -> Result<Self, u64> {
        let geometry = |length| {
            byte_extent::plan(
                old_length,
                length,
                PAGE_BYTES as u64,
                u64::MAX / PAGE_BYTES as u64,
            )
            .map_err(|error| match error {
                SizeError::Invalid => Error::InvalidArgument.into_raw(),
                SizeError::LimitExceeded => Error::LimitExceeded.into_raw(),
            })
        };
        let old_capacity = geometry(old_length)?.capacity;
        let plan = geometry(length)?;

        let io_guard = match admitted {
            Some(guard) => guard,
            None => gate
                .try_lock()
                .map_err(|_| Error::BackingFailure.into_raw())?
                .ok_or(Error::NotReady.into_raw())?,
        };

        let boundary = if plan.zero.is_some() {
            let mut bytes = allocate([0; PAGE_BYTES])?;
            // 公開までは複製できないこの処理だけがバッファを所有し、準備後の別名参照を禁止する。
            if Arc::get_mut(&mut bytes).is_none() {
                return Err(Error::InvalidArgument.into_raw());
            }
            Some(bytes)
        } else {
            None
        };

        // 最終的な PTE 設定とキャッシュ書き込みに対して予約を直列化する。
        // 先に割り当てを済ませ、失敗時にも準備済みページを無効化しない。
        let cache = PAGE_CACHE.lock();
        let io_guard = io_guard.reserve();
        let epoch = gate.generation();
        drop(cache);

        Ok(PreparedExtent {
            object: key,
            epoch,
            gate,
            _io_guard: io_guard,
            _provider: provider,
            old_length,
            old_capacity,
            plan,
            boundary,
            published: false,
        })
    }

    /// VM 側でサイズ変更範囲外を含めた全マッピングを停止し、全 CPU の応答を確認しておくこと。
    /// 記録を破棄するまで予約を維持する。ストレージへの問い合わせは行わない。
    pub(crate) fn mark_unavailable(&self) {
        let _cache = PAGE_CACHE.lock();
        self._io_guard.mark_unavailable();
    }

    pub(crate) fn revocation(&self) -> Option<(u64, u64)> {
        self.plan
            .invalidate
            .as_ref()
            .map(|range| (range.start, range.end))
    }

    pub(crate) fn boundary(&self) -> u64 {
        self.old_length.min(self.plan.length)
    }

    /// データ、未書き戻し範囲、世代、バッファ所有権を変えずに検証する。
    /// 外部ストレージの変更許可は別途必要であり、処理結果と所有者の終了も VM 側で扱う。
    pub(crate) fn preflight(&mut self) -> Result<(), u64> {
        let cache = PAGE_CACHE.lock();
        self.check(&cache).map(|_| ())
    }

    fn check<'a>(&mut self, cache: &'a [CachedPage]) -> Result<Option<BoundaryCheck<'a>>, u64> {
        if self.published {
            return Err(Error::InvalidArgument.into_raw());
        }
        if self.gate.is_unavailable() {
            return Err(Error::BackingFailure.into_raw());
        }
        if self.gate.generation() != self.epoch {
            return Err(Error::NotReady.into_raw());
        }

        let Some(zero) = &self.plan.zero else {
            return Ok(None);
        };
        let Some(index) = cache.iter().position(|entry| {
            entry.key.object == self.object
                && entry.key.page_index == zero.start / PAGE_BYTES as u64
        }) else {
            return Ok(None);
        };

        let entry = &cache[index];
        let boundary = self
            .boundary
            .as_mut()
            .ok_or(Error::BackingFailure.into_raw())?;
        Arc::get_mut(boundary).ok_or(Error::BackingFailure.into_raw())?;

        let physical = entry
            .frame_phys
            .map(|frame| {
                crate::mem::paging::physical_memory_offset()
                    .and_then(|offset| offset.checked_add(frame))
                    .filter(|start| start.checked_add(PAGE_BYTES as u64 - 1).is_some())
                    .ok_or(Error::BackingFailure.into_raw())
            })
            .transpose()?;

        let page_start = entry
            .key
            .page_index
            .checked_mul(PAGE_BYTES as u64)
            .ok_or(Error::BackingFailure.into_raw())?;
        let within = self
            .plan
            .length
            .checked_sub(page_start)
            .ok_or(Error::BackingFailure.into_raw())?
            .min(PAGE_BYTES as u64) as usize;

        Ok(Some(BoundaryCheck {
            index,
            entry,
            zero_start: (zero.start % PAGE_BYTES as u64) as usize,
            physical,
            within,
        }))
    }

    /// IPC や割り当てを行わず、キャッシュだけを確定する。外部ストレージの確定は別に扱う。
    /// 変更前に全検査を済ませるため、世代が一致しなければキャッシュ、フレーム内容、未書き戻し範囲を変えない。
    pub(crate) fn commit(mut self) -> Result<(), u64> {
        self.publish()
    }

    /// 予約を保ったまま一度だけ公開する。PTE の復元または解放が終わるまで、上位の変更記録でこの所有者を保持すること。
    /// 失敗時も予約を維持して PTE を先に復元できるようにする。ここではローカルキャッシュのみを変更する。
    pub(crate) fn publish(&mut self) -> Result<(), u64> {
        let mut cache = PAGE_CACHE.lock();
        let checked = self.check(&cache)?;
        if self.plan.length == self.old_length {
            self.published = true;
            return Ok(());
        }

        if let Some(checked) = checked {
            let index = checked.index;
            let within = checked.within;
            let boundary = self
                .boundary
                .as_mut()
                .ok_or(Error::BackingFailure.into_raw())?;

            let replacement = checked.replacement(boundary)?;

            let entry = &mut cache[index];
            entry.valid_len = if self.plan.length < self.old_length {
                entry.valid_len.min(within)
            } else {
                within
            };
            entry.dirty_range = entry.dirty_range.and_then(|(start, end)| {
                let end = end.min(entry.valid_len);
                (start < end).then_some((start, end))
            });
            entry.bytes = replacement;
            entry.version = entry.version.wrapping_add(1);
        }

        // 拡張時にも古い終端以降のキャッシュを破棄する。新たに確保した範囲を裏付けなしと誤判定し続けるのを防ぐ。
        let keep_below = if self.plan.length < self.old_length {
            self.plan.capacity
        } else {
            self.old_capacity
        };
        cache.retain(|entry| {
            entry.key.object != self.object || entry.key.page_index < keep_below / PAGE_BYTES as u64
        });

        bump_cache_mutation_epoch(self.object);
        self.published = true;
        Ok(())
    }
}

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use mnu_abi::status::Error as NativeError;

use super::shared_pages::{PageError, ResizeError, SharedPages, SizeError};
use crate::interrupt::spinlock::SpinLock;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
const PAGE_BYTES: u64 = super::vm_object::PAGE_BYTES as u64;

/// 匿名メモリの実体を所有する。他プロセスの仮想アドレスには依存しない。
pub struct SharedMemory {
    id: u64,
    generation: AtomicU64,
    pages: SpinLock<SharedPages<OwnedFrame>>,
}

struct OwnedFrame(u64);

impl OwnedFrame {
    /// SharedPages への登録までは非公開。呼び出し側は登録用に返す前にページ全体を初期化する。
    fn allocate() -> Result<Self, NativeError> {
        let frame = super::frame::allocate_frame().map_err(|_| NativeError::ResourceUnavailable)?;
        Ok(Self(frame.start_address().as_u64()))
    }

    fn address(&self, physical_offset: u64) -> Result<*mut u8, NativeError> {
        let start = physical_offset
            .checked_add(self.0)
            .ok_or(NativeError::BackingFailure)?;
        start
            .checked_add(PAGE_BYTES - 1)
            .ok_or(NativeError::BackingFailure)?;
        Ok(start as *mut u8)
    }
}

/// 専用バッファと、ユーザー空間にもマップされ得る固定済みの RAM ページとの間で転送する。
/// 両領域は重ならず、それぞれ count バイトを確保する。並行して変更され得るページを
/// Rust のスライスとして借用しない。スナップショットが必要な側でコピーの内容を検証する。
#[inline]
unsafe fn transfer(source: *const u8, destination: *mut u8, count: usize) {
    // メモリへの副作用を伴うアセンブリを使い、コンパイラから見えないマッピングへの
    // アクセスも保持する。Rust に入る時点で DF はクリア済み。
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "rep movsb",
            inout("rsi") source => _,
            inout("rdi") destination => _,
            inout("rcx") count => _,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(not(target_arch = "x86_64"))]
    for index in 0..count {
        unsafe {
            let byte = core::ptr::read_volatile(source.add(index));
            core::ptr::write_volatile(destination.add(index), byte);
        }
    }
}

impl Drop for OwnedFrame {
    fn drop(&mut self) {
        super::paging::release_user_frame(self.0);
    }
}

impl SharedMemory {
    pub fn new(length: u64, maximum_pages: u64) -> Result<Self, NativeError> {
        let pages = SharedPages::new(length, PAGE_BYTES, maximum_pages);
        Self::from_pages(pages)
    }

    /// サイズ変更を明示的に許すネイティブ RAM オブジェクトをバイト単位で作る。
    pub(crate) fn new_resizable(length: u64, maximum_pages: u64) -> Result<Self, NativeError> {
        Self::from_pages(SharedPages::new_bytes(length, PAGE_BYTES, maximum_pages))
    }

    fn from_pages(pages: Result<SharedPages<OwnedFrame>, SizeError>) -> Result<Self, NativeError> {
        let pages = pages.map_err(|error| match error {
            SizeError::Invalid => NativeError::InvalidArgument,
            SizeError::LimitExceeded => NativeError::ResourceUnavailable,
        })?;
        let id = NEXT_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| NativeError::ResourceUnavailable)?;
        Ok(Self {
            id,
            generation: AtomicU64::new(0),
            pages: SpinLock::new(pages),
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn length(&self) -> u64 {
        self.pages.lock().length()
    }

    /// 遅延割り当てを発生させずに保持中の RAM を調べる。
    pub(crate) fn page_is_resident(&self, index: u64) -> bool {
        self.pages.lock().is_resident(index)
    }
    pub fn contains_range(&self, offset: u64, length: u64) -> bool {
        self.pages.lock().contains_range(offset, length)
    }

    fn page(&self, index: u64) -> Result<(Arc<OwnedFrame>, u64), NativeError> {
        let mut pages = self.pages.lock();
        let page = Self::populate(&mut pages, index)?;
        Ok((page, self.generation.load(Ordering::Relaxed)))
    }

    fn populate(
        pages: &mut SharedPages<OwnedFrame>,
        index: u64,
    ) -> Result<Arc<OwnedFrame>, NativeError> {
        pages
            .page_or_try_insert(index, || {
                super::frame::allocate_zeroed_frame()
                    .map(|frame| OwnedFrame(frame.start_address().as_u64()))
                    .map_err(|_| NativeError::ResourceUnavailable)
            })
            .map_err(Self::page_error)
    }

    fn page_error(error: PageError<NativeError>) -> NativeError {
        match error {
            PageError::OutOfBounds => NativeError::InvalidArgument,
            PageError::Allocation(error) => error,
        }
    }

    /// 既存ページは別のマッピングからも見えるため直接更新する。
    /// 未配置ならフレーム全体を初期化してから所有者を公開する。
    fn write_full_page(
        pages: &mut SharedPages<OwnedFrame>,
        index: u64,
        physical_offset: u64,
        bytes: &[u8; PAGE_BYTES as usize],
    ) -> Result<(), NativeError> {
        let write = |page: &OwnedFrame| {
            let address = page.address(physical_offset)?;
            // 安全性: 専用の入力と固定済みの出力は各 1 ページ分。
            // マップされ得るフレームへの参照は外に渡さない。
            unsafe { transfer(bytes.as_ptr(), address, bytes.len()) };
            Ok::<(), NativeError>(())
        };
        let mut initialized = false;
        let page = pages
            .page_or_try_insert(index, || {
                let page = OwnedFrame::allocate()?;
                write(&page)?;
                initialized = true;
                Ok(page)
            })
            .map_err(Self::page_error)?;
        if !initialized {
            write(&page)?;
        }
        Ok(())
    }

    /// 常駐するユーザー領域からページ全体への初回書き込みを試みる。
    /// 呼び出し側はプロセスとルートを排他し、入力全域を検証済み。
    /// サイズ変更と同様にプロセス、実体の順でロックし、フォルト処理や IPC は行わない。
    /// 別名マッピングを含む既存ページには一時バッファを介して書き込む。
    pub(crate) fn try_write_resident_page(
        &self,
        offset: u64,
        table: u64,
        source: u64,
    ) -> Result<bool, NativeError> {
        let mut pages = self.pages.lock();
        if offset % PAGE_BYTES != 0 || !pages.contains_range(offset, PAGE_BYTES) {
            return Ok(false);
        }
        let mut inserted = false;
        let result = pages.page_or_try_insert(offset / PAGE_BYTES, || {
            let direct = super::paging::physical_memory_offset().ok_or(None)?;
            let page = OwnedFrame::allocate().map_err(Some)?;
            let address = page.address(direct).map_err(Some)?;
            // 安全性: 新規フレームにユーザーマッピングはない。途中で失敗しても古い内容を公開しない。
            let out =
                unsafe { core::slice::from_raw_parts_mut(address.cast(), PAGE_BYTES as usize) };
            super::paging::copy_from_user_uninit(table, source, out).map_err(|_| None)?;
            inserted = true;
            Ok(page)
        });
        match result {
            Ok(_) => Ok(inserted),
            Err(PageError::Allocation(Some(error))) => Err(error),
            Err(PageError::Allocation(None) | PageError::OutOfBounds) => Ok(false),
        }
    }

    /// 呼び出し側の参照を取得する。解放には release_user_frame を使う。
    pub fn retain_page(&self, index: u64) -> Result<u64, NativeError> {
        self.prepare_page(index).map(|(frame, _)| frame)
    }

    /// 連続する RAM ページを先頭から上限まで空きの書き込み可能な末端に配置する。
    /// VM 編集側でサイズ変更を排他する。公開まで所有者をロックし、各末端に参照を一つ渡す。
    /// 先頭から配置できなければ通常の単一ページのフォルト処理に戻る。
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn install_write_run<'a, T: 'a>(
        &self,
        first: u64,
        vacant: impl Iterator<Item = &'a mut T>,
        mut install: impl FnMut(&mut T, u64),
    ) -> u64 {
        let mut pages = self.pages.lock();
        let mut installed = 0;
        for leaf in vacant.take(32) {
            let Some(index) = first.checked_add(installed) else {
                break;
            };
            let Ok(page) = Self::populate(&mut pages, index) else {
                break;
            };
            let Ok(_) = super::paging::retain_shared_user_frame(page.0) else {
                break;
            };
            install(leaf, page.0);
            installed += 1;
        }
        installed
    }

    /// フレーム参照と世代を同じ排他区間で取得する。
    pub(crate) fn prepare_page(&self, index: u64) -> Result<(u64, u64), NativeError> {
        let (page, generation) = self.page(index)?;
        super::paging::retain_shared_user_frame(page.0)
            .map_err(|_| NativeError::ResourceUnavailable)?;
        Ok((page.0, generation))
    }

    /// 専用ページの読み込み前に排他下で世代を記録する。
    pub(crate) fn generation(&self) -> u64 {
        let _pages = self.pages.lock();
        self.generation.load(Ordering::Relaxed)
    }

    /// 最終的な PTE 設定までサイズと世代を固定し、縮小後に再拡張した領域への古いページの配置を防ぐ。
    pub(crate) fn with_generation_native<T>(
        &self,
        generation: u64,
        install: impl FnOnce() -> Result<T, mnu_abi::status::Error>,
    ) -> Result<T, mnu_abi::status::Error> {
        let _pages = self.pages.lock();
        if self.generation.load(Ordering::Relaxed) != generation {
            return Err(mnu_abi::status::Error::NotReady);
        }
        install()
    }

    /// VM 管理側はマッピング変更を排他し、拡張時の境界も含む全指定範囲を無効化して
    /// 他 CPU の TLB 無効化完了を待つ。境界アドレスは無効化や変更より先に検証する。
    pub(crate) fn resize_with(
        &self,
        length: u64,
        revoke: impl FnOnce(u64, u64) -> Result<(), NativeError>,
    ) -> Result<(), NativeError> {
        self.resize_transaction(length, |start, end, commit| {
            revoke(start, end)?;
            Ok(commit.commit())
        })
    }

    pub(crate) fn resize_transaction(
        &self,
        length: u64,
        coordinate: impl for<'a> FnOnce(
            u64,
            u64,
            super::shared_pages::ResizeCommit<'a>,
        )
            -> Result<super::shared_pages::ResizeCommitted<'a>, NativeError>,
    ) -> Result<(), NativeError> {
        let mut pages = self.pages.lock();
        if pages.length() == length {
            return Ok(());
        }
        let next = self
            .generation
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or(NativeError::ResourceUnavailable)?;
        pages
            .resize_bytes_transaction(
                length,
                |page, range| {
                    let base = super::paging::physical_memory_offset()
                        .and_then(|offset| offset.checked_add(page.0))
                        .ok_or(NativeError::BackingFailure)?;
                    let start = base
                        .checked_add(range.start)
                        .ok_or(NativeError::BackingFailure)?;
                    base.checked_add(range.end)
                        .ok_or(NativeError::BackingFailure)?;
                    Ok((start, range.end - range.start))
                },
                coordinate,
                |_, (start, count)| {
                    unsafe { zero_boundary(start, count) };
                },
            )
            .map_err(|error| match error {
                ResizeError::Size(SizeError::Invalid) => NativeError::InvalidArgument,
                ResizeError::Size(SizeError::LimitExceeded) => NativeError::ResourceUnavailable,
                ResizeError::Revocation(error) => error,
                ResizeError::Preparation(error) => error,
            })?;
        self.generation.store(next, Ordering::Release);
        Ok(())
    }

    /// 空き領域のフレームを割り当てず、常駐データの二重クリアも避けてスナップショットを取得する。
    /// マッピング経由の書き込みは続くため、利用側は必ずコピーを認証する。
    pub(crate) fn snapshot(&self, maximum: usize) -> Result<alloc::vec::Vec<u8>, NativeError> {
        let length = usize::try_from(self.length())
            .ok()
            .filter(|&n| n <= maximum)
            .ok_or(NativeError::LimitExceeded)?;
        let mut bytes = alloc::vec::Vec::<u8>::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| NativeError::ResourceUnavailable)?;

        let pages = self.pages.lock();
        if pages.length() != length as u64 {
            return Err(NativeError::BackingFailure);
        }
        let physical =
            super::paging::physical_memory_offset().ok_or(NativeError::BackingFailure)?;
        for (index, page) in pages.resident_pages() {
            let start = usize::try_from(index)
                .ok()
                .and_then(|i| i.checked_mul(PAGE_BYTES as usize))
                .filter(|&at| at >= bytes.len() && at < length)
                .ok_or(NativeError::BackingFailure)?;
            // 新規領域のうち未配置ページだけを明示的にゼロで埋める。
            bytes.resize(start, 0);
            let count = (length - start).min(PAGE_BYTES as usize);
            let source = page.address(physical)?;
            let target = &mut bytes.spare_capacity_mut()[..count];
            // 安全性: ロック中の所有者がページを保持し、新規の専用出力とは重ならない。
            // 転送で未使用領域の対象範囲をすべて初期化した後に長さを公開する。
            unsafe {
                transfer(source, target.as_mut_ptr().cast(), count);
                bytes.set_len(start + count);
            }
        }
        bytes.resize(length, 0);
        Ok(bytes)
    }

    pub fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize, NativeError> {
        let mut pages = self.pages.lock();
        let backing_length = pages.length();
        if offset > backing_length {
            return Err(NativeError::InvalidArgument);
        }
        let length = output.len().min((backing_length - offset) as usize);
        Self::copy(&mut pages, offset, Transfer::Read(&mut output[..length]))?;
        Ok(length)
    }

    pub fn write_at(&self, offset: u64, input: &[u8]) -> Result<usize, NativeError> {
        let mut pages = self.pages.lock();
        if !pages.contains_range(offset, input.len() as u64) {
            return Err(NativeError::InvalidArgument);
        }
        Self::copy(&mut pages, offset, Transfer::Write(input))?;
        Ok(input.len())
    }

    fn copy(
        pages: &mut SharedPages<OwnedFrame>,
        offset: u64,
        mut buffer: Transfer<'_>,
    ) -> Result<(), NativeError> {
        let physical_offset =
            super::paging::physical_memory_offset().ok_or(NativeError::BackingFailure)?;
        let length = match &buffer {
            Transfer::Read(output) => output.len(),
            Transfer::Write(input) => input.len(),
        };
        let mut done = 0;
        while done < length {
            let current = offset + done as u64;
            let index = current / PAGE_BYTES;
            let within = (current % PAGE_BYTES) as usize;
            let count = (length - done).min(PAGE_BYTES as usize - within);
            let chunk = done..done + count;
            Self::copy_chunk(pages, index, physical_offset, within, &mut buffer, chunk)?;
            done += count;
        }
        Ok(())
    }

    fn copy_chunk(
        pages: &mut SharedPages<OwnedFrame>,
        index: u64,
        physical_offset: u64,
        within: usize,
        buffer: &mut Transfer<'_>,
        chunk: core::ops::Range<usize>,
    ) -> Result<(), NativeError> {
        let count = chunk.len();
        if let Transfer::Write(input) = buffer {
            if count == PAGE_BYTES as usize {
                let bytes = input[chunk]
                    .try_into()
                    .map_err(|_| NativeError::InvalidArgument)?;
                return Self::write_full_page(pages, index, physical_offset, bytes);
            }
        }

        let page = Self::populate(pages, index)?;
        let ptr = page.address(physical_offset)?.wrapping_add(within);
        // 安全性: 所有者がページ内の転送範囲全体を固定している。
        unsafe {
            match buffer {
                Transfer::Read(out) => transfer(ptr, out[chunk].as_mut_ptr(), count),
                Transfer::Write(src) => transfer(src[chunk].as_ptr(), ptr, count),
            }
        }

        Ok(())
    }
}

enum Transfer<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

// 呼び出し側は境界の全域を検証し、対象のマッピングを無効化しておく。
unsafe fn zero_boundary(start: u64, count: u64) {
    // 無効化後は失敗し得る処理を行わず、他 CPU もマップする物理領域への参照を作らない。
    for offset in 0..count {
        unsafe { core::ptr::write_volatile((start + offset) as *mut u8, 0) };
    }
}

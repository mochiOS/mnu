use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use mnu_abi::status::Error as NativeError;

use super::shared_pages::{PageError, ResizeError, SharedPages, SizeError};
use crate::interrupt::spinlock::SpinLock;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
const PAGE_BYTES: u64 = super::vm_object::PAGE_BYTES as u64;

/// Owns anonymous backing storage, not another process's virtual memory.
pub struct SharedMemory {
    id: u64,
    generation: AtomicU64,
    pages: SpinLock<SharedPages<OwnedFrame>>,
}

struct OwnedFrame(u64);

impl OwnedFrame {
    /// Private until the owner is inserted into SharedPages. The caller
    /// must initialize the complete page before returning it for insertion.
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

/// Transfer between a private buffer and a pinned, possibly user-mapped RAM
/// page. Neither range may overlap and both must cover exactly `count` bytes.
/// The page can change concurrently, so never borrow it as a Rust slice.
/// Callers requiring a snapshot must validate the private copy.
#[inline]
unsafe fn transfer(source: *const u8, destination: *mut u8, count: usize) {
    // Non-pure asm with memory effects keeps the accesses observable even
    // when the compiler cannot see the mapping. DF is clear at Rust entry.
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

    /// Byte extent constructor for explicitly resizable native RAM objects.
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

    /// Inspect retained backing RAM without triggering lazy population.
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

    /// An existing page may have live aliases, so update it in place. For a
    /// missing page, initialize the entire frame before publishing its owner.
    fn write_full_page(
        pages: &mut SharedPages<OwnedFrame>,
        index: u64,
        physical_offset: u64,
        bytes: &[u8; PAGE_BYTES as usize],
    ) -> Result<(), NativeError> {
        let write = |page: &OwnedFrame| {
            let address = page.address(physical_offset)?;
            // SAFETY: the private source and pinned destination cover one
            // whole page. No reference to the possibly mapped frame escapes.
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

    /// Try a complete first write from a resident user range. The caller
    /// holds process/root exclusion and has admitted the entire source.
    /// Lock order is process then backing, as for resize. No fault handling
    /// or IPC here. Existing pages (including aliases) use staged writes.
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
            // SAFETY: a newly allocated frame cannot be mapped by any user.
            // Keep its old contents unobservable, including on partial failure.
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

    /// Retains a frame for the caller; release it with `release_user_frame`.
    pub fn retain_page(&self, index: u64) -> Result<u64, NativeError> {
        self.prepare_page(index).map(|(frame, _)| frame)
    }

    /// Install a bounded prefix of consecutive RAM pages into vacant writable
    /// leaves. The VM editor excludes resize. Keep the owner locked through
    /// publication, transferring exactly one retained reference to each leaf.
    /// A missing prefix falls back to the normal single-page fault.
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
            let Some(index) = first.checked_add(installed) else { break };
            let Ok(page) = Self::populate(&mut pages, index) else { break };
            if super::paging::retain_shared_user_frame(page.0).is_err() {
                break;
            }
            install(leaf, page.0);
            installed += 1;
        }
        installed
    }

    /// The retained frame and generation come from one serialized population.
    pub(crate) fn prepare_page(&self, index: u64) -> Result<(u64, u64), NativeError> {
        let (page, generation) = self.page(index)?;
        super::paging::retain_shared_user_frame(page.0)
            .map_err(|_| NativeError::ResourceUnavailable)?;
        Ok((page.0, generation))
    }

    /// Capture the serialized epoch before loading private page bytes.
    pub(crate) fn generation(&self) -> u64 {
        let _pages = self.pages.lock();
        self.generation.load(Ordering::Relaxed)
    }

    /// Keep size/epoch stable through the final PTE installation. This prevents
    /// an old prepared page from being installed after shrink and regrowth.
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

    /// The VM coordinator must exclude mapping changes, revoke every supplied
    /// range (including a growth boundary) and acknowledge remote TLBs before
    /// returning. Boundary pointer validation precedes revocation and mutation.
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
                    // No fallible operations after revocation. Never form a
                    // reference to physical bytes also mapped by another CPU.
                    for offset in 0..count {
                        unsafe { core::ptr::write_volatile((start + offset) as *mut u8, 0) };
                    }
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

    /// Take an owned snapshot without allocating RAM frames for holes or
    /// clearing resident data twice. Mapped writers may still change the
    /// source. Consumers must authenticate the private copy before using it.
    pub(crate) fn snapshot(&self, maximum: usize) -> Result<alloc::vec::Vec<u8>, NativeError> {
        let length = usize::try_from(self.length())
            .ok()
            .filter(|&n| n <= maximum)
            .ok_or(NativeError::LimitExceeded)?;
        let mut bytes = alloc::vec::Vec::<u8>::new();
        bytes.try_reserve_exact(length).map_err(|_| NativeError::ResourceUnavailable)?;

        let pages = self.pages.lock();
        if pages.length() != length as u64 {
            return Err(NativeError::BackingFailure);
        }
        let physical = super::paging::physical_memory_offset().ok_or(NativeError::BackingFailure)?;
        for (index, page) in pages.resident_pages() {
            let start = usize::try_from(index)
                .ok()
                .and_then(|i| i.checked_mul(PAGE_BYTES as usize))
                .filter(|&at| at >= bytes.len() && at < length)
                .ok_or(NativeError::BackingFailure)?;
            // Only absent pages need explicit zeroes in the new allocation.
            bytes.resize(start, 0);
            let count = (length - start).min(PAGE_BYTES as usize);
            let source = page.address(physical)?;
            let target = &mut bytes.spare_capacity_mut()[..count];
            // SAFETY: the page is held by the locked owner. The fresh, private
            // destination cannot alias it. transfer writes every byte in the
            // selected spare range before we expose the initialized prefix.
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
            match &mut buffer {
                Transfer::Write(input) if count == PAGE_BYTES as usize => {
                    let bytes = input[chunk]
                        .try_into()
                        .map_err(|_| NativeError::InvalidArgument)?;
                    Self::write_full_page(pages, index, physical_offset, bytes)?;
                }
                operation => {
                    let page = Self::populate(pages, index)?;
                    let ptr = page.address(physical_offset)?.wrapping_add(within);
                    // SAFETY: the owner pins the entire in-page chunk.
                    unsafe {
                        match operation {
                            Transfer::Read(out) => transfer(ptr, out[chunk].as_mut_ptr(), count),
                            Transfer::Write(src) => transfer(src[chunk].as_ptr(), ptr, count),
                        }
                    }
                }
            }
            done += count;
        }
        Ok(())
    }
}

enum Transfer<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

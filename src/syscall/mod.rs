//! システムコール

pub mod address_wait;
pub mod capability;
pub mod diagnostic;
pub mod dma;
pub mod exec;
pub mod execution;
pub mod fs;
pub mod handle;
#[cfg(feature = "performance-instrumentation")]
mod instrumentation;
pub mod io;
pub mod ipc;
pub mod memory;
mod memory_copy;
mod owned_buffer;
pub mod performance;
mod platform_power;
pub mod process;
mod process_stack;
pub mod security;
pub mod storage;
pub mod syscall_entry;
pub mod task;
mod thread_local;
pub mod time;
pub mod upcall;
mod user_output;
mod usercopy_error;
pub(crate) use upcall::prepare_user_exception;
pub(crate) use user_output::with_user_output_native;

mod types;

#[cfg(feature = "performance-instrumentation")]
use instrumentation::{allocation_subsystem_for_syscall, vfs_latency_metric};
use crate::capability::{KernelAuthority, KernelCapability, KernelObjectRef};
use alloc::string::String;
use alloc::vec::Vec;

const FIRMWARE_PRESENT_MAX: usize = mnu_abi::hypervisor::FIRMWARE_FRAMEBUFFER_MAX_TRANSFER;
static FIRMWARE_PRESENT_BUFFER: crate::interrupt::spinlock::SpinLock<[u8; FIRMWARE_PRESENT_MAX]> =
    crate::interrupt::spinlock::SpinLock::new([0; FIRMWARE_PRESENT_MAX]);
const PLATFORM_PRESENT_MAX: usize = 1024 * 1024;
static PRESENT_BUFFERS: owned_buffer::Pool = owned_buffer::Pool::new(PLATFORM_PRESENT_MAX);

/// ユーザー空間ポインタの有効性を検証する
///
/// ポインタが null でなく、ユーザー空間のアドレス範囲内にあること、
/// かつ `ptr + len` がオーバーフローしないことを確認する。
///
/// x86-64 canonical ユーザー空間上限: 0x0000_7FFF_FFFF_FFFF
pub fn validate_user_ptr(ptr: u64, len: u64) -> bool {
    fn readable_limit(
        process: &crate::task::Process,
        table: u64,
        address: u64,
        end: u64,
        scan: &mut crate::mem::scan_budget::Budget,
    ) -> Option<u64> {
        let mut next = (address | 0xfff).saturating_add(1).min(end);
        for region in process.memory_regions() {
            scan.take(1).then_some(())?;
            if region.contains(address) {
                // 二分探索の最大比較回数もメタデータや PTE と同じ予算に計上する。
                scan.take(usize::BITS as usize).then_some(())?;
                return Some(region.readable_until(address)?.min(end));
            }
            if region.start() > address {
                next = next.min(region.start());
            }
        }

        // ELF、初期スタック、借用ページには予約記録がない場合がある。
        // このページだけを調べ、次の領域の先頭を飛び越さない。
        (scan.take(4) && crate::mem::paging::is_user_range_mapped_in_table(table, address, 1))
            .then_some(next)
    }

    fn check_range(process: &crate::task::Process, mut address: u64, end: u64) -> Option<()> {
        let table = process.page_table()?;
        let mut scan = crate::mem::scan_budget::Budget::new();
        while address < end {
            let next = readable_limit(process, table, address, end, &mut scan)?;
            address = (next > address).then_some(next)?;
        }
        Some(())
    }

    if !is_canonical_user_range(ptr, len) {
        return false;
    }
    if len == 0 {
        return true;
    }

    let pid = match crate::task::current_thread_id()
        .and_then(|tid| crate::task::with_thread(tid, |thread| thread.process_id()))
    {
        Some(pid) => pid,
        None => return false,
    };
    crate::task::with_process(pid, |process| check_range(process, ptr, ptr + len).is_some())
        .unwrap_or(false)
}

fn current_user_page_table() -> Option<u64> {
    crate::task::current_thread_id()
        .and_then(|tid| crate::task::with_thread(tid, |t| t.process_id()))
        .and_then(|pid| crate::task::with_process(pid, |p| p.page_table()))
        .flatten()
}

fn is_canonical_user_range(addr: u64, len: u64) -> bool {
    const USER_SPACE_END: u64 = 0x0000_7FFF_FFFF_FFFF;
    if addr == 0 || addr > USER_SPACE_END {
        return false;
    }
    let end_inclusive = if len == 0 {
        addr
    } else {
        match addr.checked_add(len - 1) {
            Some(end) => end,
            None => return false,
        }
    };
    end_inclusive <= USER_SPACE_END
}

/// ユーザー空間の null 終端文字列を最大長付きで読み取り、カーネル所有の `String` を返す。
pub fn read_user_cstring(ptr: u64, max_len: usize) -> Result<String, mnu_abi::status::Error> {
    use mnu_abi::status::Error;

    if ptr == 0 || max_len == 0 {
        return Err(Error::InvalidArgument);
    }

    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(max_len)
        .map_err(|_| Error::ResourceUnavailable)?;
    for i in 0..max_len {
        let addr = ptr.checked_add(i as u64).ok_or(Error::InvalidAddress)?;
        let mut one = [0u8; 1];
        copy_from_user_native(addr, &mut one)?;
        let b = one[0];
        if b == 0 {
            return String::from_utf8(bytes).map_err(|_| Error::InvalidArgument);
        }
        bytes.push(b);
    }
    Err(Error::InvalidArgument)
}

pub fn map_physical_range(virt_addr: u64, phys_addr: u64, size: u64) -> u64 {
    use mnu_abi::status::Error;
    if virt_addr == 0
        || size == 0
        || (virt_addr & 0xfff) != 0
        || (phys_addr & 0xfff) != 0
        || (size & 0xfff) != 0
    {
        return Error::InvalidArgument.into_raw();
    }
    if !is_canonical_user_range(virt_addr, size) {
        return Error::InvalidAddress.into_raw();
    }
    if !crate::mem::frame::is_allowed_mmio_range(phys_addr, size) {
        crate::audit::log(
            crate::audit::AuditEventKind::Policy,
            "MapPhysicalRange rejected non-MMIO or allocator-owned physical range",
        );
        return Error::AccessDenied.into_raw();
    }

    let pid = match crate::syscall::security::current_process_id() {
        Some(pid) => pid,
        None => return Error::NotReady.into_raw(),
    };
    let requested_authority = KernelAuthority::new(
        KernelCapability::PhysMap,
        KernelObjectRef::MmioRegion {
            base: phys_addr,
            size,
        },
    );
    if !crate::task::process_has_kernel_authority(pid, &requested_authority) {
        return Error::AccessDenied.into_raw();
    }
    map_borrowed_range_for_process(
        pid,
        virt_addr,
        phys_addr,
        size,
        crate::mem::paging::MappingCache::Uncached,
    )
}

fn map_borrowed_range_for_process(
    pid: crate::task::ProcessId,
    virt_addr: u64,
    phys_addr: u64,
    size: u64,
    cache: crate::mem::paging::MappingCache,
) -> u64 {
    use mnu_abi::status::Error;
    if !is_canonical_user_range(virt_addr, size) {
        return Error::InvalidAddress.into_raw();
    }
    let writable = true;
    let mapping = crate::task::MmioMapping::new(virt_addr, size, phys_addr, writable);
    let outcome = crate::task::with_process_mut(pid, |proc| {
        use crate::mem::{mapping_revocation as transaction, mapping_revocation_native::Native};
        let pt_phys = proc.page_table().ok_or(Error::NotReady.into_raw())?;
        if proc.mmio_mapping_count() >= proc.resource_limits().max_mmio_ranges {
            return Err(Error::LimitExceeded.into_raw());
        }
        if crate::mem::paging::is_user_range_occupied_in_table(pt_phys, virt_addr, size) {
            return Err(Error::AlreadyExists.into_raw());
        }
        proc.add_mmio_mapping(mapping.clone())
            .map_err(Error::into_raw)?;
        if let Err(error) = crate::mem::paging::map_physical_range_to_user(
            pt_phys, virt_addr, phys_addr, size, cache,
        ) {
            let failure = memory::memory_protection_error(error).into_raw();
            // ロールバック中はルートを保持し、フォルト、複製、サイズ変更を排除する。
            // 借用した MMIO フレームは TLB 確認応答後に切り離す。
            let mut backend = unsafe { Native::for_process(proc, false) };
            transaction::revoke([(pt_phys, virt_addr, virt_addr + size)], &mut backend).map_err(
                |error| match error {
                    transaction::Error::InvalidRange => Error::InvalidArgument.into_raw(),
                    transaction::Error::Allocation => Error::ResourceUnavailable.into_raw(),
                    transaction::Error::Backend(error) => error.into_raw(),
                },
            )?;
            // 失効失敗時は復元した部分マッピングのメタデータを残す。
            // 所有記録を持たない有効な PTE を残してはならない。
            proc.remove_mmio_mapping(virt_addr, size);
            return Err(failure);
        }
        Ok(())
    });
    match outcome {
        Some(Ok(())) => SUCCESS,
        Some(Err(error)) => error,
        None => Error::NotReady.into_raw(),
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UserFramebufferInfo {
    addr: u64,
    size: u64,
    width: u32,
    height: u32,
    stride: u32,
    format: u32,
}

pub fn get_framebuffer_info(out_ptr: u64) -> u64 {
    use mnu_abi::status::Error;

    let mediated = crate::hypervisor_guest::is_active();
    let out = if let Some(info) = crate::util::framebuffer::get_info() {
        UserFramebufferInfo {
            addr: if mediated { 0 } else { info.addr },
            size: info.size as u64,
            width: info.width as u32,
            height: info.height as u32,
            stride: info.stride as u32,
            format: 1 | if mediated {
                mnu_abi::hypervisor::FRAMEBUFFER_FORMAT_MEDIATED
            } else {
                0
            },
        }
    } else if mediated {
        let info = match crate::platform::display_info() {
            Ok(info) => info,
            Err(error) => return error.native().into_raw(),
        };
        UserFramebufferInfo {
            addr: info.surface_address,
            size: if info.shared_surface {
                info.surface_size
            } else {
                u64::from(info.stride)
                    .saturating_mul(u64::from(info.height))
                    .saturating_mul(4)
            },
            width: info.width,
            height: info.height,
            stride: info.stride,
            format: 1 | if info.shared_surface {
                mnu_abi::hypervisor::FRAMEBUFFER_FORMAT_SHARED_SURFACE
            } else {
                0
            },
        }
    } else {
        return Error::NotReady.into_raw();
    };
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (&out as *const UserFramebufferInfo).cast::<u8>(),
            core::mem::size_of::<UserFramebufferInfo>(),
        )
    };
    match copy_to_user_native(out_ptr, bytes) {
        Ok(()) => SUCCESS,
        Err(error) => error.into_raw(),
    }
}

pub fn present_framebuffer(position: u64, size: u64, pixels_ptr: u64, pixels_len: u64) -> u64 {
    use crate::capability::Capability;
    use mnu_abi::status::Error;

    if !crate::syscall::security::caller_has_any_capability(&[Capability::DisplayPresent]) {
        return Error::AccessDenied.into_raw();
    }
    let x = position as u32;
    let y = (position >> 32) as u32;
    let width = size as u32;
    let height = (size >> 32) as u32;
    let Some(expected) = usize::try_from(width)
        .ok()
        .and_then(|width| {
            usize::try_from(height)
                .ok()
                .and_then(|height| width.checked_mul(height))
        })
        .and_then(|pixels| pixels.checked_mul(4))
    else {
        return Error::LimitExceeded.into_raw();
    };
    if pixels_ptr == 0 {
        return Error::InvalidAddress.into_raw();
    }
    if pixels_len != expected as u64 || expected == 0 {
        return Error::InvalidArgument.into_raw();
    }
    let firmware =
        crate::hypervisor_guest::is_active() && crate::util::framebuffer::get_info().is_some();
    let transfer_limit = if firmware {
        FIRMWARE_PRESENT_MAX
    } else {
        match crate::platform::display_transfer_limit() {
            Ok(limit) if limit != 0 && limit <= PLATFORM_PRESENT_MAX => limit,
            Ok(_) => return Error::BackingFailure.into_raw(),
            Err(error) => return error.native().into_raw(),
        }
    };
    if expected > transfer_limit {
        return Error::LimitExceeded.into_raw();
    }
    let mut pixels = match PRESENT_BUFFERS.acquire(expected) {
        Ok(pixels) => pixels,
        Err(error) => return error.into_raw(),
    };
    // スナップショットは専有済み。キャッシュやファームウェアバッファのロック中に
    // プロバイダのフォルト処理やプラットフォームのコールバックを呼んではならない。
    if let Err(error) = copy_from_user_native(pixels_ptr, pixels.bytes_mut()) {
        return error.into_raw();
    }
    if firmware {
        let mut buffer = FIRMWARE_PRESENT_BUFFER.lock();
        buffer[..expected].copy_from_slice(pixels.bytes());
        let Some(physical) = crate::hypervisor_guest::buffer_address(
            buffer.as_ptr() as u64, expected,
        ) else {
            return Error::BackingFailure.into_raw();
        };
        let result = crate::hypervisor_guest::invoke(
            mnu_abi::hypervisor::HypercallNumber::FirmwareFramebufferPresent,
            position,
            size,
            physical,
        );
        return if result == mnu_abi::hypervisor::HYPERCALL_SUCCESS {
            SUCCESS
        } else {
            Error::BackingFailure.into_raw()
        };
    }
    match crate::platform::present_display(x, y, width, height, pixels.bytes()) {
        Ok(()) => SUCCESS,
        Err(error) => error.native().into_raw(),
    }
}

pub fn framebuffer_transfer_limit() -> u64 {
    use crate::capability::Capability;
    use mnu_abi::status::Error;

    if !crate::syscall::security::caller_has_any_capability(&[Capability::DisplayRead]) {
        return Error::AccessDenied.into_raw();
    }
    if crate::hypervisor_guest::is_active() && crate::util::framebuffer::get_info().is_some() {
        return FIRMWARE_PRESENT_MAX as u64;
    }
    match crate::platform::display_transfer_limit() {
        Ok(limit) if limit != 0 && limit <= PLATFORM_PRESENT_MAX => limit as u64,
        Ok(_) => Error::BackingFailure.into_raw(),
        Err(error) => error.native().into_raw(),
    }
}

pub fn commit_framebuffer(position: u64, size: u64) -> u64 {
    use crate::capability::Capability;
    use mnu_abi::status::Error;

    if !crate::syscall::security::caller_has_any_capability(&[Capability::DisplayPresent]) {
        return Error::AccessDenied.into_raw();
    }
    let x = position as u32;
    let y = (position >> 32) as u32;
    let width = size as u32;
    let height = (size >> 32) as u32;
    if width == 0 || height == 0 {
        return Error::InvalidArgument.into_raw();
    }
    match crate::platform::commit_display(x, y, width, height) {
        Ok(()) => SUCCESS,
        Err(error) => error.native().into_raw(),
    }
}

pub fn map_framebuffer(virt_addr: u64, size: u64) -> u64 {
    use crate::capability::Capability;
    use mnu_abi::status::Error;

    if !crate::syscall::security::caller_has_any_capability(&[Capability::DisplayPresent]) {
        return Error::AccessDenied.into_raw();
    }
    if virt_addr == 0 || size == 0 || (virt_addr & 0xfff) != 0 || (size & 0xfff) != 0 {
        return Error::InvalidArgument.into_raw();
    }
    let shared_surface = crate::platform::display_info()
        .ok()
        .filter(|info| info.shared_surface && info.surface_address != 0 && info.surface_size != 0);
    let (fb_base, fb_offset, framebuffer_size, mmio) = if let Some(info) = shared_surface {
        (
            info.surface_address & !0xfff,
            info.surface_address & 0xfff,
            info.surface_size,
            false,
        )
    } else if let Some(info) = crate::util::framebuffer::get_info() {
        (
            info.addr & !0xfff,
            info.addr & 0xfff,
            info.size as u64,
            true,
        )
    } else {
        return Error::NotReady.into_raw();
    };
    let required = match framebuffer_size
        .checked_add(fb_offset)
        .and_then(|bytes| bytes.checked_add(0xfff))
    {
        Some(v) => v & !0xfff,
        None => return Error::BackingFailure.into_raw(),
    };
    if size < required {
        return Error::InvalidArgument.into_raw();
    }
    if mmio && !crate::mem::frame::is_allowed_mmio_range(fb_base, required) {
        return Error::AccessDenied.into_raw();
    }
    let Some(pid) = crate::syscall::security::current_process_id() else {
        return Error::NotReady.into_raw();
    };
    let cache = if mmio {
        crate::mem::paging::MappingCache::Uncached
    } else {
        crate::mem::paging::MappingCache::WriteBack
    };
    // デバイス MMIO もプラットフォーム所有の RAM 画面領域も借用する。
    // マップ前に所有関係を記録し、破棄時は解放せず切り離す。
    map_borrowed_range_for_process(pid, virt_addr, fb_base, required, cache)
}

/// 常駐コピーのガード解放後、一時的な裏付け予約に限り再試行する。
/// 試行ごとに元のルートと権限を再検証する。
fn retry_usercopy<T>(
    mut operation: impl FnMut() -> crate::result::Result<T>,
) -> crate::result::Result<T> {
    loop {
        match operation() {
            Err(crate::Kernel::Memory(crate::result::Memory::Busy)) => crate::task::yield_now(),
            result => return result,
        }
    }
}

/// ユーザー空間からバイト列をコピーする（コピー先はカーネル空間）。
pub fn copy_from_user_native(src_ptr: u64, dst: &mut [u8]) -> Result<(), mnu_abi::status::Error> {
    if dst.is_empty() {
        return Ok(());
    }
    let user_pt = match current_user_page_table() {
        Some(pt) => pt,
        None => return Err(mnu_abi::status::Error::InvalidAddress),
    };
    if src_ptr == 0 {
        return Err(mnu_abi::status::Error::InvalidAddress);
    }
    let mut result = retry_usercopy(|| copy_out_of_current_root(user_pt, src_ptr, dst))
        .map_err(usercopy_error::resident);
    if result.is_err() {
        result = fault_in_user_range(user_pt, src_ptr, dst.len() as u64, false).and_then(|()| {
            retry_usercopy(|| copy_out_of_current_root(user_pt, src_ptr, dst))
                .map_err(usercopy_error::resident)
        });
    }
    result.map_err(|err| {
        let (syscall_num, syscall_args) = last_syscall_snapshot();
        let pid = crate::syscall::security::current_process_id()
            .map(|pid| pid.as_u64())
            .unwrap_or(0);
        crate::audit::log_args(
            crate::audit::AuditEventKind::Usercopy,
            format_args!(
                "copy_from_user rejected unmapped or unreadable range pid={} src={:#x} len={} last_syscall={} args=[{:#x},{:#x},{:#x},{:#x},{:#x},{:#x}]",
                pid,
                src_ptr,
                dst.len(),
                syscall_num,
                syscall_args[0],
                syscall_args[1],
                syscall_args[2],
                syscall_args[3],
                syscall_args[4],
                syscall_args[5]
            ),
        );
        err
    })
}

#[inline(never)]
fn fault_in_user_range(
    table_phys: u64,
    address: u64,
    len: u64,
    write: bool,
) -> Result<(), mnu_abi::status::Error> {
    if !is_canonical_user_range(address, len) {
        return Err(mnu_abi::status::Error::InvalidAddress);
    }

    let end = address + len - 1;
    let mut page = address & !0xfff;
    let end_page = end & !0xfff;
    let Some(pid) = security::current_process_id() else {
        return Err(mnu_abi::status::Error::InvalidAddress);
    };
    loop {
        let resident = crate::task::with_process(pid, |process| {
            if process.page_table() != Some(table_phys) {
                return None;
            }
            Some(if write {
                crate::mem::paging::is_user_range_writable_in_table(table_phys, page, 1)
            } else {
                crate::mem::paging::is_user_range_mapped_in_table(table_phys, page, 1)
            })
        })
        .flatten();
        let Some(resident) = resident else {
            return Err(mnu_abi::status::Error::InvalidAddress);
        };
        // プロバイダのフォルト処理では IPC が起こり得るため、先に PROC を解放する。
        // 最後の常駐コピーで元のルートを再検証してロックする。
        if !resident {
            match process::handle_user_memory_fault(page, write, false, !write) {
                Ok(()) => {}
                Err(fault) if fault.is_retryable() => {
                    crate::task::yield_now();
                    continue;
                }
                Err(error) => return Err(usercopy_error::fault(error.cause())),
            }
        }
        if page == end_page {
            return Ok(());
        }
        page += 4096;
    }
}

/// 常駐ページのコピー中は呼び出し元のルートと末端ページの権限を固定する。
fn copy_out_of_current_root(
    table: u64,
    address: u64,
    bytes: &mut [u8],
) -> crate::result::Result<()> {
    with_readable_root(table, address, bytes.len() as u64, || {
        crate::mem::paging::copy_from_user_in_table(table, address, bytes)
    })
}

/// 同じ表で常駐ページを検証する。プロセスの排他中はフォルト処理やプロバイダ呼び出しを行わない。
fn with_readable_root<T>(
    table: u64,
    address: u64,
    length: u64,
    copy: impl FnOnce() -> crate::result::Result<T>,
) -> crate::result::Result<T> {
    let pid = security::current_process_id()
        .ok_or(crate::Kernel::Memory(crate::result::Memory::InvalidAddress))?;
    crate::task::with_process(pid, |process| {
        if process.page_table() != Some(table) {
            return Err(crate::Kernel::Memory(crate::result::Memory::InvalidAddress));
        }
        // 変換した最後のバイトをカーネル所有領域へコピーするまで、
        // ルートを保持して保護変更、マップ解除、サイズ変更を排除する。
        crate::mem::mapping_admission::check_access(process.memory_regions(), address, length)?;
        copy()
    })
    .unwrap_or(Err(crate::Kernel::Memory(
        crate::result::Memory::InvalidAddress,
    )))
}

/// 常駐ページのコピー中は呼び出し元のルートと末端ページの権限を固定する。
fn copy_into_current_root(table: u64, address: u64, bytes: &[u8]) -> crate::result::Result<()> {
    let pid = security::current_process_id()
        .ok_or(crate::Kernel::Memory(crate::result::Memory::InvalidAddress))?;
    crate::task::with_process_mut(pid, |process| {
        if process.page_table() != Some(table) {
            return Err(crate::Kernel::Memory(crate::result::Memory::InvalidAddress));
        }
        // フォルト準備では IPC が起こり得るが、常駐コピー中はルートを保持し、
        // 並行する COW、保護変更、マップ解除を排除する。
        crate::mem::mapping_admission::check_access(
            process.memory_regions(),
            address,
            bytes.len() as u64,
        )?;
        crate::mem::paging::copy_to_user_in_table(table, address, bytes)
    })
    .unwrap_or(Err(crate::Kernel::Memory(
        crate::result::Memory::InvalidAddress,
    )))
}

/// バイト列をユーザー空間へコピーする（コピー元はカーネル空間）。
pub fn copy_to_user_native(dst_ptr: u64, src: &[u8]) -> Result<(), mnu_abi::status::Error> {
    if src.is_empty() {
        return Ok(());
    }
    let user_pt = match current_user_page_table() {
        Some(pt) => pt,
        None => return Err(mnu_abi::status::Error::InvalidAddress),
    };
    if dst_ptr == 0 {
        return Err(mnu_abi::status::Error::InvalidAddress);
    }
    let mut result = retry_usercopy(|| copy_into_current_root(user_pt, dst_ptr, src))
        .map_err(usercopy_error::resident);
    if result.is_err() {
        result = fault_in_user_range(user_pt, dst_ptr, src.len() as u64, true).and_then(|()| {
            retry_usercopy(|| copy_into_current_root(user_pt, dst_ptr, src))
                .map_err(usercopy_error::resident)
        });
    }
    result.map_err(|err| {
        let (syscall_num, syscall_args) = last_syscall_snapshot();
        let pid = crate::syscall::security::current_process_id()
            .map(|pid| pid.as_u64())
            .unwrap_or(0);
        crate::audit::log_args(
            crate::audit::AuditEventKind::Usercopy,
            format_args!(
                "copy_to_user rejected unmapped or unwritable range pid={} dst={:#x} len={} last_syscall={} args=[{:#x},{:#x},{:#x},{:#x},{:#x},{:#x}]",
                pid,
                dst_ptr,
                src.len(),
                syscall_num,
                syscall_args[0],
                syscall_args[1],
                syscall_args[2],
                syscall_args[3],
                syscall_args[4],
                syscall_args[5]
            ),
        );
        err
    })
}

pub use types::*;

/// 可能な範囲でこのスレッドだけを診断する。他 CPU のシステムコールは対象外。
pub fn last_syscall_snapshot() -> (u64, [u64; 6]) {
    crate::task::thread::current_syscall_snapshot().unwrap_or((0, [0; 6]))
}

/// システムコールのディスパッチ
pub fn dispatch(num: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> u64 {
    crate::mem::extent_transaction::flush();
    crate::ipc::provider::flush_releases();
    crate::task::flush_deferred_process_reclaims();
    crate::task::thread::record_current_syscall(num, [arg0, arg1, arg2, arg3, arg4, arg5]);
    #[cfg(feature = "performance-instrumentation")]
    let _allocation_scope =
        crate::performance::AllocationScope::enter(allocation_subsystem_for_syscall(num));
    #[cfg(feature = "performance-instrumentation")]
    let latency = vfs_latency_metric(num).map(|metric| (metric, crate::performance::timestamp()));

    let result = match num {
        x if x == SyscallNumber::ProcessExit as u64 => process::exit(arg0),
        x if x == SyscallNumber::AddressSpaceClone as u64 => process::clone_address_space(),
        x if x == SyscallNumber::DmaAlloc as u64 => dma::alloc(arg0, arg1),
        x if x == SyscallNumber::DmaFree as u64 => dma::free(arg0),

        x if x == SyscallNumber::AuthorizeExec as u64 => {
            exec::authorize_exec_syscall(arg0, arg1, arg2, arg3, arg4)
        }

        x if x == SyscallNumber::GetThreadSecurityContext as u64 => {
            process::get_thread_security_context(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::ExecutionIdentityRead as u64 => {
            execution::identity_read(arg0, arg1)
        }
        x if x == SyscallNumber::IpcEndpointIdentityRead as u64 => {
            execution::endpoint_identity_read(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::FindProcessByName as u64 => {
            process::find_process_by_name(arg0, arg1)
        }
        x if x == SyscallNumber::ListProcesses as u64 => process::list_processes(arg0, arg1),
        x if x == SyscallNumber::RandomFill as u64 => process::random_fill(arg0, arg1),

        x if x == SyscallNumber::ThreadCreate as u64 => task::thread_create(arg0, arg1),
        x if x == SyscallNumber::ThreadLocalBaseSet as u64 => thread_local::set_base(arg0, arg1),
        x if x == SyscallNumber::ThreadExit as u64 => crate::task::exit_current_task(arg0),
        x if x == SyscallNumber::ThreadYield as u64 => {
            task::yield_now();
            SUCCESS
        }

        x if x == SyscallNumber::MemoryMap as u64 => {
            process::memory_map(arg0, arg1, arg2, arg3, arg4, arg5)
        }
        x if x == SyscallNumber::GetFramebufferInfo as u64 => get_framebuffer_info(arg0),
        x if x == SyscallNumber::MapFramebuffer as u64 => map_framebuffer(arg0, arg1),
        x if x == SyscallNumber::PresentFramebuffer as u64 => {
            present_framebuffer(arg0, arg1, arg2, arg3)
        }
        x if x == SyscallNumber::FramebufferTransferLimit as u64 => framebuffer_transfer_limit(),
        x if x == SyscallNumber::CommitFramebuffer as u64 => commit_framebuffer(arg0, arg1),
        x if x == SyscallNumber::StorageControl as u64 => storage::control(arg0, arg1),

        x if x == SyscallNumber::BlockRead as u64 => storage::block_read(arg0, arg1, arg2, arg3),
        x if x == SyscallNumber::BlockWrite as u64 => storage::block_write(arg0, arg1, arg2, arg3),
        x if x == SyscallNumber::BlockFlush as u64 => storage::block_flush(arg0),
        x if x == SyscallNumber::HandleClose as u64 => handle::close(arg0),
        x if x == SyscallNumber::HandleDuplicate as u64 => handle::duplicate(arg0, arg1),
        x if x == SyscallNumber::LaunchHandleGet as u64 => handle::launch_get(arg0),
        x if x == SyscallNumber::LaunchValueGet as u64 => handle::launch_value_get(arg0, arg1),

        x if x == SyscallNumber::HandleRead as u64 => handle::read(arg0, arg1, arg2),
        x if x == SyscallNumber::HandleWrite as u64 => handle::write(arg0, arg1, arg2),
        x if x == SyscallNumber::HandleWriteBounded as u64 => {
            handle::write_bounded(arg0, arg1, arg2, arg3)
        }
        x if x == SyscallNumber::HandleSeek as u64 => handle::seek(arg0, arg1, arg2),
        x if x == SyscallNumber::HandleControl as u64 => {
            handle::control(arg0, arg1, arg2, arg3, arg4, arg5)
        }
        x if x == SyscallNumber::HandleQuery as u64 => {
            handle::query(arg0, arg1, arg2, arg3, arg4, arg5)
        }

        x if x == SyscallNumber::ProcessHandleOpen as u64 => handle::process_open(arg0, arg1),
        x if x == SyscallNumber::ProcessHandleStatus as u64 => handle::process_status(arg0, arg1),
        x if x == SyscallNumber::ProcessExecutionRead as u64 => {
            handle::process_execution_read(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::ProcessMemoryRead as u64 => {
            handle::process_memory_read(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::ProcessInitialStackRead as u64 => process_stack::read(arg0, arg1),
        x if x == SyscallNumber::ProcessImageRead as u64 => {
            handle::process_image_read(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::ProcessHandleWait as u64 => handle::process_wait(arg0, arg1, arg2),
        x if x == SyscallNumber::ProcessHandleResume as u64 => handle::process_resume(arg0),
        x if x == SyscallNumber::ProcessHandleSuspend as u64 => handle::process_suspend(arg0),
        x if x == SyscallNumber::ProcessSuspendCurrent as u64 => process::suspend_current_process(),
        x if x == SyscallNumber::ProcessHandleTerminate as u64 => {
            handle::process_terminate(arg0, arg1)
        }

        x if x == SyscallNumber::HandleWaitMany as u64 => handle::wait_many(arg0, arg1, arg2, 0),
        x if x == SyscallNumber::HandleWaitManyGuarded as u64 => {
            if arg3 == 0 {
                mnu_abi::status::Error::InvalidArgument.into_raw()
            } else {
                handle::wait_many(arg0, arg1, arg2, arg3)
            }
        }

        x if x == SyscallNumber::ContextHandleSet as u64 => handle::context_handle_set(arg0, arg1),
        x if x == SyscallNumber::ContextHandleRemove as u64 => handle::context_handle_remove(arg0),
        x if x == SyscallNumber::ContextValueSet as u64 => handle::context_value_set(arg0, arg1),
        x if x == SyscallNumber::ContextValueRemove as u64 => handle::context_value_remove(arg0),
        x if x == SyscallNumber::HandleRightsGet as u64 => handle::rights_get(arg0),
        x if x == SyscallNumber::HandleTableRead as u64 => handle::table_read(arg0, arg1),
        x if x == SyscallNumber::HandleTableCapture as u64 => handle::table_capture(),
        x if x == SyscallNumber::HandleSameObject as u64 => handle::same_object(arg0, arg1),
        x if x == SyscallNumber::StreamPairCreate as u64 => handle::stream_pair_create(arg0),
        x if x == SyscallNumber::HandleOptionsGet as u64 => handle::options_get(arg0),
        x if x == SyscallNumber::HandleOptionsSet as u64 => handle::options_set(arg0, arg1),

        x if x == SyscallNumber::WaitOnAddress as u64 => address_wait::wait(arg0, arg1, arg2, arg3),
        x if x == SyscallNumber::WaitOnAddressGuarded as u64 => {
            address_wait::wait_guarded(arg0, arg1, arg2, arg3, arg4)
        }
        x if x == SyscallNumber::WakeAddress as u64 => address_wait::wake(arg0, arg1),
        x if x == SyscallNumber::ThreadUpcallInstall as u64 => upcall::install(arg0, arg1),
        x if x == SyscallNumber::ThreadUpcallReturn as u64 => upcall::return_from(arg0),
        x if x == SyscallNumber::ThreadUpcallReturnContext as u64 => {
            upcall::return_from_context(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::ThreadUpcallInspect as u64 => upcall::inspect(arg0, arg1, arg2),
        x if x == SyscallNumber::ThreadContextRestore as u64 => upcall::restore_context(arg0, arg1),
        x if x == SyscallNumber::ThreadHandleCreate as u64 => upcall::create_thread_handle(),
        x if x == SyscallNumber::ThreadInterrupt as u64 => upcall::interrupt(arg0, arg1),
        x if x == SyscallNumber::ThreadHandleStatus as u64 => upcall::thread_status(arg0, arg1),
        x if x == SyscallNumber::ThreadClockRead as u64 => {
            upcall::thread_clock_read(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::ProcessHandleOpenById as u64 => {
            handle::process_open_by_id(arg0, arg1)
        }
        x if x == SyscallNumber::ProviderObjectCreate as u64 => {
            handle::provider_object_create(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::ProviderMemoryUpdateCreate as u64 => {
            handle::provider_memory_update_create(arg0, arg1, arg2, arg3, arg4)
        }
        x if x == SyscallNumber::ProviderMemoryAdmissionCreate as u64 => {
            handle::provider_memory_admission_create(arg0, arg1)
        }
        x if x == SyscallNumber::ProviderObjectIdentify as u64 => {
            handle::provider_object_identify(arg0)
        }
        x if x == SyscallNumber::ProviderObjectReferenceCount as u64 => {
            handle::provider_object_reference_count(arg0)
        }
        x if x == SyscallNumber::ProviderObjectSignal as u64 => {
            handle::provider_object_signal(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::BootSystemSlot as u64 => boot_system_slot(),
        x if x == SyscallNumber::BootEspGuid as u64 => boot_esp_guid(arg0, arg1),
        x if x == SyscallNumber::PlatformPower as u64 => platform_power::request(arg0, arg1, arg2),
        x if x == SyscallNumber::DeviceControl as u64 => {
            storage::device_control(arg0, arg1, arg2, arg3)
        }
        x if x == SyscallNumber::PerformanceSnapshot as u64 => performance::snapshot(arg0, arg1),

        x if x == SyscallNumber::MapPhysicalRange as u64 => map_physical_range(arg0, arg1, arg2),
        x if x == SyscallNumber::MemoryUnmap as u64 => process::memory_unmap(arg0, arg1),
        x if x == SyscallNumber::MemoryMapBounded as u64 => process::memory_map_bounded(arg0, arg1),
        x if x == SyscallNumber::MemoryProtect as u64 => memory::protect(arg0, arg1, arg2),
        x if x == SyscallNumber::MemoryCopy as u64 => memory_copy::copy(arg0, arg1, arg2),
        x if x == SyscallNumber::MemoryRangeCheck as u64 => memory::check_range(arg0, arg1),
        x if x == SyscallNumber::MemoryResidencyRead as u64 => {
            memory::residency(arg0, arg1, arg2, arg3)
        }
        x if x == SyscallNumber::MemoryDiscard as u64 => memory::discard(arg0, arg1),
        x if x == SyscallNumber::MemoryObjectCreate as u64 => {
            handle::memory_object_create(arg0, arg1)
        }
        x if x == SyscallNumber::MemoryObjectLength as u64 => handle::memory_object_length(arg0),
        x if x == SyscallNumber::MemoryObjectResize as u64 => {
            handle::memory_object_resize(arg0, arg1)
        }
        x if x == SyscallNumber::HandleReadAt as u64 => handle::read_at(arg0, arg1, arg2, arg3),
        x if x == SyscallNumber::HandleWriteAt as u64 => handle::write_at(arg0, arg1, arg2, arg3),
        x if x == SyscallNumber::StreamWrite as u64 => handle::stream_write(arg0, arg1, arg2, arg3),
        x if x == SyscallNumber::StreamRead as u64 => handle::stream_read(arg0, arg1, arg2, arg3),
        x if x == SyscallNumber::MemorySync as u64 => process::memory_sync(arg0, arg1, arg2),

        x if x == SyscallNumber::IpcCreate as u64 => ipc::create(arg0, arg1),
        x if x == SyscallNumber::IpcCreateHandle as u64 => ipc::create_handle(arg0, arg1),
        x if x == SyscallNumber::IpcSend as u64 => ipc::send(arg0, arg1, arg2),
        x if x == SyscallNumber::IpcSendObjectHandles as u64 => {
            ipc::send_object_handles(arg0, arg1, arg2, arg3)
        }
        x if x == SyscallNumber::IpcRecv as u64 => ipc::recv(arg0, arg1),
        x if x == SyscallNumber::IpcRecvWait as u64 => ipc::recv_blocking(arg0, arg1),
        x if x == SyscallNumber::IpcCall as u64 => ipc::call(arg0, arg1, arg2, arg3, arg4),
        x if x == SyscallNumber::IpcCallObjectHandles as u64 => {
            ipc::call_object_handles(arg0, arg1, arg2, arg3, arg4, arg5)
        }
        x if x == SyscallNumber::IpcReply as u64 => ipc::reply(arg0, arg1, arg2),
        x if x == SyscallNumber::IpcReplyObjectHandles as u64 => {
            ipc::reply_object_handles(arg0, arg1, arg2, arg3)
        }
        x if x == SyscallNumber::IpcWait as u64 => ipc::wait(arg0, arg1, arg2),
        x if x == SyscallNumber::IpcRecvObjectHandles as u64 => {
            ipc::recv_object_handles(arg0, arg1, arg2, arg3)
        }
        x if x == SyscallNumber::IpcEndpointAlive as u64 => ipc::endpoint_alive(arg0),
        x if x == SyscallNumber::IpcEndpointOwner as u64 => ipc::endpoint_owner_process(arg0),
        x if x == SyscallNumber::CapClone as u64 => capability::clone_capability(arg0, arg1),
        x if x == SyscallNumber::CapDrop as u64 => capability::drop_capability(arg0, arg1),
        x if x == SyscallNumber::CapTransfer as u64 => {
            capability::transfer_capability(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::CapQuery as u64 => capability::query(arg0, arg1),
        x if x == SyscallNumber::CheckThreadCapability as u64 => {
            capability::check_thread_capability(arg0, arg1, arg2)
        }
        x if x == SyscallNumber::CapRestrict as u64 => {
            capability::restrict_capability(arg0, arg1, arg2, arg3)
        }
        x if x == SyscallNumber::TimeNow as u64 => time::get_ticks(),

        x if x == SyscallNumber::ClockRead as u64 => time::clock_read(arg0, arg1),
        x if x == SyscallNumber::ClockDescribe as u64 => time::clock_describe(arg0, arg1, arg2),

        x if x == SyscallNumber::MemoryAvailability as u64 => crate::mem::frame::availability(),
        x if x == SyscallNumber::ProcessorDescribe as u64 => processor_describe(arg0, arg1),
        x if x == SyscallNumber::Sleep as u64 => process::sleep(arg0),
        x if x == SyscallNumber::DebugWrite as u64 => io::debug_write(arg0, arg1),
        x if x == SyscallNumber::DiagnosticRead as u64 => diagnostic::read(arg0, arg1, arg2, arg3),
        x if x == SyscallNumber::DiagnosticStreamRead as u64 => {
            diagnostic::read_stream(arg0, arg1, arg2, arg3, arg4)
        }
        x if x == SyscallNumber::PortIn as u64 => io::port_in(arg0, arg1),
        x if x == SyscallNumber::PortOut as u64 => io::port_out(arg0, arg1, arg2),
        x if x == SyscallNumber::ProcessImageReplace as u64 => {
            exec::process_image_replace_syscall(arg0, arg1, arg2, arg3, arg4)
        }
        x if x == SyscallNumber::ProcessImageReplaceBounded as u64 => {
            exec::process_image_replace_bounded_syscall(arg0, arg1, arg2, arg3, arg4, arg5)
        }
        x if x == SyscallNumber::ProcessCreate as u64 => {
            exec::process_create_syscall(arg0, arg1, arg2)
        }
        _ => mnu_abi::status::Error::Unsupported.into_raw(),
    };

    #[cfg(feature = "performance-instrumentation")]
    if let Some((metric, start)) = latency {
        crate::performance::record_latency(metric, start);
    }

    crate::task::flush_deferred_process_reclaims();
    crate::mem::extent_transaction::flush();

    result
}

/// 公開プロセッサ情報の取得。互換用の選択処理はユーザー側で行う。
fn processor_describe(destination: u64, length: u64) -> u64 {
    use mnu_abi::status::Error;
    if length != core::mem::size_of::<mnu_abi::ProcessorInfo>() as u64 {
        return Error::InvalidArgument.into_raw();
    }
    let Some(boot) = crate::smp::boot_info() else {
        return Error::NotReady.into_raw();
    };
    let configured = boot.cpu_total.min(crate::percpu::MAX_CPUS as u32);
    let online = crate::mem::tlb_shootdown::online_cpu_count();
    if online == 0 || online > configured {
        return Error::NotReady.into_raw();
    }
    let info = mnu_abi::ProcessorInfo {
        configured,
        online,
        reserved: [0; 2],
    };
    // ProcessorInfo は初期化済みの u32 四つからなり、パディングを含まない。
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (&info as *const mnu_abi::ProcessorInfo).cast::<u8>(),
            core::mem::size_of_val(&info),
        )
    };
    match copy_to_user_native(destination, bytes) {
        Ok(()) => SUCCESS,
        Err(error) => error.into_raw(),
    }
}

/// 読み取り専用の起動識別子。従来のイメージは 0、A/B イメージは 1 または 2 を返す。
fn boot_system_slot() -> u64 {
    let Some(info) = crate::smp::boot_info() else {
        return 0;
    };
    if (info.feature_flags & crate::BOOT_FEATURE_SYSTEM_SLOT) == 0 {
        return 0;
    }
    info.system_slot as u64
}

/// mBoot を起動した ESP の一意な GPT GUID をコピーする。
/// 従来のイメージでは取得できず、ディスク順から推測しない。
fn boot_esp_guid(destination: u64, length: u64) -> u64 {
    use mnu_abi::status::Error;
    if length != 16 {
        return Error::InvalidArgument.into_raw();
    }
    let Some(info) = crate::smp::boot_info() else {
        return Error::NotReady.into_raw();
    };
    if (info.feature_flags & crate::BOOT_FEATURE_BOOT_ESP_GUID) == 0
        || info.boot_esp_guid == [0; 16]
    {
        return Error::Unsupported.into_raw();
    }
    match copy_to_user_native(destination, &info.boot_esp_guid) {
        Ok(()) => SUCCESS,
        Err(error) => error.into_raw(),
    }
}

mod entry_dispatch;
pub use crate::cpu::context::SavedSyscallFrame;

#[cfg(target_arch = "x86_64")]
#[path = "../arch/x86_64/syscall.rs"]
mod native_entry;
#[cfg(target_arch = "x86_64")]
pub use native_entry::{
    prepare_thread_upcall_for_sysret, save_user_context_for_fork,
    syscall_dispatch_sysv, syscall_interrupt_handler, syscall_user_cr3_for_sysret,
};

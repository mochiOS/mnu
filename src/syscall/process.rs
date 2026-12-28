//! プロセス管理関連のシステムコール

mod fault;
mod mapping;
mod resident;

pub(crate) use fault::{MemoryFault, handle_user_memory_fault};
pub use mapping::{memory_map, memory_map_bounded};

use super::types::SUCCESS;
use alloc::sync::Arc;
use alloc::vec::Vec;

fn caller_has_process_inspect_capability() -> bool {
    crate::syscall::security::caller_has_any_capability(&[
        crate::capability::Capability::ProcessInspect,
    ])
}

fn caller_has_process_spawn_capability() -> bool {
    crate::syscall::security::caller_has_any_capability(&[
        crate::capability::Capability::ProcessSpawn,
    ])
}

pub fn get_thread_security_context(sender_endpoint: u64, output: u64, output_len: u64) -> u64 {
    use mnu_abi::status::Error;

    if output_len < core::mem::size_of::<mnu_abi::ThreadSecurityContext>() as u64 {
        return Error::InvalidArgument.into_raw();
    }

    let missing = if sender_endpoint == 0 {
        Error::NotReady
    } else {
        Error::NotFound
    };
    let thread_id = match context_thread(sender_endpoint) {
        Ok(Some(id)) => id,
        Ok(None) => return missing.into_raw(),
        Err(error) => return error.into_raw(),
    };
    let Some(pid) = crate::task::thread_to_process_id(thread_id) else {
        return missing.into_raw();
    };

    let Some(context) = crate::task::with_process(pid, |process| {
        let mut context = mnu_abi::ThreadSecurityContext::default();
        context.process_id = pid.as_u64();
        context.thread_id = thread_id;
        set_application_identity(&mut context, process.application_identity());
        context
    }) else {
        return missing.into_raw();
    };

    let bytes = unsafe {
        core::slice::from_raw_parts(
            (&context as *const mnu_abi::ThreadSecurityContext).cast::<u8>(),
            core::mem::size_of::<mnu_abi::ThreadSecurityContext>(),
        )
    };
    crate::syscall::copy_to_user_native(output, bytes)
        .map(|_| SUCCESS)
        .unwrap_or_else(|error| error.into_raw())
}

fn context_thread(sender: u64) -> Result<Option<u64>, mnu_abi::status::Error> {
    if sender == 0 {
        return Ok(crate::task::current_thread_id().map(|id| id.as_u64()));
    }

    if !crate::syscall::security::caller_has_any_capability(&[
        crate::capability::Capability::CapabilitiesManage,
        crate::capability::Capability::ProcessInspect,
    ]) {
        return Err(mnu_abi::status::Error::AccessDenied);
    }

    Ok(crate::ipc::resolve_sender_thread_id(sender))
}

fn set_application_identity(
    context: &mut mnu_abi::ThreadSecurityContext,
    identity: Option<&crate::task::process::ApplicationIdentity>,
) {
    use crate::task::process::ApplicationProvenance;

    let Some(identity) = identity else {
        return;
    };

    // 両方の識別子が収まる場合だけ、出所と署名者をまとめて記録する。
    let package = identity.package_id().as_bytes();
    let developer = identity.developer_id().as_bytes();
    if package.len() > mnu_abi::APPLICATION_ID_FIELD_LEN
        || developer.len() > mnu_abi::APPLICATION_ID_FIELD_LEN
    {
        return;
    }

    context.provenance = match identity.provenance() {
        ApplicationProvenance::BuiltIn => 1,
        ApplicationProvenance::VerifiedPackage => 2,
        ApplicationProvenance::Development => 3,
    };
    context.subject_key_id = *identity.subject_key_id();

    context.package_id_len = package.len() as u16;
    context.developer_id_len = developer.len() as u16;
    context.package_id[..package.len()].copy_from_slice(package);
    context.developer_id[..developer.len()].copy_from_slice(developer);
}

/// ユーザー空間の上限アドレス (x86-64 canonical hole 下側)
const USER_SPACE_END: u64 = 0x0000_7FFF_FFFF_FFFF;
use crate::task::current_thread_id;
use crate::task::scheduler::exit_current_process;

#[inline]
fn aslr_mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn randomized_mapping_base(pid: crate::task::ProcessId, floor: u64, max_pages: u64) -> u64 {
    let seed = crate::cpu::boot_entropy_u64()
        ^ crate::interrupt::timer::get_ticks().rotate_left(17)
        ^ pid.as_u64().rotate_left(9)
        ^ floor.rotate_left(3);
    let pages = if max_pages == 0 {
        0
    } else {
        aslr_mix64(seed) % max_pages
    };
    floor.saturating_add(pages.saturating_mul(4096))
}

#[inline]
fn page_align_up(addr: u64) -> Option<u64> {
    addr.checked_add(4095).map(|v| v & !4095)
}

#[inline]
fn is_user_range(addr: u64, len: u64) -> bool {
    if len == 0 {
        return addr <= USER_SPACE_END;
    }
    let end = match addr.checked_add(len.saturating_sub(1)) {
        Some(e) => e,
        None => return false,
    };
    addr <= USER_SPACE_END && end <= USER_SPACE_END
}

/// Exitシステムコール
///
/// プロセスを終了する
///
/// # 引数
/// - `exit_code`: 終了コード
///
/// # 戻り値
/// このシステムコールは戻らない（プロセスが終了する）
pub fn exit(exit_code: u64) -> ! {
    crate::sprintln!("Process exiting with code: {}", exit_code);

    // ProcessExit は同一プロセスの全スレッドを終了させる。
    // 現在スレッドだけでなく他の実行スレッドも停止させてから、
    // プロセスの終了を待機者へ公開する。終了値は不透明な64ビット値。
    exit_current_process(exit_code)
}

/// プロセス一覧を指定されたバッファに書き込み、完全に転送したレコード数を返す。
/// 一件も転送できない場合はエラーを返す。取得した情報に権限は付随しない。
/// ユーザー空間へのコピーはタスクのロックを解放してから行う。
pub fn list_processes(buf_ptr: u64, buf_len: u64) -> u64 {
    use crate::task::ProcessState;
    use mnu_abi::status::Error;

    if !caller_has_process_inspect_capability() {
        return Error::AccessDenied.into_raw();
    }

    const RECORD_SIZE: usize = mnu_abi::PROCESS_INFO_RECORD_SIZE;
    let max_bytes = match usize::try_from(buf_len) {
        Ok(bytes) if bytes <= isize::MAX as usize => bytes,
        _ => return Error::LimitExceeded.into_raw(),
    };
    let max_entries = max_bytes / RECORD_SIZE;
    if max_entries == 0 {
        return 0;
    }
    if buf_ptr == 0
        || buf_ptr
            .checked_add((max_entries * RECORD_SIZE) as u64)
            .is_none()
    {
        return Error::InvalidAddress.into_raw();
    }

    let mut thread_metrics: Vec<(crate::task::ProcessId, u64)> = Vec::new();
    let mut allocation_failed = false;
    crate::task::for_each_thread(|thread| {
        if allocation_failed {
            return;
        }
        allocation_failed = count_thread(&mut thread_metrics, thread.process_id()).is_err();
    });
    if allocation_failed {
        return Error::ResourceUnavailable.into_raw();
    }

    let mut records: Vec<[u8; RECORD_SIZE]> = Vec::new();
    crate::task::for_each_process(|proc| {
        if allocation_failed || records.len() >= max_entries {
            return;
        }
        if records.try_reserve(1).is_err() {
            allocation_failed = true;
            return;
        }

        let mut out_buf = [0u8; RECORD_SIZE];
        // スレッド別の一覧ではないため、両方の ID にプロセス ID を使う。
        let pid_u = proc.id().as_u64();
        out_buf[0..8].copy_from_slice(&pid_u.to_ne_bytes());
        out_buf[8..16].copy_from_slice(&pid_u.to_ne_bytes());
        // プロセス状態を公開用の値に変換する。
        let state_num: u64 = match proc.state() {
            ProcessState::Running => 1,
            ProcessState::Sleeping => 3,
            ProcessState::Zombie => 4,
            ProcessState::Terminated => 4,
        };
        out_buf[16..24].copy_from_slice(&state_num.to_ne_bytes());
        let thread_count = thread_metrics
            .iter()
            .find(|(process_id, _)| *process_id == proc.id())
            .map(|(_, count)| *count)
            .unwrap_or(0);
        let cpu_ticks = proc.process_object().cpu_ticks();
        out_buf[24..32].copy_from_slice(&cpu_ticks.to_ne_bytes());
        out_buf[32..40].copy_from_slice(&proc.mapped_memory_bytes().to_ne_bytes());
        out_buf[40..48].copy_from_slice(&thread_count.to_ne_bytes());
        // 署名済みアプリはパッケージ ID を、それ以外は作成時の名前を使う。
        // ファイル名や実行パスからユーザー空間の役割を推定しない。
        let name = proc
            .application_identity()
            .map(|identity| identity.package_id())
            .unwrap_or_else(|| proc.name());
        // 計測値の後ろに UTF-8 の識別名を最大 56 バイト格納する。
        let name_bytes = name.as_bytes();
        let copy_len = core::cmp::min(RECORD_SIZE - 48, name_bytes.len());
        out_buf[48..48 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
        records.push(out_buf);
    });
    if allocation_failed {
        return Error::ResourceUnavailable.into_raw();
    }

    let mut written = 0usize;
    while written < records.len() {
        let dest_ptr = buf_ptr + (written * RECORD_SIZE) as u64;
        if let Err(error) = super::copy_to_user_native(dest_ptr, &records[written]) {
            return if written == 0 {
                error.into_raw()
            } else {
                written as u64
            };
        }
        written += 1;
    }

    written as u64
}

fn count_thread(
    metrics: &mut Vec<(crate::task::ProcessId, u64)>,
    pid: crate::task::ProcessId,
) -> Result<(), alloc::collections::TryReserveError> {
    if let Some((_, count)) = metrics.iter_mut().find(|(id, _)| *id == pid) {
        *count = count.saturating_add(1);
        return Ok(());
    }

    metrics.try_reserve(1)?;
    metrics.push((pid, 1));
    Ok(())
}

/// アドレス空間のイメージだけを作成する。プロセス、スレッド、継承用の権限表は作成しない。
pub fn clone_address_space() -> u64 {
    use crate::mem::address_space::{CloneError, CloneSource};
    use mnu_abi::status::Error;
    if !caller_has_process_spawn_capability() {
        return Error::AccessDenied.into_raw();
    }
    let Some(pid) = crate::syscall::security::current_process_id() else {
        return Error::NotReady.into_raw();
    };

    // 作成途中のスレッドと新規作成をイメージの完成まで排除する。
    // 単に個数を調べるだけでは検査と COW の取得の間に実行可能なスレッドが増えうる。
    let Some(_capture) = crate::task::image_transition::begin_image_transition(pid) else {
        return Error::NotReady.into_raw();
    };
    let Some(owner) = crate::task::current_thread_id() else {
        return Error::NotReady.into_raw();
    };
    let _quiescence = crate::task::scheduler::quiesce_image_siblings(pid, owner);

    // イメージの使用には CONTROL が必要。通常のメモリオブジェクト用の
    // MAP、READ、WRITE 権限ではイメージのページにアクセスできない。
    let rights = crate::task::HandleRights::CONTROL
        .union(crate::task::HandleRights::DUPLICATE)
        .union(crate::task::HandleRights::TRANSFER);
    crate::task::with_process_mut(pid, |process| {
        // 取得、複製元の COW 設定、ハンドル公開にはページ例外や解除、サイズ変更と同じロックを使う。
        // 取得から複製までの間に別の処理が複製元のマッピングを失効させないようにする。
        let source = match CloneSource::capture(process) {
            Ok(source) => source,
            Err(CloneError::BorrowedMapping) => return Error::AccessDenied.into_raw(),
            Err(CloneError::Backing(error)) => return error.into_raw(),
            Err(CloneError::Allocation) => return Error::ResourceUnavailable.into_raw(),
            Err(CloneError::MissingPageTable) => return Error::NotReady.into_raw(),
        };
        let cloned = source.clone_image();
        // 複製に失敗しても複製元の一部は書き込み禁止になりうる。
        // 他 CPU の変換キャッシュの無効化が終わるまで全イメージとフレームの参照を保持する。
        if crate::mem::tlb_shootdown::invalidate_all().is_err() {
            return Error::BackingFailure.into_raw();
        }

        let Ok(image) = cloned else {
            return Error::ResourceUnavailable.into_raw();
        };
        let Ok(image) = Arc::try_new(crate::mem::address_space::AddressSpaceObject::new(image))
        else {
            return Error::ResourceUnavailable.into_raw();
        };

        process
            .object_handles_mut()
            .insert(crate::task::ObjectHandleEntry::new(
                crate::task::KernelObject::AddressSpace(image),
                rights,
            ))
            .map(|handle| handle.raw() as u64)
            .unwrap_or(Error::ResourceUnavailable.into_raw())
    })
    .unwrap_or(Error::NotReady.into_raw())
}

/// ハンドルの所有者が再開するまで現在のプロセスの全スレッドを停止する。
/// POSIX のシグナルやジョブ制御との対応は互換層で決める。
pub fn suspend_current_process() -> u64 {
    use mnu_abi::status::Error;
    let Some(process_id) = crate::syscall::security::current_process_id() else {
        return Error::NotReady.into_raw();
    };
    let Some(thread_id) = crate::task::current_thread_id() else {
        return Error::NotReady.into_raw();
    };
    if crate::task::suspend_process_threads(process_id) == 0 {
        return Error::NotReady.into_raw();
    }
    loop {
        match crate::task::with_thread(thread_id, |thread| thread.is_scheduling_suspended()) {
            Some(false) => return SUCCESS,
            Some(true) => {}
            None => return Error::NotReady.into_raw(),
        }
        crate::task::yield_now();
        core::hint::spin_loop();
    }
}

/// Sleepシステムコール
///
/// 指定されたミリ秒数の間スリープする
///
/// # 引数
/// - `milliseconds`: スリープ時間（ミリ秒）
///
/// # 戻り値
/// 成功時はSUCCESS
pub fn sleep(milliseconds: u64) -> u64 {
    if milliseconds == 0 {
        // sleep(0) は待機せず、協調的に実行権を譲る
        crate::task::yield_now();
        return SUCCESS;
    }
    let wait_ticks = crate::interrupt::timer::ms_to_ticks_ceil(milliseconds);
    let target = crate::syscall::time::get_ticks().saturating_add(wait_ticks);
    match crate::syscall::time::sleep_until(target) {
        Ok(()) => SUCCESS,
        Err(error) => error.into_raw(),
    }
}

/// 保持中のルートで書き込みを許可された COW ページを解決する。
pub(crate) fn resolve_user_copy_on_write(table: u64, address: u64) -> crate::result::Result<bool> {
    let pid = crate::syscall::security::current_process_id()
        .ok_or(crate::Kernel::Memory(crate::result::Memory::InvalidAddress))?;
    crate::task::with_process_mut(pid, |process| {
        if process.page_table() != Some(table) {
            return Err(crate::Kernel::Memory(crate::result::Memory::InvalidAddress));
        }
        // COW はページの共有状態を表す。現在の書き込み権限は変更時と同じロックで再検査する。
        // 領域情報を持たないローダー所有のページはページテーブルの権限に従う。
        let denied = process.find_memory_region(address).is_some_and(|region| {
            !region.allows_write_at(address) || region.allows_execute_at(address)
        });
        if denied {
            return Err(crate::Kernel::Memory(
                crate::result::Memory::PermissionDenied,
            ));
        }

        // 権限変更、マッピング解除、破棄と COW の変更を直列化する。
        crate::mem::mapping_admission::check_access(process.memory_regions(), address, 1)?;
        crate::mem::paging::resolve_copy_on_write(table, address)
    })
    .unwrap_or(Err(crate::Kernel::Memory(
        crate::result::Memory::InvalidAddress,
    )))
}

/// 現在のアドレス空間から指定範囲のマッピングを取り除く。
pub fn memory_unmap(addr: u64, length: u64) -> u64 {
    use mnu_abi::status::Error;

    if length == 0 {
        return Error::InvalidArgument.into_raw();
    }
    if addr == 0 {
        return Error::InvalidAddress.into_raw();
    }

    let unmap_start = addr & !4095;
    let unmap_end = match addr.checked_add(length).and_then(page_align_up) {
        Some(v) => v,
        None => return Error::InvalidAddress.into_raw(),
    };
    let unmap_len = match unmap_end.checked_sub(unmap_start) {
        Some(v) if v > 0 => v,
        _ => return Error::InvalidAddress.into_raw(),
    };
    if !is_user_range(unmap_start, unmap_len) {
        return Error::InvalidAddress.into_raw();
    }

    let tid = match current_thread_id() {
        Some(t) => t,
        None => return Error::NotReady.into_raw(),
    };
    let pid = match crate::task::with_thread(tid, |t| t.process_id()) {
        Some(p) => p,
        None => return Error::NotReady.into_raw(),
    };

    let outcome =
        crate::task::with_process_mut(pid, |process| unmap_locked(process, unmap_start, unmap_end));
    let removed = match outcome {
        Some(Ok(removed)) => removed,
        Some(Err(error)) => return error,
        None => return Error::NotReady.into_raw(),
    };

    match flush_removed(removed) {
        Ok(()) => SUCCESS,
        Err(error) => error,
    }
}

fn unmap_locked(
    process: &mut crate::task::Process,
    start: u64,
    end: u64,
) -> Result<Vec<crate::task::MemoryRegion>, u64> {
    use crate::mem::{mapping_revocation as transaction, mapping_revocation_native::Native};
    use mnu_abi::status::Error;

    let table = process.page_table().ok_or(Error::NotReady.into_raw())?;
    let length = end - start;
    let owns_frames = owns_unmap_frames(process, start, length)?;

    crate::mem::mapping_admission::check_unmap(process.memory_regions(), start, end)
        .map_err(Error::into_raw)?;
    let metadata = if owns_frames {
        Some(
            process
                .prepare_remove_memory_range(start, length)
                .map_err(removal_error)?,
        )
    } else {
        None
    };

    // ページテーブルの変更から他 CPU の応答までロックを保持し、ページ例外での再登録を防ぐ。
    let mut backend = unsafe { Native::for_process(process, owns_frames) };
    transaction::revoke([(table, start, end)], &mut backend).map_err(|error| match error {
        transaction::Error::InvalidRange => Error::InvalidArgument.into_raw(),
        transaction::Error::Allocation => Error::ResourceUnavailable.into_raw(),
        transaction::Error::Backend(error) => error.into_raw(),
    })?;

    // 失効に成功した場合だけ管理情報を更新する。
    if let Some((retained, removed)) = metadata {
        process.set_memory_regions(retained);
        Ok(removed)
    } else {
        process.remove_mmio_mapping(start, length);
        Ok(Vec::new())
    }
}

fn owns_unmap_frames(process: &crate::task::Process, start: u64, length: u64) -> Result<bool, u64> {
    use mnu_abi::status::Error;

    if process.find_dma_buffer_by_addr(start, length).is_some() {
        return Err(Error::AccessDenied.into_raw());
    }

    let Some(mapping) = process.find_mmio_mapping_by_addr(start, length) else {
        return Ok(true);
    };
    if mapping.virt_start() != start || mapping.len() != length {
        return Err(Error::InvalidArgument.into_raw());
    }

    // MMIO は領域全体の解除のみを許可し、借用したフレームは解放しない。
    Ok(false)
}

fn removal_error(error: crate::task::process::MemoryRangeError) -> u64 {
    use crate::task::process::MemoryRangeError;
    use mnu_abi::status::Error;

    match error {
        MemoryRangeError::InvalidRange => Error::InvalidArgument.into_raw(),
        MemoryRangeError::Allocation => Error::ResourceUnavailable.into_raw(),
    }
}

/// 書き戻しは IPC を伴うため、プロセス表のロックを外してから呼び出す。
fn flush_removed(removed: Vec<crate::task::MemoryRegion>) -> Result<(), u64> {
    for region in removed {
        flush_region(&region)?;
    }

    Ok(())
}

fn flush_region(region: &crate::task::MemoryRegion) -> Result<(), u64> {
    if !region.is_shared() || !region.permits_access(mnu_abi::MEMORY_ACCESS_WRITE) {
        return Ok(());
    }

    let backing = region.backing();
    if let Some(object) = backing.file_object() {
        object.flush_unmapped_range(backing.file_offset(), region.len())?;
    }

    Ok(())
}

/// memory_sync システムコール
///
/// 共有マッピングの内容を backing に同期する。
pub fn memory_sync(addr: u64, length: u64, options: u64) -> u64 {
    use mnu_abi::status::Error;

    let refresh = options & mnu_abi::MEMORY_SYNC_REFRESH != 0;
    if options & !(mnu_abi::MEMORY_SYNC_DEFERRED | mnu_abi::MEMORY_SYNC_REFRESH) != 0
        || (refresh && options & mnu_abi::MEMORY_SYNC_DEFERRED == 0)
        || length == 0
        || addr & 4095 != 0
    {
        return Error::InvalidArgument.into_raw();
    }
    if addr == 0 {
        return Error::InvalidAddress.into_raw();
    }
    let sync_len = match page_align_up(length) {
        Some(v) if v > 0 => v,
        _ => return Error::InvalidAddress.into_raw(),
    };
    if !is_user_range(addr, sync_len) {
        return Error::InvalidAddress.into_raw();
    }
    let pid = match crate::syscall::security::current_process_id() {
        Some(p) => p,
        None => return Error::NotReady.into_raw(),
    };
    // 範囲全体を検査する間に書き戻し先の参照を保持する。並行する再マッピングで宛先が変わらないようにし、
    // プロバイダーとの IPC はプロセス表のロックを外してから行う。
    let mut denied = false;
    let work = match crate::task::with_process(pid, |process| {
        crate::mem::range_plan::collect(addr, sync_len, |cursor| {
            sync_region(process, cursor, refresh, &mut denied)
        })
    }) {
        Some(Ok(work)) => work,
        Some(Err(error)) => return error.into_raw(),
        None => return Error::NotReady.into_raw(),
    };
    if denied {
        return Error::AccessDenied.into_raw();
    }
    let work = crate::mem::writeback::Batch::new(work);
    if options & mnu_abi::MEMORY_SYNC_DEFERRED != 0 {
        return crate::mem::writeback_worker::submit(pid, work, refresh);
    }
    if let Err(error) = work.execute(|object, offset, length| object.flush_range(offset, length)) {
        return error;
    }

    // 入出力中にマッピングが置き換わる可能性がある。変更済みページの追跡は継続する。
    SUCCESS
}

fn sync_region(
    process: &crate::task::Process,
    cursor: u64,
    refresh: bool,
    denied: &mut bool,
) -> Option<(u64, Option<(Arc<crate::mem::vm_object::VmObject>, u64)>)> {
    let region = process.find_memory_region(cursor)?;
    let end = region.end()?;
    if !region.is_shared() {
        return Some((end, None));
    }

    let backing = region.backing();
    let Some(object) = backing.file_object() else {
        return Some((end, None));
    };

    // 読み取り専用の別名でも書き戻しとそのエラーは省かない。
    // 内容を再取得する場合は読み取り権限が必要。範囲全体の走査後に拒否を返す。
    if !region.permits_access(mnu_abi::MEMORY_ACCESS_READ)
        && (refresh || !region.permits_access(mnu_abi::MEMORY_ACCESS_WRITE))
    {
        *denied = true;
    }

    let offset = backing.file_offset().checked_add(cursor - region.start())?;
    Some((end, Some((Arc::clone(object), offset))))
}

fn fill_random_buffer(buf_ptr: u64, len: u64) -> u64 {
    use mnu_abi::status::Error;
    const CHUNK_LEN: usize = 256;
    if len == 0 {
        return 0;
    }
    if len > isize::MAX as u64 {
        return Error::LimitExceeded.into_raw();
    }
    // アドレス計算を先に検査し、書き込み権限はコピーする部分ごとに確かめる。
    // プロセス表をロックしたまま全範囲を走査しない。
    if !super::is_canonical_user_range(buf_ptr, len) {
        return Error::InvalidAddress.into_raw();
    }
    // 割り込み禁止中でも一回の処理量を制限する。呼び出し元は転送バイト数を基に残りを再試行できる。
    let len = len.min(64 * 1024);
    let mut buffer = [0u8; CHUNK_LEN];
    let mut offset = 0u64;
    while offset < len {
        let chunk_len = core::cmp::min(CHUNK_LEN as u64, len - offset) as usize;
        if crate::random::fill(&mut buffer[..chunk_len]).is_err() {
            buffer.fill(0);
            return Error::NotReady.into_raw();
        }
        if let Err(error) =
            crate::syscall::copy_to_user_native(buf_ptr + offset, &buffer[..chunk_len])
        {
            buffer.fill(0);
            return error.into_raw();
        }
        offset += chunk_len as u64;
    }
    buffer.fill(0);
    len
}

pub fn random_fill(buf_ptr: u64, len: u64) -> u64 {
    if !crate::syscall::security::caller_has_any_capability(&[
        crate::capability::Capability::SystemRandomRead,
    ]) {
        return mnu_abi::status::Error::AccessDenied.into_raw();
    }
    fill_random_buffer(buf_ptr, len)
}

/// FindProcessByNameシステムコール
///
/// プロセス名から、IPC送信先として使えるスレッドIDを検索する
///
/// # 引数
/// - `name_ptr`: プロセス名のポインタ
/// - `len`: プロセス名の長さ
///
/// # 戻り値
/// 見つかった場合は世代付きIPC endpoint handle、見つからない場合は0
pub fn find_process_by_name(name_ptr: u64, len: u64) -> u64 {
    use crate::task;
    use core::str;

    if name_ptr == 0 || len == 0 || len > 64 {
        return 0;
    }

    // capability 強制:
    // 名前解決で任意サービスのスレッドIDが分かると、そのまま IPC を送れてしまう。
    // 「サービスへ接続する」操作として `ipc.client` を要求する。
    // ただしサービス自身が READY 通知などで名前解決を行うため、`ipc.server` も許可する。
    if !caller_has_process_inspect_capability()
        && !crate::syscall::security::caller_has_any_capability(&[
            crate::capability::Capability::IpcClient,
            crate::capability::Capability::IpcServer,
        ])
    {
        return 0;
    }

    let mut name_buf = [0u8; 64];
    if crate::syscall::copy_from_user_native(name_ptr, &mut name_buf[..len as usize]).is_err() {
        return 0;
    }
    let name = match str::from_utf8(&name_buf[..len as usize]) {
        Ok(s) => s,
        Err(_) => return 0,
    };

    let pid = match task::find_process_id_by_name(name) {
        Some(pid) => pid,
        None => return 0,
    };

    // キューの空き枠は再利用される。後発のワーカーが若い枠を得ても、
    // 名前解決は生存している最古のスレッドの端点を返す。
    let mut thread_id = None;
    task::for_each_thread(|thread| {
        if thread.process_id() == pid && thread.state() != task::ThreadState::Terminated {
            let id = thread.id().as_u64();
            thread_id = Some(thread_id.map_or(id, |current: u64| current.min(id)));
        }
    });

    thread_id
        .and_then(crate::ipc::ensure_endpoint_handle_for_thread)
        .unwrap_or(0)
}

//! ユーザーメモリの実体をキーに待機と起床を行う。
//! POSIX futex の操作、フラグ、タイムアウト構造体は解釈しない。

use crate::arch::memory::VirtAddr;
use crate::interrupt::spinlock::SpinLock;
use crate::task::ThreadId;
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use mnu_abi::status::Error;

#[derive(Clone, Copy)]
struct AddressKey {
    page_table: u64,
    virtual_address: u64,
    physical_address: u64,
}

impl AddressKey {
    fn matches(self, other: Self) -> bool {
        (self.page_table == other.page_table && self.virtual_address == other.virtual_address)
            || self.physical_address == other.physical_address
    }
}

#[derive(Clone, Copy)]
struct AddressWaiter {
    thread: ThreadId,
    key: AddressKey,
    guard: Option<AddressKey>,
}

const MAX_WAITERS: usize = crate::task::ThreadQueue::MAX_THREADS;
static WAITERS: SpinLock<[Option<AddressWaiter>; MAX_WAITERS]> = SpinLock::new([None; MAX_WAITERS]);

fn resolve_key(address: u64, value_size: u64) -> Result<AddressKey, u64> {
    if !matches!(value_size, 1 | 2 | 4 | 8) || address & (value_size - 1) != 0 {
        return Err(Error::InvalidArgument.into_raw());
    }
    if !super::validate_user_ptr(address, value_size) {
        return Err(Error::InvalidAddress.into_raw());
    }

    // 匿名・ファイルの遅延ページを先に常駐させ、物理位置を特定する。
    // 待機者ロックの下で値を再度アトミックに読む。
    let mut resident = [0u8; 8];
    super::copy_from_user_native(address, &mut resident[..value_size as usize])
        .map_err(Error::into_raw)?;

    let pid = super::security::current_process_id().ok_or_else(|| Error::NotReady.into_raw())?;
    crate::task::with_process(pid, |process| {
        let page_table = process
            .page_table()
            .ok_or_else(|| Error::NotReady.into_raw())?;
        if !crate::mem::paging::is_user_range_mapped_in_table(page_table, address, value_size) {
            return Err(Error::InvalidAddress.into_raw());
        }
        let (physical, _) =
            crate::mem::paging::translate_addr_in_table(page_table, VirtAddr::new(address))
                .ok_or_else(|| Error::InvalidAddress.into_raw())?;
        Ok(AddressKey {
            page_table,
            virtual_address: address,
            physical_address: physical.as_u64(),
        })
    })
    .unwrap_or_else(|| Err(Error::NotReady.into_raw()))
}

pub(crate) fn read_guard_value(address: u64) -> Result<u64, u64> {
    let key = resolve_key(address, 8)?;
    load_value(key, 8)
}

pub(crate) fn read_upcall_defer_word(address: u64) -> Result<u32, u64> {
    let key = resolve_key(address, 4)?;
    load_value(key, 4).map(|value| value as u32)
}

fn load_value(key: AddressKey, value_size: u64) -> Result<u64, u64> {
    if !matches!(value_size, 1 | 2 | 4 | 8) || key.virtual_address & (value_size - 1) != 0 {
        return Err(Error::InvalidArgument.into_raw());
    }
    let pid = super::security::current_process_id().ok_or_else(|| Error::NotReady.into_raw())?;
    // 記録した物理位置だけではフレームを保持できない。再検証した上で、
    // アトミックな読み取りが終わるまで PROCESS_TABLE で回収を防ぐ。
    crate::task::with_process(pid, |process| {
        if process.page_table() != Some(key.page_table)
            || !crate::mem::paging::is_user_range_mapped_in_table(
                key.page_table,
                key.virtual_address,
                value_size,
            )
        {
            return Err(Error::InvalidAddress.into_raw());
        }
        let (physical, _) = crate::mem::paging::translate_addr_in_table(
            key.page_table,
            VirtAddr::new(key.virtual_address),
        )
        .ok_or_else(|| Error::InvalidAddress.into_raw())?;
        if physical.as_u64() != key.physical_address {
            return Err(Error::InvalidAddress.into_raw());
        }
        load_resident_value(key, value_size)
    })
    .unwrap_or_else(|| Err(Error::NotReady.into_raw()))
}

/// 呼び出し側が PROCESS_TABLE で検証済みのルートとフレームを保持する。
fn load_resident_value(key: AddressKey, value_size: u64) -> Result<u64, u64> {
    let physical_offset = crate::mem::paging::physical_memory_offset()
        .ok_or_else(|| Error::BackingFailure.into_raw())?;
    let address = key
        .physical_address
        .checked_add(physical_offset)
        .ok_or_else(|| Error::BackingFailure.into_raw())? as usize;
    #[cfg(not(target_arch = "x86_64"))]
    let _smap_guard = crate::cpu::SmapSmepGuard::new();
    let value = unsafe {
        match value_size {
            1 => (&*(address as *const AtomicU8)).load(Ordering::Relaxed) as u64,
            2 => (&*(address as *const AtomicU16)).load(Ordering::Relaxed) as u64,
            4 => (&*(address as *const AtomicU32)).load(Ordering::Relaxed) as u64,
            8 => (&*(address as *const AtomicU64)).load(Ordering::Relaxed),
            _ => return Err(Error::InvalidArgument.into_raw()),
        }
    };
    Ok(value)
}

fn expected_for_size(expected: u64, value_size: u64) -> u64 {
    match value_size {
        1 => expected & u8::MAX as u64,
        2 => expected & u16::MAX as u64,
        4 => expected & u32::MAX as u64,
        8 => expected,
        _ => expected,
    }
}

fn remove_waiter_locked(
    waiters: &mut [Option<AddressWaiter>; MAX_WAITERS],
    thread: ThreadId,
) -> bool {
    for slot in waiters.iter_mut() {
        if slot.is_some_and(|waiter| waiter.thread == thread) {
            *slot = None;
            return true;
        }
    }
    false
}

pub(crate) fn remove_waiter(thread: ThreadId) {
    remove_waiter_locked(&mut WAITERS.lock(), thread);
}

/// 条件付きオブジェクト待機の間、条件アドレスの WakeAddress を購読する。
/// このシステムコールが購読を所有し、エラーやアップコール配送を含む
/// すべての復帰時と再試行時に解除する。
pub(crate) struct GuardWaiter {
    thread: ThreadId,
}

impl Drop for GuardWaiter {
    fn drop(&mut self) {
        remove_waiter(self.thread);
    }
}

pub(crate) fn register_guard(
    thread: ThreadId,
    address: u64,
    expected: u64,
) -> Result<GuardWaiter, u64> {
    let key = resolve_key(address, 8)?;
    let mut waiters = WAITERS.lock();
    if waiters
        .iter()
        .flatten()
        .any(|waiter| waiter.thread == thread)
        || load_value(key, 8)? != expected
    {
        return Err(Error::NotReady.into_raw());
    }
    let slot = waiters
        .iter_mut()
        .find(|slot| slot.is_none())
        .ok_or_else(|| Error::ResourceUnavailable.into_raw())?;
    *slot = Some(AddressWaiter {
        thread,
        key,
        guard: None,
    });
    Ok(GuardWaiter { thread })
}

/// 自然境界に揃った 1、2、4、8 バイトの値が `expected` に等しい間待機する。
/// `deadline_nanoseconds` は単調時計の絶対期限または `ADDRESS_WAIT_INFINITE`。
pub fn wait(address: u64, expected: u64, value_size: u64, deadline_nanoseconds: u64) -> u64 {
    wait_inner(address, expected, value_size, deadline_nanoseconds, None)
}

/// 前提条件のメモリと主アドレスで待機登録を共有する。ユーザー側の状態機械は
/// ポーリング、ポインタ公開、カーネルオブジェクトの追加なしで両方の通知を受け取れる。
pub fn wait_guarded(
    address: u64,
    expected: u64,
    value_size: u64,
    deadline_nanoseconds: u64,
    guard_ptr: u64,
) -> u64 {
    if guard_ptr == 0 {
        return Error::InvalidAddress.into_raw();
    }
    let mut guard = [0u8; 16];
    if let Err(error) = super::copy_from_user_native(guard_ptr, &mut guard) {
        return error.into_raw();
    }
    let guard_address = u64::from_ne_bytes(guard[..8].try_into().unwrap());
    let guard_expected = u64::from_ne_bytes(guard[8..].try_into().unwrap());
    let key = match resolve_key(guard_address, 8) {
        Ok(key) => key,
        Err(error) => return error,
    };
    wait_inner(
        address,
        expected,
        value_size,
        deadline_nanoseconds,
        Some((key, guard_expected)),
    )
}

fn wait_inner(
    address: u64,
    expected: u64,
    value_size: u64,
    deadline_nanoseconds: u64,
    guard: Option<(AddressKey, u64)>,
) -> u64 {
    let key = match resolve_key(address, value_size) {
        Ok(key) => key,
        Err(error) => return error,
    };
    let thread = match crate::task::current_thread_id() {
        Some(thread) => thread,
        None => return Error::NotReady.into_raw(),
    };
    let expected = expected_for_size(expected, value_size);

    fn register(
        key: AddressKey,
        thread: ThreadId,
        value_size: u64,
        expected: u64,
        guard: Option<(AddressKey, u64)>,
        deadline_nanoseconds: u64,
    ) -> Result<(), u64> {
        let mut waiters = WAITERS.lock();
        if waiters
            .iter()
            .flatten()
            .any(|waiter| waiter.thread == thread)
        {
            return Err(Error::NotReady.into_raw());
        }

        if load_value(key, value_size)? != expected {
            return Err(mnu_abi::AddressWaitResult::ValueChanged as u64);
        }
        if let Some((key, expected)) = guard {
            if load_value(key, 8)? != expected {
                return Err(mnu_abi::AddressWaitResult::ValueChanged as u64);
            }
        }
        if deadline_nanoseconds != mnu_abi::ADDRESS_WAIT_INFINITE
            && crate::syscall::time::monotonic_nanoseconds() >= deadline_nanoseconds
        {
            return Err(mnu_abi::AddressWaitResult::DeadlineReached as u64);
        }

        let slot = waiters
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::ResourceUnavailable.into_raw())?;
        *slot = Some(AddressWaiter {
            thread,
            key,
            guard: guard.map(|(key, _)| key),
        });
        Ok(())
    }

    fn poll(
        thread: ThreadId,
        interrupted: bool,
        deadline: u64,
    ) -> Option<mnu_abi::AddressWaitResult> {
        let mut waiters = WAITERS.lock();
        if interrupted {
            remove_waiter_locked(&mut waiters, thread);
            return Some(mnu_abi::AddressWaitResult::Awoken);
        }
        if !waiters
            .iter()
            .flatten()
            .any(|waiter| waiter.thread == thread)
        {
            return Some(mnu_abi::AddressWaitResult::Awoken);
        }
        if deadline != mnu_abi::ADDRESS_WAIT_INFINITE
            && crate::syscall::time::monotonic_nanoseconds() >= deadline
        {
            remove_waiter_locked(&mut waiters, thread);
            return Some(mnu_abi::AddressWaitResult::DeadlineReached);
        }
        None
    }

    if let Err(result) = register(
        key,
        thread,
        value_size,
        expected,
        guard,
        deadline_nanoseconds,
    ) {
        return result;
    }

    if deadline_nanoseconds != mnu_abi::ADDRESS_WAIT_INFINITE {
        let deadline_tick = crate::syscall::time::monotonic_deadline_tick(deadline_nanoseconds);
        if !crate::syscall::time::arm_thread_deadline(thread, deadline_tick) {
            remove_waiter(thread);
            return Error::ResourceUnavailable.into_raw();
        }
    }

    loop {
        // 割り込み配送には起床に加えてユーザーモードへの復帰が必要。
        // ペイロードやユーザー側のシグナル方針は解釈しない。
        let interrupted = super::upcall::current_has_deliverable_upcall();
        let result = poll(thread, interrupted, deadline_nanoseconds);
        if let Some(result) = result {
            crate::syscall::time::disarm_thread_deadline(thread);
            return result as u64;
        }
        if crate::task::sleep_thread_unless_woken(thread) {
            crate::task::yield_now();
        }
    }
}

/// 同じメモリ実体の待機者を最大 `maximum_count` 件起こし、キューから除いた件数を返す。
pub fn wake(address: u64, maximum_count: u64) -> u64 {
    if maximum_count == 0 {
        return 0;
    }
    let key = match resolve_key(address, 1) {
        Ok(key) => key,
        Err(error) => return error,
    };
    let maximum_count = usize::try_from(maximum_count)
        .unwrap_or(usize::MAX)
        .min(MAX_WAITERS);
    let mut wake_list = [None; MAX_WAITERS];
    let mut wake_count = 0usize;
    let mut waiters = WAITERS.lock();
    for slot in waiters.iter_mut() {
        if wake_count == maximum_count {
            break;
        }
        let Some(waiter) = slot.as_ref() else {
            continue;
        };
        if !waiter.key.matches(key) && !waiter.guard.is_some_and(|guard| guard.matches(key)) {
            continue;
        }
        wake_list[wake_count] = Some(waiter.thread);
        *slot = None;
        wake_count += 1;
    }
    drop(waiters);

    for thread in wake_list.into_iter().take(wake_count).flatten() {
        crate::task::wake_registered_waiter(thread);
    }
    wake_count as u64
}

//! ネイティブオブジェクトの待機と購読の所有。
use super::*;
use mnu_abi::status::Error;

#[derive(Clone)]
enum WaitTarget {
    Completion(crate::task::owned_executor::Receipt),
    Process(crate::task::ProcessId),
    IpcEndpoint(crate::ipc::IpcEndpoint),
    Stream(Arc<crate::task::FileHandle>),
    Provider(Arc<ProviderObject>),
    MemoryAdmission(Arc<crate::mem::vm_object::ProviderAdmission>),
}

// 再試行中も通常のオブジェクトの同一性を保持する。
// 受け入れ要求では所有権自体がキュー位置を表すため、所有する Arc は保持せず同一性だけを記録する。
enum WaitSource {
    Object(KernelObject),
    MemoryAdmission(Weak<crate::mem::vm_object::ProviderAdmission>),
}

impl WaitSource {
    fn capture(object: KernelObject) -> Self {
        match object {
            KernelObject::MemoryAdmission(admission) => {
                Self::MemoryAdmission(Arc::downgrade(&admission))
            }
            object => Self::Object(object),
        }
    }

    fn matches(&self, object: &KernelObject) -> bool {
        match self {
            Self::Object(source) => source.is_same_object(object),
            Self::MemoryAdmission(source) => {
                matches!(object, KernelObject::MemoryAdmission(admission)
                    if Weak::ptr_eq(source, &Arc::downgrade(admission)))
            }
        }
    }
}

fn check_interests(interests: u64, supported: u64) -> Result<(), u64> {
    if interests & !supported != 0 {
        return Err(mnu_abi::status::Error::InvalidArgument.into_raw());
    }

    Ok(())
}

pub(super) fn wait_item_signal(
    item: &mut mnu_abi::HandleWaitItem,
    source: &WaitSource,
) -> Result<(WaitTarget, bool), u64> {
    use mnu_abi::status::Error;

    if item.interests == 0 {
        return Err(Error::InvalidArgument.into_raw());
    }

    let object =
        object_native(u64::from(item.handle), HandleRights::WAIT).map_err(Error::into_raw)?;

    // 権限は再検証するが、ハンドルのクローズや再利用で待機先は変更しない。
    // 受け入れ要求には弱参照を使い、クローズでチケットを取り消せるようにする。
    if !source.matches(&object) {
        return Err(Error::InvalidArgument.into_raw());
    }
    if item.minimum_write_bytes != 0
        && (!matches!(&object, KernelObject::File(_))
            || item.interests & mnu_abi::HANDLE_SIGNAL_WRITABLE == 0)
    {
        return Err(Error::InvalidArgument.into_raw());
    }

    match object {
        KernelObject::Process(process) => {
            check_interests(item.interests, mnu_abi::HANDLE_SIGNAL_TERMINATED)?;
            let process_id = process.id();
            let exited = process.is_exited();
            item.observed = if exited {
                mnu_abi::HANDLE_SIGNAL_TERMINATED
            } else {
                0
            };
            Ok((WaitTarget::Process(process_id), exited))
        }

        KernelObject::Completion(receipt) => {
            check_interests(item.interests, mnu_abi::HANDLE_SIGNAL_READABLE)?;
            let ready = receipt.result().is_some();
            item.observed = if ready {
                mnu_abi::HANDLE_SIGNAL_READABLE
            } else {
                0
            };
            Ok((WaitTarget::Completion(receipt), ready))
        }

        KernelObject::IpcEndpoint {
            thread_id,
            slot,
            generation,
        } => {
            check_interests(item.interests, mnu_abi::HANDLE_SIGNAL_READABLE)?;
            let endpoint = crate::ipc::IpcEndpoint {
                thread_id,
                slot,
                generation,
            };
            let readable = crate::ipc::endpoint_wait_ready(endpoint)?;
            item.observed = if readable {
                mnu_abi::HANDLE_SIGNAL_READABLE
            } else {
                0
            };
            Ok((WaitTarget::IpcEndpoint(endpoint), readable))
        }

        KernelObject::MemoryAdmission(admission) => {
            let supported = mnu_abi::HANDLE_SIGNAL_READABLE | mnu_abi::HANDLE_SIGNAL_PEER_CLOSED;
            check_interests(item.interests, supported)?;
            if !crate::ipc::endpoint_is_valid(memory_update::admission_endpoint(&admission)) {
                return Err(Error::NotFound.into_raw());
            }
            item.observed = admission.signals() & item.interests;
            Ok((WaitTarget::MemoryAdmission(admission), item.observed != 0))
        }

        KernelObject::File(file) => {
            let supported = mnu_abi::HANDLE_SIGNAL_READABLE
                | mnu_abi::HANDLE_SIGNAL_WRITABLE
                | mnu_abi::HANDLE_SIGNAL_PEER_CLOSED;
            check_interests(item.interests, supported)?;
            let signals =
                crate::syscall::fs::stream_signals_for_capacity(&file, item.minimum_write_bytes)?;
            item.observed = signals & item.interests;
            Ok((WaitTarget::Stream(file), item.observed != 0))
        }

        KernelObject::Provider(provider) => {
            let supported = mnu_abi::HANDLE_SIGNAL_READABLE
                | mnu_abi::HANDLE_SIGNAL_WRITABLE
                | mnu_abi::HANDLE_SIGNAL_PEER_CLOSED
                | mnu_abi::HANDLE_SIGNAL_IDLE;
            check_interests(item.interests, supported)?;
            if !crate::ipc::endpoint_is_valid(provider_endpoint(&provider)) {
                return Err(Error::NotFound.into_raw());
            }
            item.observed = provider.signals() & item.interests;
            Ok((WaitTarget::Provider(provider), item.observed != 0))
        }
        _ => Err(Error::InvalidArgument.into_raw()),
    }
}

pub(super) fn remove_endpoint_waiters(
    waiter: crate::task::ThreadId,
    endpoints: &[crate::ipc::IpcEndpoint],
) {
    for endpoint in endpoints {
        crate::ipc::remove_endpoint_waiter(*endpoint, waiter);
    }
}

pub(super) fn remove_stream_waiters(waiter: crate::task::ThreadId, streams: &[usize]) {
    for stream in streams {
        crate::syscall::fs::remove_stream_waiter(*stream, waiter);
    }
}

pub(super) fn remove_provider_waiters(
    waiter: crate::task::ThreadId,
    providers: &[Arc<ProviderObject>],
) {
    for provider in providers {
        provider.remove_waiter(waiter);
    }
}

/// カーネルモードを抜けるまで各購読を所有する。
/// 期限登録が部分的に成功した場合も解除処理は冪等。
struct ObjectWaitRegistrations {
    thread: crate::task::ThreadId,
    endpoints: alloc::vec::Vec<crate::ipc::IpcEndpoint>,
    streams: alloc::vec::Vec<usize>,
    providers: alloc::vec::Vec<Arc<ProviderObject>>,
}

impl Drop for ObjectWaitRegistrations {
    fn drop(&mut self) {
        crate::task::remove_process_exit_waiters(self.thread);
        remove_endpoint_waiters(self.thread, &self.endpoints);
        remove_stream_waiters(self.thread, &self.streams);
        remove_provider_waiters(self.thread, &self.providers);
        crate::syscall::time::disarm_thread_deadline(self.thread);
    }
}

/// スタックが破棄されても確保した領域、保持したオブジェクト、購読を維持する。
struct ObjectWaitState {
    registrations: ObjectWaitRegistrations,
    endpoint_lifetimes: alloc::vec::Vec<crate::ipc::lifetime::Observation>,
    admission_waiters: alloc::vec::Vec<memory_update::AdmissionWaiter>,
    completion_waiters: alloc::vec::Vec<crate::task::owned_executor::Subscription>,
    sources: alloc::vec::Vec<WaitSource>,
    targets: alloc::vec::Vec<WaitTarget>,
    items: alloc::vec::Vec<mnu_abi::HandleWaitItem>,
    guard_waiter: Option<crate::syscall::address_wait::GuardWaiter>,
}

pub(super) fn copy_wait_items_to_user(
    items_ptr: u64,
    items: &[mnu_abi::HandleWaitItem],
) -> Result<(), u64> {
    use mnu_abi::HandleWaitItem;
    let mut bytes = [0; HandleWaitItem::ENCODED_LEN * mnu_abi::HANDLE_WAIT_MANY_MAX_ITEMS];
    let length = items
        .len()
        .checked_mul(HandleWaitItem::ENCODED_LEN)
        .filter(|length| *length <= bytes.len())
        .ok_or(mnu_abi::status::Error::InvalidArgument.into_raw())?;
    for (item, output) in items
        .iter()
        .zip(bytes[..length].chunks_exact_mut(HandleWaitItem::ENCODED_LEN))
    {
        output.copy_from_slice(&item.encode());
    }
    crate::syscall::copy_to_user_native(items_ptr, &bytes[..length])
        .map_err(mnu_abi::status::Error::into_raw)
}

/// プロセス内のハンドルが指定シグナルを観測するまで待ち、準備ができた項目の添字を返す。
/// `deadline_nanoseconds` は単調時計の絶対期限で、0 はポーリング、`u64::MAX` は無期限待機。
/// 購読前に待機用領域を確保し、失敗時は ResourceUnavailable を返す。全復帰経路で購読と期限を解除する。
/// 配列サイズ検証とユーザーコピーでは status::Error の分類を保つ。任意のガード記述子は条件判定前に一度だけコピーする。
/// ポーリング不成立、期限切れ、保留中のアップコールには NotReady を返す。
/// プロセス・プロバイダの購読枠や期限の記録領域が尽きた場合は ResourceUnavailable を返す。
pub fn wait_many(items_ptr: u64, count: u64, deadline_nanoseconds: u64, guard_ptr: u64) -> u64 {
    let guard = match read_guard(guard_ptr) {
        Ok(guard) => guard,
        Err(error) => return error,
    };
    let items = match read_items(items_ptr, count) {
        Ok(items) => items,
        Err(error) => return error,
    };
    let count = items.len();
    let current = match crate::task::current_thread_id() {
        Some(thread) => thread,
        None => return Error::NotReady.into_raw(),
    };
    let mut state = match crate::task::operation::Scope::new(ObjectWaitState {
        registrations: ObjectWaitRegistrations {
            thread: current,
            endpoints: alloc::vec::Vec::new(),
            streams: alloc::vec::Vec::new(),
            providers: alloc::vec::Vec::new(),
        },
        endpoint_lifetimes: alloc::vec::Vec::new(),
        admission_waiters: alloc::vec::Vec::new(),
        completion_waiters: alloc::vec::Vec::new(),
        sources: alloc::vec::Vec::new(),
        targets: alloc::vec::Vec::new(),
        items,
        guard_waiter: None,
    }) {
        Ok(state) => state,
        Err(error) => return error.into_raw(),
    };
    let ObjectWaitState {
        sources,
        targets,
        items,
        ..
    } = &mut *state;
    if sources.try_reserve_exact(count).is_err() || targets.try_reserve_exact(count).is_err() {
        return Error::ResourceUnavailable.into_raw();
    }
    for item in items.iter() {
        let source = match object_native(u64::from(item.handle), HandleRights::WAIT) {
            Ok(object) => WaitSource::capture(object),
            Err(error) => return error.into_raw(),
        };
        sources.push(source);
    }
    let deadline_tick = if matches!(
        deadline_nanoseconds,
        mnu_abi::HANDLE_WAIT_POLL | mnu_abi::HANDLE_WAIT_INFINITE
    ) {
        deadline_nanoseconds
    } else {
        crate::syscall::time::monotonic_deadline_tick(deadline_nanoseconds)
    };

    loop {
        reset_wait(&mut state);
        let ready = match scan_wait(&mut state) {
            Ok(ready) => ready,
            Err(error) => return error,
        };
        let valid = match check_guard(&mut state, guard) {
            Ok(valid) => valid,
            Err(error) => return error,
        };

        let items = &state.items;
        if !valid {
            return finish_wait(items_ptr, items, Error::NotReady.into_raw());
        }
        if let Some(index) = ready {
            return finish_wait(items_ptr, items, index as u64);
        }

        // 保留中のアップコールを配送できるよう、再待機を呼び出し元に委ねる。
        if crate::syscall::upcall::current_has_deliverable_upcall() {
            return finish_wait(items_ptr, items, Error::NotReady.into_raw());
        }
        if deadline_nanoseconds == mnu_abi::HANDLE_WAIT_POLL
            || (deadline_nanoseconds != mnu_abi::HANDLE_WAIT_INFINITE
                && crate::syscall::time::monotonic_nanoseconds() >= deadline_nanoseconds)
        {
            return expired_wait(items_ptr, items);
        }

        if let Err(error) = reserve_subscriptions(&mut state) {
            return error;
        }
        if let Err(error) = subscribe_targets(&mut state) {
            return error;
        }
        if deadline_nanoseconds != mnu_abi::HANDLE_WAIT_INFINITE
            && !crate::syscall::time::arm_thread_deadline(current, deadline_tick)
        {
            return Error::ResourceUnavailable.into_raw();
        }

        // 登録と競合した終了を見逃さないよう、登録後に再確認する。
        // 起床要求が保留中なら休眠しない。
        match recheck(&mut state) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => return error,
        }
        if crate::task::sleep_thread_unless_woken(current) {
            crate::task::yield_now();
        }
    }
}

fn read_guard(guard_ptr: u64) -> Result<Option<mnu_abi::HandleWaitGuard>, u64> {
    if guard_ptr == 0 {
        return Ok(None);
    }
    let mut bytes = [0u8; 16];
    crate::syscall::copy_from_user_native(guard_ptr, &mut bytes).map_err(Error::into_raw)?;
    let address = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
    let expected = u64::from_ne_bytes(bytes[8..].try_into().unwrap());
    crate::syscall::address_wait::read_guard_value(address)?;
    Ok(Some(mnu_abi::HandleWaitGuard { address, expected }))
}

fn read_items(items_ptr: u64, count: u64) -> Result<alloc::vec::Vec<mnu_abi::HandleWaitItem>, u64> {
    let count = match usize::try_from(count) {
        Ok(count) if count <= mnu_abi::HANDLE_WAIT_MANY_MAX_ITEMS => count,
        _ => return Err(Error::InvalidArgument.into_raw()),
    };
    let byte_len = match count.checked_mul(core::mem::size_of::<mnu_abi::HandleWaitItem>()) {
        Some(length) => length,
        None => return Err(Error::InvalidArgument.into_raw()),
    };
    let mut items = alloc::vec::Vec::new();
    if items.try_reserve_exact(count).is_err() {
        return Err(Error::ResourceUnavailable.into_raw());
    }
    items.resize(count, mnu_abi::HandleWaitItem::default());

    if byte_len == 0 {
        return Ok(items);
    }

    let mut bytes = [0; mnu_abi::HandleWaitItem::ENCODED_LEN * mnu_abi::HANDLE_WAIT_MANY_MAX_ITEMS];
    crate::syscall::copy_from_user_native(items_ptr, &mut bytes[..byte_len])
        .map_err(Error::into_raw)?;
    for (item, input) in items
        .iter_mut()
        .zip(bytes[..byte_len].chunks_exact(mnu_abi::HandleWaitItem::ENCODED_LEN))
    {
        *item = mnu_abi::HandleWaitItem::decode(input).ok_or(Error::InvalidArgument.into_raw())?;
    }
    Ok(items)
}

fn finish_wait(items_ptr: u64, items: &[mnu_abi::HandleWaitItem], result: u64) -> u64 {
    match copy_wait_items_to_user(items_ptr, items) {
        Ok(()) => result,
        Err(error) => error,
    }
}

fn expired_wait(items_ptr: u64, items: &[mnu_abi::HandleWaitItem]) -> u64 {
    if items.is_empty() {
        return Error::NotReady.into_raw();
    }
    finish_wait(items_ptr, items, Error::NotReady.into_raw())
}

fn reset_wait(state: &mut ObjectWaitState) {
    let current = state.registrations.thread;
    let ObjectWaitState {
        registrations,
        endpoint_lifetimes,
        admission_waiters,
        completion_waiters,
        targets,
        guard_waiter,
        ..
    } = state;
    let registered_endpoints = &mut registrations.endpoints;
    let registered_streams = &mut registrations.streams;
    let registered_providers = &mut registrations.providers;
    *guard_waiter = None;
    crate::task::remove_process_exit_waiters(current);
    remove_endpoint_waiters(current, &registered_endpoints);
    remove_stream_waiters(current, &registered_streams);
    remove_provider_waiters(current, &registered_providers);
    registered_endpoints.clear();
    registered_streams.clear();
    registered_providers.clear();
    endpoint_lifetimes.clear();
    admission_waiters.clear();
    completion_waiters.clear();
    crate::syscall::time::disarm_thread_deadline(current);
    targets.clear();
}

fn scan_wait(state: &mut ObjectWaitState) -> Result<Option<usize>, u64> {
    let ObjectWaitState {
        items,
        sources,
        targets,
        ..
    } = state;
    let mut ready = None;
    for (index, item) in items.iter_mut().enumerate() {
        let (target, signalled) = wait_item_signal(item, &sources[index])?;
        if signalled && ready.is_none() {
            ready = Some(index);
        } else {
            targets.push(target);
        }
    }
    Ok(ready)
}

// 条件の不一致だけは観測値を書き戻す。読み取り自体の失敗はそのまま返す。
fn check_guard(
    state: &mut ObjectWaitState,
    guard: Option<mnu_abi::HandleWaitGuard>,
) -> Result<bool, u64> {
    let Some(guard) = guard else { return Ok(true) };
    let current = state.registrations.thread;
    // WakeAddress と同じロック下で条件を確認して登録し、並行する通知を取りこぼさない。
    match crate::syscall::address_wait::register_guard(current, guard.address, guard.expected) {
        Ok(waiter) => state.guard_waiter = Some(waiter),
        Err(error) if error == Error::NotReady.into_raw() => return Ok(false),
        Err(error) => return Err(error),
    }
    let value = crate::syscall::address_wait::read_guard_value(guard.address)?;
    if value != guard.expected {
        return Ok(false);
    }
    Ok(true)
}

fn reserve_subscriptions(state: &mut ObjectWaitState) -> Result<(), u64> {
    let current = state.registrations.thread;
    let ObjectWaitState {
        registrations,
        endpoint_lifetimes,
        admission_waiters,
        completion_waiters,
        targets,
        ..
    } = state;
    let registered_endpoints = &mut registrations.endpoints;
    let registered_streams = &mut registrations.streams;
    let registered_providers = &mut registrations.providers;
    // ポーリングや即時完了時には購読用の領域が不要。最初の登録前に全件分を確保する。
    // 取得した識別情報は変わらないため、再試行時には領域を再利用できる。
    let mut processes = 0;
    let mut endpoints = 0;
    let mut streams = 0;
    let mut providers = 0;
    let mut admissions = 0;
    let mut completions = 0;
    for target in targets.iter() {
        match target {
            WaitTarget::Process(_) => processes += 1,
            WaitTarget::IpcEndpoint(_) => endpoints += 1,
            WaitTarget::Stream(_) => streams += 1,
            WaitTarget::Provider(_) => providers += 1,
            WaitTarget::MemoryAdmission(_) => admissions += 1,
            WaitTarget::Completion(_) => completions += 1,
        }
    }
    if registered_endpoints.try_reserve_exact(endpoints).is_err()
        || registered_streams.try_reserve_exact(streams).is_err()
        || registered_providers.try_reserve_exact(providers).is_err()
        || endpoint_lifetimes
            .try_reserve_exact(providers + admissions)
            .is_err()
        || admission_waiters.try_reserve_exact(admissions).is_err()
        || completion_waiters.try_reserve_exact(completions).is_err()
    {
        return Err(Error::ResourceUnavailable.into_raw());
    }
    if processes != 0 {
        let ids = targets.iter().filter_map(|target| match target {
            WaitTarget::Process(id) => Some(*id),
            _ => None,
        });
        if !crate::task::process::register_process_exit_waiters(current, processes, ids) {
            return Err(Error::ResourceUnavailable.into_raw());
        }
    }

    Ok(())
}

fn subscribe_targets(state: &mut ObjectWaitState) -> Result<(), u64> {
    let current = state.registrations.thread;
    for target in state.targets.drain(..) {
        match target {
            WaitTarget::Completion(receipt) => {
                let subscription = receipt
                    .subscribe(current.as_u64())
                    .map_err(Error::into_raw)?;
                state.completion_waiters.extend(subscription);
            }
            WaitTarget::MemoryAdmission(admission) => {
                let endpoint = memory_update::admission_endpoint(&admission);
                let observation = crate::ipc::lifetime::observe(endpoint, current)?;
                let waiter = memory_update::AdmissionWaiter::register(admission, current)?;
                state.admission_waiters.push(waiter);
                state.endpoint_lifetimes.push(observation);
            }
            WaitTarget::Process(_) => {}
            WaitTarget::IpcEndpoint(endpoint) => {
                crate::ipc::register_endpoint_waiter(endpoint, current)?;
                state.registrations.endpoints.push(endpoint);
            }
            WaitTarget::Stream(stream) => {
                let id = crate::syscall::fs::register_stream_waiter(&stream, current)?;
                state.registrations.streams.push(id);
            }
            WaitTarget::Provider(provider) => {
                let observation =
                    crate::ipc::lifetime::observe(provider_endpoint(&provider), current)?;
                state.endpoint_lifetimes.push(observation);
                provider
                    .register_waiter(current)
                    .then_some(())
                    .ok_or(Error::ResourceUnavailable.into_raw())?;
                state.registrations.providers.push(provider);
            }
        }
    }
    Ok(())
}

fn recheck(state: &mut ObjectWaitState) -> Result<bool, u64> {
    let mut became_ready = false;
    for (index, item) in state.items.iter_mut().enumerate() {
        let (_, ready) = wait_item_signal(item, &state.sources[index])?;
        became_ready |= ready;
    }
    Ok(became_ready)
}

//! CEXT ABI v1 のインスタンス管理。拡張呼出しの間は登録表をロックしない。

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use mnu_abi::cext::{Extension, Grant, Host, Instance, Request, Status, ABI};
use mnu_abi::cext::{Pinned, TransportHost, BOOT_TRANSPORT};
use mnu_abi::status::Error;
use spin::Mutex;

const INVALID: Status = Error::InvalidArgument.into_raw() as Status;
const BUSY: Status = Error::ResourceUnavailable.into_raw() as Status;
const LIMIT: usize = 64;

static NEXT: AtomicU64 = AtomicU64::new(1);
static REGISTRY: Mutex<BTreeMap<Instance, Module>> = Mutex::new(BTreeMap::new());

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Starting,
    Running,
    Closing,
    Quiescing,
    Draining,
    Stopping,
    Isolated,
}

struct Module {
    ops: Extension,
    state: State,
    interfaces: BTreeMap<u64, Option<u64>>,
    automatic: Option<u64>,
    parents: Vec<Instance>,
    pending: BTreeMap<u64, Pending>,
    last_id: u64,
    active: usize,
    pinned: u32,
}

struct Pending {
    limit: u32,
    result: Option<(Status, u32)>,
    submitting: bool,
    notified: bool,
}

/// 起動が確定した場合と、回収に失敗し隔離が必要な場合に限ってイメージを保持する。
pub(super) fn start_image(
    ops: Extension,
    provides: &[u64],
    requires: &[u64],
    automatic: Option<u64>,
    retain: impl FnOnce(),
) -> Result<Instance, Status> {
    if let Some(interface) = automatic {
        if provides != [interface]
            || interface == BOOT_TRANSPORT
            || mnu_abi::cext::DEVICE_TRANSPORTS.contains(&interface)
        {
            return Err(INVALID);
        }
    }
    register(ops, provides, requires, automatic, false, retain)
}

/// ブート側が所有する接続ごとに同じ事前リンク済みの拡張を起動する。
/// これらの接続は名前で解決可能な大域インターフェースを公開しない。
pub(super) fn start_private(ops: Extension) -> Result<Instance, Status> {
    register(ops, &[], &[], None, true, || {})
}

fn register(
    ops: Extension,
    provides: &[u64],
    requires: &[u64],
    automatic: Option<u64>,
    private: bool,
    retain: impl FnOnce(),
) -> Result<Instance, Status> {
    if !ops.compatible()
        || (!private && provides.is_empty())
        || provides.len() > mnu_abi::cext::MAX_INTERFACES
        || requires.len() > mnu_abi::cext::MAX_INTERFACES
    {
        return Err(INVALID);
    }
    let id = NEXT
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| BUSY)?;
    let mut grants = Vec::new();
    {
        let mut registry = REGISTRY.lock();
        if registry.len() >= LIMIT {
            return Err(BUSY);
        }
        let mut interfaces = BTreeMap::new();
        // A synchronous transport owns a single frame and request sequence
        // per instance. Two independently scheduled channels cannot share it.
        let mut has_transport = false;
        for &interface in provides {
            if interface == BOOT_TRANSPORT || mnu_abi::cext::DEVICE_TRANSPORTS.contains(&interface)
            {
                if has_transport {
                    return Err(INVALID);
                }
                has_transport = true;
            }
            if interface == 0
                || interfaces.insert(interface, None).is_some()
                || registry
                    .values()
                    .any(|m| m.interfaces.contains_key(&interface))
            {
                return Err(INVALID);
            }
        }
        let mut parents = Vec::new();
        for (index, &interface) in requires.iter().enumerate() {
            if requires[..index].contains(&interface) {
                return Err(INVALID);
            }
            let (provider, handle) = registry
                .iter()
                .find_map(|(&owner, module)| {
                    if module.state != State::Running {
                        return None;
                    }
                    Some((owner, (*module.interfaces.get(&interface)?)?))
                })
                .ok_or(INVALID)?;
            parents.push(provider);
            grants.push(Grant { interface, handle });
        }
        registry.insert(
            id,
            Module {
                ops,
                state: State::Starting,
                interfaces,
                automatic,
                parents,
                pending: BTreeMap::new(),
                last_id: 0,
                active: 0,
                pinned: 0,
            },
        );
    }
    // 起動時の貸与一覧は start から戻るまで保持する。
    let status = unsafe { (ops.start)(id, &HOST.base, grants.as_ptr(), grants.len() as u32) };
    let mut registry = REGISTRY.lock();
    let module = registry.get_mut(&id).ok_or(INVALID)?;
    if status != 0 || module.interfaces.values().any(Option::is_none) {
        // 部分的に登録されたハンドルは公開せず、親を保持したまま回収する。
        module.state = State::Stopping;
        drop(registry);
        if finish_stop(id, ops) != 0 {
            retain();
        }
        return Err(if status != 0 { status } else { INVALID });
    }
    module.state = State::Running;
    drop(registry);
    retain();
    Ok(id)
}

pub fn submit(id: Instance, request: &Request) -> Result<(), Status> {
    let ops = {
        let mut registry = REGISTRY.lock();
        let module = registry.get_mut(&id).ok_or(INVALID)?;
        if module.state != State::Running || module.pending.len() >= LIMIT {
            return Err(BUSY);
        }
        if request.generation != id
            || request.id <= module.last_id
            || request
                .offset
                .checked_add(u64::from(request.length))
                .is_none()
        {
            return Err(INVALID);
        }
        module.last_id = request.id;
        module.pending.insert(
            request.id,
            Pending {
                limit: request.length,
                result: None,
                submitting: true,
                notified: false,
            },
        );
        module.active += 1;
        module.ops
    };
    // 同期完了も受け取れるよう、呼出し前に完了枠を確保する。
    let status = unsafe { (ops.submit)(id, request) };
    let mut registry = REGISTRY.lock();
    let module = registry.get_mut(&id).ok_or(INVALID)?;
    module.active -= 1;
    let pending = module.pending.get_mut(&request.id).ok_or(INVALID)?;
    pending.submitting = false;
    if status != 0 && pending.result.is_none() {
        module.pending.remove(&request.id);
        return Err(status);
    }
    Ok(())
}

pub fn take_result(id: Instance, request: u64) -> Option<(Status, u32)> {
    let mut registry = REGISTRY.lock();
    let module = registry.get_mut(&id)?;
    let pending = module.pending.get(&request)?;
    if pending.submitting {
        return None;
    }
    let result = pending.result?;
    module.pending.remove(&request);
    Some(result)
}

pub fn cancel(id: Instance, request: u64) -> Status {
    let ops = {
        let mut registry = REGISTRY.lock();
        let Some(module) = registry.get_mut(&id) else {
            return INVALID;
        };
        if !matches!(module.state, State::Running | State::Draining) {
            return BUSY;
        }
        if !module
            .pending
            .get(&request)
            .is_some_and(|p| !p.submitting && p.result.is_none())
        {
            return INVALID;
        }
        module.active += 1;
        module.ops
    };
    let status = (ops.cancel)(id, request);
    if let Some(module) = REGISTRY.lock().get_mut(&id) {
        module.active -= 1;
    }
    status
}

pub fn stop(id: Instance) -> Status {
    let (ops, quiesce) = {
        let mut registry = REGISTRY.lock();
        if registry.values().any(|m| m.parents.contains(&id)) {
            return BUSY;
        }
        let Some(module) = registry.get_mut(&id) else {
            return INVALID;
        };
        let quiesce = match module.state {
            State::Running | State::Closing => {
                // 実行中のコールバックを待つ間も、新たな受付は再開しない。
                module.state = State::Closing;
                if module.active != 0 {
                    return BUSY;
                }
                true
            }
            State::Draining => false,
            _ => return BUSY,
        };
        module.state = State::Quiescing;
        (module.ops, quiesce)
    };
    let status = if quiesce { (ops.quiesce)(id) } else { 0 };
    {
        let mut registry = REGISTRY.lock();
        let Some(module) = registry.get_mut(&id) else {
            return INVALID;
        };
        if status != 0 {
            module.state = State::Isolated;
            return status;
        }
        if module.active != 0 || !module.pending.is_empty() {
            module.state = State::Draining;
            return BUSY;
        }
        module.state = State::Stopping;
    }
    finish_stop(id, ops)
}

fn finish_stop(id: Instance, ops: Extension) -> Status {
    let status = (ops.stop)(id);
    let mut registry = REGISTRY.lock();
    if status == 0 {
        registry.remove(&id);
    } else if let Some(module) = registry.get_mut(&id) {
        module.state = State::Isolated;
    }
    status
}

extern "C" fn publish(id: Instance, interface: u64, handle: u64) -> Status {
    let mut registry = REGISTRY.lock();
    let Some(module) = registry.get_mut(&id) else {
        return INVALID;
    };
    let Some(slot) = module.interfaces.get_mut(&interface) else {
        return INVALID;
    };
    if module.state != State::Starting || slot.is_some() || handle == 0 {
        return INVALID;
    }
    *slot = Some(handle);
    0
}

pub(super) extern "C" fn complete(
    id: Instance,
    generation: u64,
    request: u64,
    status: Status,
    bytes: u32,
) -> Status {
    if generation != id {
        return INVALID;
    }
    let mut registry = REGISTRY.lock();
    let Some(pending) = registry
        .get_mut(&id)
        .and_then(|m| m.pending.get_mut(&request))
    else {
        return INVALID;
    };
    if pending.result.is_some() || bytes > pending.limit {
        return INVALID;
    }
    pending.result = Some((status, bytes));
    0
}

extern "C" fn notify(id: Instance, request: u64) -> Status {
    let mut registry = REGISTRY.lock();
    let Some(module) = registry.get_mut(&id) else {
        return INVALID;
    };
    let Some(pending) = module.pending.get_mut(&request) else {
        return INVALID;
    };
    pending.notified = true;
    0
}

pub fn take_notification(id: Instance, request: u64) -> bool {
    REGISTRY
        .lock()
        .get_mut(&id)
        .and_then(|module| module.pending.get_mut(&request))
        .is_some_and(|pending| core::mem::take(&mut pending.notified))
}

extern "C" fn release(id: Instance, handle: u64) -> Status {
    let mut registry = REGISTRY.lock();
    let Some(module) = registry.get_mut(&id) else {
        return INVALID;
    };
    if !matches!(module.state, State::Starting | State::Stopping) {
        return BUSY;
    }
    for slot in module.interfaces.values_mut() {
        if *slot == Some(handle) {
            *slot = None;
            return 0;
        }
    }
    INVALID
}

const SLOTS: usize = mnu_abi::domain::DEVICE_SLOTS as usize;

/// Reserve platform and numbered endpoints first. BTreeMap iteration then
/// assigns the remaining endpoints in activation order, independent of timing.
pub(super) fn device_interfaces(platform: [bool; SLOTS]) -> Result<[Option<u64>; SLOTS], Error> {
    let registry = REGISTRY.lock();
    let running = registry
        .iter()
        .filter(|(_, module)| module.state == State::Running);
    let fixed: [u64; SLOTS] = mnu_abi::cext::DEVICE_TRANSPORTS;
    let mut slots = [None; SLOTS];
    for (slot, interface) in fixed.into_iter().enumerate() {
        if running
            .clone()
            .any(|(&id, module)| module.interfaces.get(&interface) == Some(&Some(id)))
        {
            if platform[slot] {
                return Err(Error::AlreadyExists);
            }
            slots[slot] = Some(interface);
        }
    }
    let mut free = slots
        .iter_mut()
        .zip(platform)
        .filter_map(|(slot, reserved)| (!reserved && slot.is_none()).then_some(slot));
    for (&id, module) in running {
        if let Some(interface) = module.automatic {
            if module.interfaces.get(&interface) != Some(&Some(id)) {
                return Err(Error::NotReady);
            }
            *free.next().ok_or(Error::LimitExceeded)? = Some(interface);
        }
    }
    Ok(slots)
}

pub(super) fn published(interface: u64) -> Option<Instance> {
    REGISTRY.lock().iter().find_map(|(&id, module)| {
        (module.state == State::Running && module.interfaces.get(&interface) == Some(&Some(id)))
            .then_some(id)
    })
}

#[cfg(not(test))]
extern "C" fn milliseconds() -> u64 {
    use crate::interrupt::timer;
    timer::get_ticks().wrapping_mul(timer::TICK_MS)
}

#[cfg(not(test))]
extern "C" fn pin(id: Instance, pages: u32) -> Pinned {
    // Only the native, boot-selected transport can request a bounded pool.
    // Charge before allocating. Never recycle pages on an uncertain stop.
    const MAX_PAGES: u32 = 256;
    {
        let mut registry = REGISTRY.lock();
        let Some(module) = registry.get_mut(&id) else {
            return Pinned::default();
        };
        if module.state != State::Running
            || pages == 0
            || pages > MAX_PAGES - module.pinned
            || module.interfaces.get(&BOOT_TRANSPORT) != Some(&Some(id))
        {
            return Pinned::default();
        }
        module.pinned += pages;
    }
    let Some(offset) = crate::mem::paging::physical_memory_offset() else {
        return Pinned::default();
    };
    let Ok(frame) = crate::mem::frame::allocate_contiguous_frames(pages as usize) else {
        return Pinned::default();
    };
    let device = frame.start_address().as_u64();
    let Some(mapped) = offset.checked_add(device) else {
        return Pinned::default();
    };
    // SAFETY: fresh, contiguous platform-owned frames in the direct map.
    unsafe { (mapped as *mut u8).write_bytes(0, pages as usize * 4096) };
    Pinned { mapped, device }
}

#[cfg(test)]
extern "C" fn milliseconds() -> u64 {
    0
}
#[cfg(test)]
extern "C" fn pin(_: Instance, _: u32) -> Pinned {
    Pinned::default()
}

static HOST: TransportHost = TransportHost {
    base: Host {
        abi: ABI,
        size: core::mem::size_of::<TransportHost>() as u16,
        reserved: 0,
        publish,
        complete,
        notify,
        release,
    },
    borrow: super::domain::borrow,
    milliseconds,
    pin,
};

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

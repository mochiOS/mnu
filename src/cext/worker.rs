//! 一接続につき受信者は一つ。IPC が所有するメッセージを取り出し、
//! 返信にも同じ領域を使う。処理中はスケジューラーやメールボックスをロックしない。
use super::domain::{Channel, Exchange, Failure};
use crate::interrupt::spinlock::SpinLock;
use crate::ipc::{self, IpcEndpoint, Message};
use crate::task::{self, HandleRights, KernelObject, ObjectHandleEntry};
use alloc::{boxed::Box, collections::BTreeMap, sync::Arc};
use mnu_abi::domain::{Header, HEADER};
use mnu_abi::status::Error;

const STACK: usize = 32 * 1024;
// IPC 送信中の owns() からも参照する。割り込みによる再入を防ぎ、
// 通信やスレッド操作に入る前に必ず表のロックを解放する。
static WORKERS: SpinLock<BTreeMap<u64, Arc<Channel>>> = SpinLock::new(BTreeMap::new());

pub(crate) fn install(
    process: &mut task::Process,
    key: u64,
    exchange: Exchange,
) -> Result<Registration, Error> {
    let channel = Channel::open(exchange).map_err(|_| Error::ResourceUnavailable)?;
    attach(process, key, channel)
}

pub(crate) struct Registration {
    id: task::ThreadId,
    handle: task::ObjectHandle,
}

/// Retain all workers until the suspended initial thread is in the scheduler.
/// An early return from exec drops the unpublished process and this guard.
#[must_use]
pub(crate) struct PendingConnections(alloc::vec::Vec<Registration>);

impl PendingConnections {
    pub(crate) fn commit(mut self) {
        self.0.clear();
    }
}

impl Drop for PendingConnections {
    fn drop(&mut self) {
        for registration in self.0.drain(..).rev() {
            registration.retire();
        }
    }
}

impl Registration {
    fn retire(self) {
        let channel = WORKERS.lock().remove(&self.id.as_u64());
        task::terminate_thread(self.id);
        drop(channel);
    }
}

fn attach(process: &mut task::Process, key: u64, channel: Channel) -> Result<Registration, Error> {
    if process.launch_context().get(key).is_some() {
        return Err(Error::AlreadyExists);
    }
    let owner = task::current_process_id().ok_or(Error::NotReady)?;
    let channel = Arc::new(channel);
    let stack = task::allocate_kernel_stack(STACK).ok_or(Error::ResourceUnavailable)?;
    let thread = task::Thread::new(owner, "cext-ipc", run, stack, STACK);
    let Some(id) = task::add_thread(thread) else {
        task::free_kernel_stack(stack);
        return Err(Error::ResourceUnavailable);
    };
    let handle = match install_handle(process, key, id) {
        Ok(handle) => handle,
        Err(error) => {
            task::terminate_thread(id);
            return Err(error);
        }
    };
    WORKERS.lock().insert(id.as_u64(), channel);
    task::wake_registered_waiter(id);
    Ok(Registration { id, handle })
}

fn install_handle(
    process: &mut task::Process,
    key: u64,
    id: task::ThreadId,
) -> Result<task::ObjectHandle, Error> {
    let endpoint = ipc::endpoint_for_thread(id.as_u64()).ok_or(Error::NotReady)?;
    let entry = ObjectHandleEntry::new(
        KernelObject::IpcEndpoint {
            thread_id: endpoint.thread_id,
            slot: endpoint.slot,
            generation: endpoint.generation,
        },
        if key == mnu_abi::domain::BOOT_CONNECTION {
            HandleRights::SEND
        } else {
            HandleRights::SEND.union(HandleRights::TRANSFER)
        },
    );
    let handle = process
        .object_handles_mut()
        .insert(entry)
        .ok_or(Error::ResourceUnavailable)?;
    if let Err(error) = process.launch_context_mut().install(key, handle) {
        process.object_handles_mut().close(handle);
        return Err(error);
    }
    Ok(handle)
}

pub(crate) fn owns(endpoint: IpcEndpoint) -> bool {
    WORKERS.lock().contains_key(&endpoint.thread_id)
}

fn receive(endpoint: IpcEndpoint) -> Option<Box<Message>> {
    let mut boxes = ipc::lock_mailboxes();
    let mailbox = boxes.get_mut(endpoint.slot as usize)?;
    let Some(slot) = mailbox.dequeue_slot() else {
        mailbox.waiter = endpoint.thread_id;
        return None;
    };
    mailbox.take_slot(slot)
}

fn dispatch(channel: &Channel, frame: &mut [u8], generation: u64) -> usize {
    let Some(mut header) = Header::read(frame) else {
        return 0;
    };
    if header.status != 0
        || header.request == 0
        || (header.generation != generation && header.generation != 0)
    {
        return 0;
    }
    if header.generation == 0 {
        if header.operation != 0 || frame.len() != HEADER {
            return 0;
        }
        header.generation = generation;
        header.argument = ipc::ipc_max_msg_size()
            .saturating_sub(HEADER)
            .min(mnu_abi::domain::MAX_PAYLOAD) as u64;
    } else {
        // 引数も相手のプロトコルに属するため本文と同様に貸し出す。
        header.status = match channel.call(header.operation, &mut frame[32..]) {
            Ok(()) => 0,
            Err(Failure::Completed(code) | Failure::Rejected(code)) => code,
            Err(Failure::Unknown) => mnu_abi::cext::OUTCOME_UNKNOWN,
        };
        header.argument = u64::from_le_bytes(frame[32..40].try_into().unwrap_or_default());
    }
    let _ = header.write(frame);
    frame.len()
}

fn reply(mut message: Box<Message>, sender: u64) {
    let Some(record) = ipc::endpoint_record_from_handle(message.from) else {
        ipc::release_message(message);
        return;
    };
    let mut boxes = ipc::lock_mailboxes();
    let mailbox = &mut boxes[record.slot as usize];
    if !ipc::endpoint_record_is_valid(&record) {
        drop(boxes);
        ipc::release_message(message);
        return;
    }
    message.from = sender;
    message.to = record.thread_id;
    message.to_slot = record.slot;
    message.to_generation = record.generation;
    message.is_reply = true;
    message.expects_reply = false;
    message.object_handles = ipc::ObjectHandleAttachments::empty();
    if let Err(rejected) = mailbox.enqueue_message(message) {
        drop(boxes);
        if let Some(message) = rejected {
            ipc::release_message(message);
        }
        return;
    }
    let waiter = mailbox.take_waiter();
    drop(boxes);
    if waiter != 0 {
        task::wake_registered_waiter(task::ThreadId::from_u64(waiter));
    }
}

fn run() -> ! {
    loop {
        let Some(id) = task::current_thread_id() else {
            task::yield_now();
            continue;
        };
        let Some(endpoint) = ipc::endpoint_for_thread(id.as_u64()) else {
            task::yield_now();
            continue;
        };
        let Some(mut message) = receive(endpoint) else {
            if task::sleep_thread_unless_woken(id) {
                task::yield_now();
            }
            continue;
        };
        if message.to_generation != endpoint.generation
            || message.to != endpoint.thread_id
            || !message.expects_reply
            || message.is_reply
            || message.object_handles.delivery_flags != mnu_abi::IPC_DELIVERY_ENDPOINT_HANDLE
            || !message.object_handles.is_empty()
        {
            ipc::release_message(message);
            continue;
        }
        let Some(sender) = ipc::ensure_endpoint_for_thread(endpoint.thread_id) else {
            ipc::release_message(message);
            continue;
        };
        // A terminated sleeping thread does not unwind its stack. Hold a
        // channel reference only during dispatch, never across a wait.
        let channel = WORKERS.lock().get(&id.as_u64()).cloned();
        let Some(channel) = channel else {
            ipc::release_message(message);
            continue;
        };
        message.len = dispatch(
            &channel,
            &mut message.data[..message.len],
            endpoint.generation,
        );
        reply(message, sender);
    }
}

static PLATFORM: spin::Once<Exchange> = spin::Once::new();

pub fn bind_platform(exchange: Exchange) -> Result<(), Error> {
    let mut installed = false;
    PLATFORM.call_once(|| {
        installed = true;
        exchange
    });
    if installed {
        Ok(())
    } else {
        Err(Error::AlreadyExists)
    }
}

pub(crate) fn install_platform(process: &mut task::Process) -> Result<Registration, Error> {
    let key = mnu_abi::domain::BOOT_CONNECTION;
    match (
        PLATFORM.get(),
        Channel::published(mnu_abi::cext::BOOT_TRANSPORT),
    ) {
        (Some(&exchange), None) => install(process, key, exchange),
        (None, Some(channel)) => attach(process, key, channel),
        (None, None) => Err(Error::NotReady),
        _ => Err(Error::AlreadyExists),
    }
}

// Optional endpoints are bound only by the boot platform. The opaque
// device description is supplied by the peer, never by a requesting child.
static DEVICES: SpinLock<[Option<Exchange>; mnu_abi::domain::DEVICE_SLOTS as usize]> =
    SpinLock::new([None; mnu_abi::domain::DEVICE_SLOTS as usize]);

pub fn bind_device(exchange: Exchange) -> Result<(), Error> {
    let mut devices = DEVICES.lock();
    let slot = devices
        .iter_mut()
        .find(|slot| slot.is_none())
        .ok_or(Error::LimitExceeded)?;
    *slot = Some(exchange);
    Ok(())
}

/// No receiver can have observed a launch handle before the initial process
/// starts. Roll back earlier registrations if a later binding fails.
pub(crate) fn install_devices(
    process: &mut task::Process,
    install_boot: impl FnOnce(&mut task::Process) -> Result<Option<Registration>, Error>,
) -> Result<PendingConnections, Error> {
    let devices = *DEVICES.lock();
    let interfaces = super::runtime::device_interfaces(devices.map(|item| item.is_some()))?;
    let mut installed = alloc::vec::Vec::new();
    installed
        .try_reserve_exact(devices.len() + 1)
        .map_err(|_| Error::ResourceUnavailable)?;
    let result = (|| {
        for (slot, exchange) in devices.into_iter().enumerate() {
            let key = mnu_abi::domain::DEVICE_BASE + slot as u64;
            let channel = match (exchange, interfaces[slot]) {
                (Some(exchange), None) => {
                    Channel::open(exchange).map_err(|_| Error::ResourceUnavailable)?
                }
                (None, Some(interface)) => Channel::published(interface).ok_or(Error::NotReady)?,
                (None, None) => continue,
                _ => return Err(Error::AlreadyExists),
            };
            installed.push(attach(process, key, channel)?);
        }
        install_boot(process)
    })();
    match result {
        Ok(boot) => {
            installed.extend(boot);
            Ok(PendingConnections(installed))
        }
        Err(error) => {
            for registration in installed.into_iter().rev() {
                process
                    .launch_context_mut()
                    .remove_handle(registration.handle);
                process.object_handles_mut().close(registration.handle);
                registration.retire();
            }
            Err(error)
        }
    }
}

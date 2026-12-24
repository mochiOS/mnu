//! ユーザーコピーでページャに入る可能性があるため、権限を移さずバイト列だけを取得する。
//! ロック解放後も大域的に一意な同じキュー項目だけを確定する。

use super::{
    allocate_message, endpoint_is_valid, lock_mailboxes, record_ipc_copy, release_message,
    IpcEndpoint, Mailbox, Message, ObjectHandleAttachments, UserReceive, MAILBOX_CAP, MAX_THREADS,
};
use alloc::boxed::Box;
use mnu_abi::status::Error;

impl Mailbox {
    fn snapshot_receive(
        &self,
        endpoint: IpcEndpoint,
        max_copy: usize,
        accept_handles: bool,
        reply: Option<(u64, u64)>,
    ) -> Result<Option<(usize, Box<Message>)>, u64> {
        if self.count > MAILBOX_CAP {
            return Err(Error::BackingFailure.into_raw());
        }
        for offset in 0..self.count {
            let slot = self.queue[(self.head + offset) % MAILBOX_CAP] as usize;
            let message = self
                .slots
                .get(slot)
                .and_then(Option::as_deref)
                .ok_or_else(|| Error::BackingFailure.into_raw())?;
            if message.to != endpoint.thread_id
                || message.to_slot != endpoint.slot
                || message.to_generation != endpoint.generation
            {
                continue;
            }
            if reply.is_some_and(|(sender, call_id)| {
                message.from != sender || message.call_id != call_id || !message.is_reply
            }) {
                continue;
            }
            if !accept_handles && !message.object_handles.is_empty() {
                return Err(Error::LimitExceeded.into_raw());
            }
            if message.message_id == 0 || message.len > message.data.len() {
                return Err(Error::BackingFailure.into_raw());
            }
            let mut snapshot =
                allocate_message().ok_or_else(|| Error::ResourceUnavailable.into_raw())?;
            snapshot.message_id = message.message_id;
            // これらの値はユーザーコピー成功後に限り返信を認可する。
            // 選択した識別情報と一緒に保持し、ここではハンドルを複製しない。
            snapshot.from = message.from;
            snapshot.call_id = message.call_id;
            snapshot.expects_reply = message.expects_reply;
            snapshot.len = message.len.min(max_copy);
            snapshot.data[..snapshot.len].copy_from_slice(&message.data[..snapshot.len]);
            // ユーザーコピー前にハンドル参照の複製や公開は行わない。
            return Ok(Some((slot, snapshot)));
        }
        Ok(None)
    }

    fn commit_receive(&mut self, slot: usize, id: u64) -> Result<Box<Message>, u64> {
        if self.count > MAILBOX_CAP {
            return Err(Error::BackingFailure.into_raw());
        }
        if !self
            .slots
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|message| message.message_id == id)
        {
            return Err(Error::NotFound.into_raw());
        }
        if !(0..self.count)
            .any(|offset| self.queue[(self.head + offset) % MAILBOX_CAP] as usize == slot)
        {
            return Err(Error::BackingFailure.into_raw());
        }
        let count = self.count;
        for _ in 0..count {
            let queued = self
                .dequeue_slot()
                .ok_or_else(|| Error::BackingFailure.into_raw())?;
            if queued != slot {
                self.enqueue_slot(queued)
                    .map_err(|_| Error::BackingFailure.into_raw())?;
            }
        }
        self.take_slot(slot)
            .ok_or_else(|| Error::BackingFailure.into_raw())
    }
}

pub(super) fn copy_message(
    endpoint: IpcEndpoint,
    caller: u64,
    output: u64,
    max_copy: usize,
    accept_handles: bool,
) -> Result<Option<UserReceive>, u64> {
    copy_selected(
        endpoint,
        caller,
        output,
        max_copy,
        accept_handles,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn copy_selected(
    endpoint: IpcEndpoint,
    caller: u64,
    output: u64,
    max_copy: usize,
    accept_handles: bool,
    reply: Option<(u64, u64)>,
    waiter: Option<u64>,
) -> Result<Option<UserReceive>, u64> {
    let slot = endpoint.slot as usize;
    if slot >= MAX_THREADS {
        return Err(Error::BackingFailure.into_raw());
    }
    let prepared = {
        let mut boxes = lock_mailboxes();
        if !endpoint_is_valid(endpoint) {
            return Err(Error::NotFound.into_raw());
        }
        let snapshot = boxes[slot].snapshot_receive(endpoint, max_copy, accept_handles, reply)?;
        // 送信側から見てキュー確認と待機登録は不可分。
        // 後続のユーザーコピー中はこのロックを保持しない。
        if let (None, Some(waiter)) = (&snapshot, waiter) {
            boxes[slot].waiter = waiter;
        }
        snapshot
    };
    let Some((message_slot, snapshot)) = prepared else {
        return Ok(None);
    };
    if let Err(error) = crate::syscall::copy_to_user_native(output, &snapshot.data[..snapshot.len])
    {
        release_message(snapshot);
        return Err(error.into_raw());
    }
    let committed = commit_snapshot(endpoint, caller, message_slot, &snapshot, reply.is_none());
    let copy_len = snapshot.len;
    release_message(snapshot);
    let mut message = committed?;
    record_ipc_copy(copy_len);
    let received = UserReceive {
        from: message.from,
        copy_len,
        expects_reply: reply.is_none() && message.expects_reply,
        object_handles: core::mem::replace(
            &mut message.object_handles,
            ObjectHandleAttachments::empty(),
        ),
    };
    release_message(message);
    Ok(Some(received))
}

fn commit_snapshot(
    endpoint: IpcEndpoint,
    caller: u64,
    message_slot: usize,
    snapshot: &Message,
    allow_reply: bool,
) -> Result<Box<Message>, u64> {
    let mut boxes = lock_mailboxes();
    if !endpoint_is_valid(endpoint) {
        return Err(Error::NotFound.into_raw());
    }

    // メッセージの消費前に返信権限を予約する。失敗時はキューに残し、
    // 追加した返信先だけを取り消す。
    let added = if allow_reply && snapshot.expects_reply {
        let (caller_slot, generation) = crate::task::ipc_slot_index_and_generation_by_u64(caller)
            .filter(|(slot, _)| *slot < MAX_THREADS)
            .ok_or_else(|| Error::NotReady.into_raw())?;
        boxes[caller_slot]
            .add_reply_target(snapshot.from, snapshot.call_id, (caller, generation))?
            .map(|target| (caller_slot, target))
    } else {
        None
    };

    let result = boxes[endpoint.slot as usize].commit_receive(message_slot, snapshot.message_id);
    if let (Err(_), Some((slot, target))) = (&result, added) {
        boxes[slot].remove_reply_target(target);
    }
    result
}

fn clear_waiter(endpoint: IpcEndpoint, caller: u64) {
    let mut boxes = lock_mailboxes();
    if endpoint_is_valid(endpoint) && boxes[endpoint.slot as usize].waiter == caller {
        boxes[endpoint.slot as usize].waiter = 0;
    }
}

/// 非ブロッキング受信と同じキューで待つ。
/// 同期 RPC の宛先の寿命は呼び出し元が監視する。
pub(super) fn wait_message(
    endpoint: IpcEndpoint,
    caller: u64,
    output: u64,
    max_copy: usize,
    accept_handles: bool,
    reply: Option<(u64, u64, IpcEndpoint)>,
) -> Result<UserReceive, u64> {
    if endpoint.slot as usize >= MAX_THREADS {
        return Err(Error::BackingFailure.into_raw());
    }
    let receive = || {
        copy_selected(
            endpoint,
            caller,
            output,
            max_copy,
            accept_handles,
            reply.map(|(sender, call_id, _)| (sender, call_id)),
            Some(caller),
        )
    };
    loop {
        // 待機者を公開してから休眠前に再確認する。以降の送信による起床は
        // sleep_thread_unless_woken の仕組みで記録される。
        let result = match receive() {
            Ok(None) => receive(),
            other => other,
        };
        if let Some(receive) = result.transpose() {
            clear_waiter(endpoint, caller);
            return receive;
        }
        if reply.is_some_and(|(_, _, destination)| !endpoint_is_valid(destination)) {
            clear_waiter(endpoint, caller);
            return Err(Error::NotFound.into_raw());
        }
        if crate::task::sleep_thread_unless_woken(crate::task::ThreadId::from_u64(caller)) {
            crate::task::yield_now();
        }
        clear_waiter(endpoint, caller);
    }
}

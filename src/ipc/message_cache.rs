//! IPC メッセージの再利用と、返却時の権限・データの消去。

use super::{Message, ObjectHandleAttachments, MESSAGE_CACHE_CAP};
use crate::interrupt::spinlock::SpinLock;
use alloc::alloc::{alloc, Layout};
use alloc::boxed::Box;

pub(crate) struct MessageCache {
    pub(crate) slots: [Option<Box<Message>>; MESSAGE_CACHE_CAP],
    pub(crate) count: usize,
}

impl MessageCache {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { None }; MESSAGE_CACHE_CAP],
            count: 0,
        }
    }

    pub(crate) fn take(&mut self) -> Option<Box<Message>> {
        if self.count == 0 {
            return None;
        }

        self.count -= 1;
        let message = self.slots[self.count].take();

        if message.is_none() {
            self.quarantine("ipc message cache count points to an empty slot");
        }

        message
    }

    pub(crate) fn put(&mut self, message: Box<Message>) -> Result<(), Box<Message>> {
        if self.count >= MESSAGE_CACHE_CAP {
            return Err(message);
        }
        if self.slots[self.count].is_some() {
            self.quarantine("ipc message cache points to an occupied slot");
            return Err(message);
        }

        self.slots[self.count] = Some(message);
        self.count += 1;
        Ok(())
    }

    pub(crate) fn quarantine(&mut self, reason: &'static str) {
        crate::audit::log(crate::audit::AuditEventKind::Quarantine, reason);
        for message in self.slots.iter_mut().filter_map(Option::take) {
            drop(wipe_message(message));
        }
        self.count = 0;
    }
}

pub(crate) fn wipe_message(mut message: Box<Message>) -> Box<Message> {
    // 揮発書き込みでは元の値が破棄されないため、先に添付された権限を解放する。
    drop(core::mem::replace(
        &mut message.object_handles,
        ObjectHandleAttachments::empty(),
    ));

    // 再利用する領域に本文が残らないよう、消去の書き込みを保証する。
    unsafe {
        core::ptr::write_volatile(message.as_mut(), Message::empty());
    }
    message
}

pub(crate) fn release_message(message: Box<Message>) {
    let message = wipe_message(message);
    if let Err(message) = MESSAGE_CACHE.lock().put(message) {
        drop(message);
    }
}

pub(crate) fn allocate_message() -> Option<Box<Message>> {
    if let Some(message) = MESSAGE_CACHE.lock().take() {
        return Some(message);
    }

    let layout = Layout::new::<Message>();
    // 初期化の前に割り当ての成否を確認する。
    let pointer = unsafe { alloc(layout) }.cast::<Message>();
    if pointer.is_null() {
        return None;
    }

    // ポインターは非ヌルで、Box と同じアロケーターと Message のレイアウトで確保済み。
    let message = unsafe {
        pointer.write(Message::empty());
        Box::from_raw(pointer)
    };
    crate::performance::increment(crate::performance::CounterMetric::IpcSendAllocations, 1);
    Some(message)
}

pub(crate) static MESSAGE_CACHE: SpinLock<MessageCache> = SpinLock::new(MessageCache::new());

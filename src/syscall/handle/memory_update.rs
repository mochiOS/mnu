//! プロバイダのエンドポイントに属するメモリ名前空間の更新所有権。
//! 認可にはエンドポイントの RECEIVE 権限だけを用い、識別子の内容は解釈しない。
use crate::interrupt::spinlock::SpinLock;
use crate::mem::{
    extent_transaction::ExtentTransaction,
    vm_object::{ObjectKey, ProviderAdmission},
};
use crate::syscall::SUCCESS;
use crate::task::{HandleRights, KernelObject, ObjectHandleEntry};
use alloc::sync::{Arc, Weak};
use mnu_abi::status::Error;

fn provider_key(endpoint: u64, identity: u64) -> Result<ObjectKey, Error> {
    if identity == 0 {
        return Err(Error::InvalidArgument);
    }
    // 呼び出し元の表で RECEIVE と有効なスレッド・スロット・世代の完全一致を確認する。
    // クライアントの FileHandle の CONTROL では所有者権限を得られない。
    let (endpoint_thread_id, endpoint_slot, endpoint_generation) =
        crate::syscall::ipc::resolve_provider_endpoint_native(endpoint)?;
    Ok(ObjectKey::Provider {
        endpoint_thread_id,
        endpoint_slot,
        endpoint_generation,
        identity,
    })
}

pub fn create_admission(endpoint: u64, identity: u64) -> u64 {
    let result = (|| {
        let process_id = crate::syscall::security::current_process_id().ok_or(Error::NotReady)?;
        let admission = Arc::try_new(ProviderAdmission::new(provider_key(endpoint, identity)?)?)
            .map_err(|_| Error::ResourceUnavailable)?;
        crate::task::with_process_mut(process_id, |process| {
            process
                .object_handles_mut()
                .insert(ObjectHandleEntry::new(
                    KernelObject::MemoryAdmission(admission),
                    HandleRights::WAIT.union(HandleRights::TRANSFER),
                ))
                .map(|handle| handle.raw() as u64)
                .ok_or(Error::ResourceUnavailable)
        })
        .ok_or(Error::NotReady)?
    })();
    result.unwrap_or_else(Error::into_raw)
}

pub fn create(endpoint: u64, identity: u64, old_length: u64, length: u64, admission: u64) -> u64 {
    let process_id = match crate::syscall::security::current_process_id() {
        Some(id) => id,
        None => return Error::NotReady.into_raw(),
    };
    let key = match provider_key(endpoint, identity) {
        Ok(key) => key,
        Err(error) => return error.into_raw(),
    };
    let prepared = if admission == 0 {
        ExtentTransaction::prepare_provider(key, old_length, length)
    } else {
        (|| {
            let KernelObject::MemoryAdmission(admission) =
                super::object_native(admission, HandleRights::WAIT).map_err(Error::into_raw)?
            else {
                return Err(Error::InvalidArgument.into_raw());
            };
            // 要求を消費して意図ロックを解放してから VM・プロセスの排他に入る。
            // 取得したガードが認証済みの裏付けキーを保持する。
            let guard = admission
                .acquire(key)
                .map_err(mnu_abi::status::Error::into_raw)?;
            ExtentTransaction::prepare_admitted(guard, old_length, length)
        })()
    };
    let update = match prepared {
        Ok(update) => update,
        Err(error) => return error,
    };
    let update = match Arc::try_new(SpinLock::new(update)) {
        Ok(update) => update,
        Err(_) => return Error::ResourceUnavailable.into_raw(),
    };
    // 挿入失敗時は準備済み所有者を予約済みの後処理キューに移す。
    // この表のロック中に VM の排他を取り直す必要はない。
    crate::task::with_process_mut(process_id, |process| {
        process
            .object_handles_mut()
            .insert(ObjectHandleEntry::new(
                KernelObject::MemoryUpdate(update),
                HandleRights::CONTROL,
            ))
            .map(|handle| handle.raw() as u64)
            .unwrap_or(Error::ResourceUnavailable.into_raw())
    })
    .unwrap_or(Error::NotReady.into_raw())
}

pub(super) fn admission_endpoint(
    admission: &ProviderAdmission,
) -> crate::ipc::IpcEndpoint {
    let (thread_id, slot, generation) = admission.endpoint_parts();
    crate::ipc::IpcEndpoint {
        thread_id,
        slot,
        generation,
    }
}

pub(super) struct AdmissionWaiter {
    // 休眠するカーネルフレームにキュー位置を所有させない。
    // フレームが再開せずデストラクタが走らない場合も、最後のハンドルの
    // クローズやプロセス破棄で取り消せるようにする。
    admission: Weak<ProviderAdmission>,
    waiter: crate::task::ThreadId,
}

impl AdmissionWaiter {
    pub(super) fn register(
        admission: Arc<ProviderAdmission>,
        waiter: crate::task::ThreadId,
    ) -> Result<Self, u64> {
        admission
            .register_waiter(waiter.as_u64(), crate::task::ThreadQueue::MAX_THREADS)
            .map_err(mnu_abi::status::Error::into_raw)?;
        Ok(Self {
            admission: Arc::downgrade(&admission),
            waiter,
        })
    }
}

impl Drop for AdmissionWaiter {
    fn drop(&mut self) {
        if let Some(admission) = self.admission.upgrade() {
            admission.remove_waiter(self.waiter.as_u64());
        }
    }
}

pub(super) fn control(
    update: &SpinLock<ExtentTransaction>,
    code: u64,
    input: u64,
    input_length: u64,
    output: u64,
    output_length: u64,
) -> u64 {
    use mnu_abi::memory_update as operation;
    if input != 0 || input_length != 0 || output != 0 || output_length != 0 {
        return Error::InvalidArgument.into_raw();
    }
    if !matches!(
        code,
        operation::BEGIN | operation::UNCHANGED | operation::PUBLISH
    ) {
        return Error::InvalidArgument.into_raw();
    }
    // 先行操作が VM の排他を取得中に、割り込み禁止のままスピンしない。
    // どちらのロック下でも IPC は行わない。
    let Some(mut update) = update.try_lock() else {
        return Error::NotReady.into_raw();
    };
    match code {
        operation::BEGIN => update.begin_external(),
        operation::UNCHANGED => update.confirm_unchanged(),
        operation::PUBLISH => update.request_external_publication(),
        _ => Err(Error::InvalidArgument.into_raw()),
    }
    .err()
    .unwrap_or(SUCCESS)
}

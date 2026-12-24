//! 既存の観測ハンドルを通じて確定済みイメージのメタデータを読み取る。
use alloc::sync::Arc;
use mnu_abi::status::Error;

use super::{object_native, HandleRights, KernelObject};

pub fn read(raw: u64, output: u64, length: u64) -> u64 {
    if length != core::mem::size_of::<mnu_abi::ProcessImageInfo>() as u64 {
        return Error::InvalidArgument.into_raw();
    }
    copy_image_info(raw, output)
        .map(|_| mnu_abi::SUCCESS)
        .unwrap_or_else(Error::into_raw)
}

fn copy_image_info(raw: u64, output: u64) -> Result<(), Error> {
    let object = if raw == 0 {
        let caller = crate::syscall::security::current_process_id().ok_or(Error::NotReady)?;
        crate::task::with_process(caller, |process| process.process_object())
            .ok_or(Error::NotReady)?
    } else {
        let KernelObject::Process(object) = object_native(raw, HandleRights::WAIT)? else {
            return Err(Error::InvalidArgument);
        };
        object
    };
    // イメージ確定時もプロセス表ロック下でダイジェストとリビジョンを公開する。
    // 新しいダイジェストと古いリビジョンの混在を防ぐ。
    let info = crate::task::with_process(object.id(), |process| {
        if !Arc::ptr_eq(&object, &process.process_object()) || !object.accepts_threads() {
            return Err(Error::NotFound);
        }
        let (digest_kind, digest) = match process.image_digest() {
            Some(digest) => (mnu_abi::PROCESS_IMAGE_DIGEST_SHA256, digest),
            None => (mnu_abi::PROCESS_IMAGE_DIGEST_NONE, [0; 32]),
        };
        Ok(mnu_abi::ProcessImageInfo {
            process_id: object.id().as_u64(),
            image_revision: object.image_revision(),
            digest_kind,
            reserved: 0,
            digest,
        })
    })
    .ok_or(Error::NotFound)??;
    let bytes = info.encode();
    crate::syscall::copy_to_user_native(output, &bytes)
}

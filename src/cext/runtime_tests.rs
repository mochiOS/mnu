//! ホストで同じレジストリとABIを使い、ロード後の状態遷移を確認する。
use super::*;
use core::sync::atomic::AtomicUsize;

fn start(ops: Extension, provides: &[u64], requires: &[u64]) -> Result<Instance, Status> {
    start_image(ops, provides, requires, None, || {})
}

static QUIESCES: AtomicUsize = AtomicUsize::new(0);
unsafe extern "C" fn provide(id: u64, host: *const Host, _: *const Grant, _: u32) -> i32 {
    (unsafe { &*host }.publish)(id, 1, 77)
}

unsafe extern "C" fn consume(id: u64, host: *const Host, grants: *const Grant, count: u32) -> i32 {
    if count != 1 || unsafe { (*grants).interface != 1 || (*grants).handle != 77 } {
        return INVALID;
    }
    (unsafe { &*host }.publish)(id, 2, 88)
}

unsafe extern "C" fn submit_request(id: u64, request: *const Request) -> i32 {
    let request = unsafe { &*request };
    match request.operation {
        1 => complete(id, id, request.id, 0, request.length),
        2 => 0,
        4 => {
            if stop(id) != BUSY {
                return INVALID;
            }
            complete(id, id, request.id, 0, request.length)
        }
        3 => {
            let status = complete(id, id, request.id, 0, request.length);
            if status == 0 && take_result(id, request.id).is_none() {
                return 0;
            }
            INVALID
        }
        _ => INVALID,
    }
}

extern "C" fn cancel_request(id: u64, key: u64) -> i32 {
    complete(id, id, key, -1, 0)
}

extern "C" fn drain(_: u64) -> i32 {
    QUIESCES.fetch_add(1, Ordering::Relaxed);
    0
}

extern "C" fn finish(_: u64) -> i32 {
    0
}

const PROVIDER: Extension = Extension {
    abi: ABI,
    size: Extension::SIZE,
    reserved: 0,
    start: provide,
    submit: submit_request,
    cancel: cancel_request,
    quiesce: drain,
    stop: finish,
};

fn request(generation: u64, id: u64, operation: u32) -> Request {
    Request {
        id,
        generation,
        operation,
        buffer: 0,
        offset: 0,
        length: 3,
    }
}

#[test]
fn dependencies_requests_and_restart() {
    let consumer = Extension {
        start: consume,
        ..PROVIDER
    };
    assert_eq!(start(consumer, &[2], &[1]), Err(INVALID));
    assert_eq!(
        start(Extension { abi: 4, ..PROVIDER }, &[1], &[]),
        Err(INVALID)
    );
    let a = start(PROVIDER, &[1], &[]).unwrap();
    assert_eq!(start(PROVIDER, &[1], &[]), Err(INVALID));
    let b = start(consumer, &[2], &[1]).unwrap();
    assert_eq!(stop(a), BUSY);
    assert_eq!(submit(b, &request(a, 1, 1)), Err(INVALID));
    assert_eq!(submit(b, &request(b, 1, 1)), Ok(()));
    assert_eq!(take_result(b, 1), Some((0, 3)));
    assert_eq!(take_result(b, 1), None);
    assert_eq!(submit(b, &request(b, 1, 1)), Err(INVALID));
    assert_eq!(submit(b, &request(b, 2, 0)), Err(INVALID));
    assert_eq!(submit(b, &request(b, 3, 2)), Ok(()));
    assert_eq!(complete(b, a, 3, 0, 0), INVALID);
    assert_eq!(complete(b, b, 3, 0, 4), INVALID);
    assert_eq!(stop(b), BUSY);
    assert_eq!(submit(b, &request(b, 4, 1)), Err(BUSY));
    assert_eq!(cancel(b, 3), 0);
    assert_eq!(complete(b, b, 3, 0, 2), INVALID);
    assert_eq!(stop(b), BUSY);
    assert_eq!(take_result(b, 3), Some((-1, 0)));
    assert_eq!(stop(b), 0);
    assert_eq!(stop(a), 0);
    assert_eq!(QUIESCES.load(Ordering::Relaxed), 2);
    let next = start(PROVIDER, &[1], &[]).unwrap();
    assert_ne!(a, next);
    assert_eq!(complete(a, a, 3, 0, 2), INVALID);
    for i in 1..=LIMIT as u64 {
        submit(next, &request(next, i, 2)).unwrap();
    }
    assert_eq!(submit(next, &request(next, 100, 1)), Err(BUSY));
    for i in 1..=LIMIT as u64 {
        assert_eq!(cancel(next, i), 0);
        assert_eq!(take_result(next, i), Some((-1, 0)));
    }
    assert_eq!(stop(next), 0);
}

#[test]
fn rollback_before_publication_and_retry() {
    static STOPS: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn partial(id: u64, host: *const Host, _: *const Grant, _: u32) -> i32 {
        (unsafe { &*host }.publish)(id, 31, 1)
    }
    unsafe extern "C" fn fail(id: u64, host: *const Host, grants: *const Grant, count: u32) -> i32 {
        unsafe { partial(id, host, grants, count) };
        -5
    }
    extern "C" fn rollback(_: Instance) -> Status {
        STOPS.fetch_add(1, Ordering::Relaxed);
        0
    }
    let ops = Extension {
        start: partial,
        stop: rollback,
        quiesce: finish,
        ..PROVIDER
    };
    assert_eq!(
        start_image(ops, &[31, 32], &[], None, || panic!(
            "rolled back image retained"
        )),
        Err(INVALID)
    );
    assert_eq!(start(Extension { start: fail, ..ops }, &[31], &[]), Err(-5));
    assert_eq!(STOPS.load(Ordering::Relaxed), 2);
    let id = start(ops, &[31], &[]).unwrap();
    assert_eq!(submit(id, &request(id, 1, 3)), Ok(()));
    assert_eq!(take_result(id, 1), Some((0, 3)));
    assert_eq!(stop(id), 0);
    assert_eq!(STOPS.load(Ordering::Relaxed), 3);
}

#[test]
fn stop_during_submit_closes_admission_and_notifications_expire_with_request() {
    unsafe extern "C" fn begin(_: Instance, _: *const Host, _: *const Grant, _: u32) -> Status {
        0
    }
    let id = start_private(Extension {
        start: begin,
        quiesce: finish,
        ..PROVIDER
    })
    .unwrap();
    assert_eq!(submit(id, &request(id, 1, 2)), Ok(()));
    assert_eq!(submit(id, &request(id, 2, 2)), Ok(()));
    assert_eq!(notify(id, 2), 0);
    assert!(!take_notification(id, 1));
    assert!(take_notification(id, 2));
    assert!(!take_notification(id, 2));
    assert_eq!(notify(id, 1), 0);
    assert_eq!(complete(id, id, 1, 0, 3), 0);
    assert_eq!(take_result(id, 1), Some((0, 3)));
    assert!(!take_notification(id, 1));
    assert_eq!(notify(id, 1), INVALID);
    assert_eq!(submit(id, &request(id, 3, 4)), Ok(()));
    assert_eq!(submit(id, &request(id, 4, 2)), Err(BUSY));
    assert_eq!(take_result(id, 3), Some((0, 3)));
    assert_eq!(stop(id), BUSY);
    assert_eq!(cancel(id, 2), 0);
    assert_eq!(take_result(id, 2), Some((-1, 0)));
    assert_eq!(stop(id), 0);
}

#[test]
fn a_boot_instance_cannot_share_its_frame_between_workers() {
    let [a, b, ..] = mnu_abi::cext::DEVICE_TRANSPORTS;
    for interfaces in [[BOOT_TRANSPORT, a], [a, b]] {
        let result = start_image(PROVIDER, &interfaces, &[], None, || {
            panic!("retained invalid image")
        });
        assert_eq!(result, Err(INVALID));
    }
}

#[test]
fn automatic_devices_respect_platform_and_fixed_slots() {
    let fixed = mnu_abi::cext::DEVICE_TRANSPORTS[1];
    unsafe extern "C" fn numbered(
        id: Instance,
        host: *const Host,
        _: *const Grant,
        _: u32,
    ) -> Status {
        (unsafe { &*host }.publish)(id, mnu_abi::cext::DEVICE_TRANSPORTS[1], id)
    }
    unsafe extern "C" fn auto(id: Instance, host: *const Host, _: *const Grant, _: u32) -> Status {
        (unsafe { &*host }.publish)(id, 901, id)
    }

    let ops = Extension {
        start: auto,
        quiesce: finish,
        ..PROVIDER
    };
    let named = start_image(ops, &[901], &[], Some(901), || {}).unwrap();
    let manual = start(
        Extension {
            start: numbered,
            ..ops
        },
        &[fixed],
        &[],
    )
    .unwrap();
    let mut reserved = [false; SLOTS];
    reserved[0] = true;
    reserved[2..5].fill(true);
    let slots = device_interfaces(reserved).unwrap();
    assert_eq!(slots[0], None);
    assert_eq!(slots[1], Some(fixed));
    assert_eq!(slots[5], Some(901));
    reserved[1] = true;
    assert_eq!(device_interfaces(reserved), Err(Error::AlreadyExists));
    assert_eq!(stop(manual), 0);
    assert_eq!(device_interfaces([true; SLOTS]), Err(Error::LimitExceeded));
    assert_eq!(stop(named), 0);
    assert!(device_interfaces([false; SLOTS])
        .unwrap()
        .iter()
        .all(Option::is_none));
}

#[test]
fn a_named_channel_cannot_alias_a_numbered_or_boot_channel() {
    for channel in [BOOT_TRANSPORT, mnu_abi::cext::DEVICE_TRANSPORTS[4]] {
        assert_eq!(
            start_image(PROVIDER, &[channel], &[], Some(channel), || {}),
            Err(INVALID)
        );
    }
    assert_eq!(
        start_image(PROVIDER, &[1, 2], &[], Some(1), || {}),
        Err(INVALID)
    );
}

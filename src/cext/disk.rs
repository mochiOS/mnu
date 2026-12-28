use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU16, Ordering};

use crate::interrupt::spinlock::SpinLock;

#[repr(C)]
pub struct McxDiskOps {
    pub probe: extern "C" fn() -> i32,
    pub read_sector: extern "C" fn(disk_id: u32, lba: u64, buf: *mut u8, buf_len: usize) -> i32,
    pub write_sector: extern "C" fn(disk_id: u32, lba: u64, buf: *const u8, buf_len: usize) -> i32,
    pub flush: extern "C" fn(disk_id: u32) -> i32,
}

// Provider initialization is the only publication window. Do not expose
// partial records, or keep records from a failed provider.
struct Observations {
    collecting: bool,
    records: alloc::vec::Vec<[u64; 4]>,
}
static AUXILIARY: spin::Mutex<Observations> = spin::Mutex::new(Observations {
    collecting: false,
    records: alloc::vec::Vec::new(),
});

pub(super) fn begin_observation() {
    let mut state = AUXILIARY.lock();
    state.records.clear();
    state.collecting = true;
}

pub(super) fn finish_observation(success: bool) {
    let mut state = AUXILIARY.lock();
    state.collecting = false;
    if !success {
        state.records.clear();
    }
}

pub(super) extern "C" fn observe_disk(bytes: u64, sector: u32, read_only: u32) -> i32 {
    let mut state = AUXILIARY.lock();
    if !state.collecting || bytes == 0 || sector < 512 || !sector.is_power_of_two()
        || bytes % u64::from(sector) != 0 || read_only > 1
        || state.records.len() >= 16 || state.records.try_reserve(1).is_err()
    {
        return -1;
    }
    state.records.push([bytes, u64::from(sector), u64::from(read_only), 0]);
    0
}

pub(crate) fn observation(index: usize) -> Option<[u64; 4]> {
    let state = AUXILIARY.lock();
    if state.collecting || !is_loaded() {
        return None;
    }
    state.records.get(index).copied()
}

static LOADED: AtomicBool = AtomicBool::new(false);
static VERSION: AtomicU16 = AtomicU16::new(0);
static OPS: AtomicPtr<McxDiskOps> = AtomicPtr::new(core::ptr::null_mut());
static DISK_IO_LOCK: SpinLock<()> = SpinLock::new(());

extern "C" fn serialized_probe() -> i32 {
    let ops = ops_ptr();
    if ops.is_null() {
        return -38;
    }
    let _guard = DISK_IO_LOCK.lock();
    unsafe { ((*ops).probe)() }
}

extern "C" fn serialized_read_sector(disk_id: u32, lba: u64, buf: *mut u8, buf_len: usize) -> i32 {
    let ops = ops_ptr();
    if ops.is_null() {
        return -38;
    }
    let _guard = DISK_IO_LOCK.lock();
    unsafe { ((*ops).read_sector)(disk_id, lba, buf, buf_len) }
}

extern "C" fn serialized_write_sector(
    disk_id: u32,
    lba: u64,
    buf: *const u8,
    buf_len: usize,
) -> i32 {
    let ops = ops_ptr();
    if ops.is_null() {
        return -38;
    }
    let _guard = DISK_IO_LOCK.lock();
    unsafe { ((*ops).write_sector)(disk_id, lba, buf, buf_len) }
}

extern "C" fn serialized_flush(disk_id: u32) -> i32 {
    let ops = ops_ptr();
    if ops.is_null() {
        return -38;
    }
    let _guard = DISK_IO_LOCK.lock();
    unsafe { ((*ops).flush)(disk_id) }
}

pub fn activate_bundle(version: u16, ops: *const McxDiskOps) -> bool {
    if ops.is_null() {
        return false;
    }
    VERSION.store(version, Ordering::Release);
    OPS.store(ops.cast_mut(), Ordering::Release);
    LOADED.store(true, Ordering::Release);
    true
}

pub fn ops_ptr() -> *const McxDiskOps {
    OPS.load(Ordering::Acquire)
}

pub fn is_loaded() -> bool {
    LOADED.load(Ordering::Acquire) && !ops_ptr().is_null()
}

#[allow(dead_code)]
pub fn version() -> u16 {
    VERSION.load(Ordering::Acquire)
}

#[allow(dead_code)]
pub fn probe() -> i32 {
    serialized_probe()
}

#[allow(dead_code)]
pub fn read_sector(disk_id: u32, lba: u64, buf: &mut [u8]) -> i32 {
    serialized_read_sector(disk_id, lba, buf.as_mut_ptr(), buf.len())
}

#[allow(dead_code)]
pub fn write_sector(disk_id: u32, lba: u64, buf: &[u8]) -> i32 {
    serialized_write_sector(disk_id, lba, buf.as_ptr(), buf.len())
}

#[allow(dead_code)]
pub fn flush(disk_id: u32) -> i32 {
    serialized_flush(disk_id)
}

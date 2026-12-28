extern crate alloc;
extern crate self as spin;

// ホスト試験でも本体と同じロック区間を使う。
struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    const fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }
    fn try_lock(&self) -> Option<std::sync::MutexGuard<'_, T>> {
        self.0.try_lock().ok()
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

#[path = "../../../src/cext/runtime.rs"]
mod runtime;

#[path = "../../../src/cext/domain.rs"]
mod domain;

// ページ割当だけをホストの静的なイメージに置き換え、起動順・記述子・
// 必須拡張失敗時の巻き戻しはカーネルと同じ経路で確認する。
#[path = "../../../src/cext/provider.rs"]
mod provider;

use mnu_abi::{boot_extensions, cext::*};
use std::sync::atomic::{AtomicUsize, Ordering};

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { println!($($arg)*) };
}

struct LoadedSegment {
    vaddr: u64,
    memsz: u64,
    writable: bool,
    executable: bool,
}

impl LoadedSegment {
    fn contains(&self, address: u64, length: u64) -> bool {
        address == self.vaddr && length <= self.memsz
    }
}

struct LoadedElf {
    segments: Vec<LoadedSegment>,
}

struct LoadedSymbol {
    address: u64,
    image: LoadedElf,
}

impl LoadedSymbol {
    fn keep_mapped(&mut self) {}
}

static LOADS: AtomicUsize = AtomicUsize::new(0);
static STOPS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn clock(id: Instance, host: *const Host, _: *const Grant, _: u32) -> Status {
    (unsafe { &*host }.publish)(id, 41, 73)
}

unsafe extern "C" fn alarm(
    id: Instance,
    host: *const Host,
    grants: *const Grant,
    n: u32,
) -> Status {
    if n != 1 || unsafe { (*grants).interface != 41 || (*grants).handle != 73 } {
        return -22;
    }
    (unsafe { &*host }.publish)(id, 42, 74)
}

unsafe extern "C" fn submit(_: Instance, _: *const Request) -> Status {
    -22
}
extern "C" fn cancel(_: Instance, _: u64) -> Status {
    -22
}
extern "C" fn idle(_: Instance) -> Status {
    0
}
extern "C" fn stop(_: Instance) -> Status {
    STOPS.fetch_add(1, Ordering::Relaxed);
    0
}

static CLOCK: Extension = Extension {
    abi: ABI,
    size: Extension::SIZE,
    reserved: 0,
    start: clock,
    submit,
    cancel,
    quiesce: idle,
    stop,
};
static ALARM: Extension = Extension {
    start: alarm,
    ..CLOCK
};

unsafe extern "C" fn clock_entry() -> *const Extension {
    &CLOCK
}
unsafe extern "C" fn alarm_entry() -> *const Extension {
    &ALARM
}

fn load_elf_symbol(elf: &[u8], name: &str) -> Option<LoadedSymbol> {
    assert_eq!(name, "mcx_entry_v1");
    LOADS.fetch_add(1, Ordering::Relaxed);
    let (entry, ops): (Entry, _) = match elf.last()? {
        41 => (clock_entry, &CLOCK),
        42 => (alarm_entry, &ALARM),
        _ => return None,
    };
    let address = entry as usize as u64;
    let mut segments = vec![LoadedSegment {
        vaddr: ops as *const Extension as u64,
        memsz: Extension::SIZE.into(),
        writable: true,
        executable: false,
    }];
    for pc in [
        address,
        ops.start as usize as u64,
        ops.submit as usize as u64,
        ops.cancel as usize as u64,
        ops.quiesce as usize as u64,
        ops.stop as usize as u64,
    ] {
        segments.push(LoadedSegment {
            vaddr: pc,
            memsz: 1,
            writable: false,
            executable: true,
        });
    }
    Some(LoadedSymbol {
        address,
        image: LoadedElf { segments },
    })
}

fn boot(entries: &[(u8, Option<u64>, bool)]) -> bool {
    let mut bytes = Vec::from(boot_extensions::MAGIC);
    bytes.extend_from_slice(&boot_extensions::VERSION.to_le_bytes());
    bytes.extend_from_slice(&(boot_extensions::ENTRY_LEN as u32).to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    let mut payload = Vec::new();
    for &(id, dependency, required) in entries {
        let offset = boot_extensions::HEADER_LEN
            + entries.len() * boot_extensions::ENTRY_LEN
            + payload.len();
        let start = payload.len();
        payload.extend_from_slice(&PACKAGE_MAGIC);
        for word in [ABI, 1, 1, 1, dependency.is_some() as u16, 0] {
            payload.extend_from_slice(&word.to_le_bytes());
        }
        payload.extend_from_slice(&8u64.to_le_bytes());
        payload.extend_from_slice(&[0; 8]);
        payload.push(id);
        payload.extend_from_slice(&u64::from(id).to_le_bytes());
        if let Some(dep) = dependency {
            payload.extend_from_slice(&dep.to_le_bytes());
        }
        payload.extend_from_slice(b"\x7fELF\x02\x01\x01");
        payload.push(id);
        bytes.extend_from_slice(&(offset as u64).to_le_bytes());
        bytes.extend_from_slice(&((payload.len() - start) as u64).to_le_bytes());
        bytes.extend_from_slice(&u32::from(ABI).to_le_bytes());
        bytes.extend_from_slice(&u32::from(required).to_le_bytes());
    }
    bytes.extend_from_slice(&payload);
    provider::activate(boot_extensions::decode(&bytes).unwrap())
}

#[test]
fn boot_activates_two_providers_and_rolls_back_required_failure() {
    let first = (41, None, true);
    let second = (42, Some(41), true);
    assert!(!boot(&[second, first]));
    assert_eq!(LOADS.load(Ordering::Relaxed), 0);
    assert!(!boot(&[first, second, (43, None, true)]));
    assert_eq!(STOPS.load(Ordering::Relaxed), 2);
    assert!(boot(&[first, second, (43, None, false)]));
}

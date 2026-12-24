//! CPU ごとのスケジューリング状態。CPU の識別と例外入口の保存領域は
//! アーキテクチャごとに管理し、スレッドの TLS に依存しない。
use core::sync::atomic::{AtomicU64, Ordering};

pub const MAX_CPUS: usize = 64;

#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64/percpu.rs"]
mod selected;
#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/percpu.rs"]
mod selected;
pub use selected::*;

#[repr(C)]
struct PerCpuState {
    kernel_page_table_root: AtomicU64,
    syscall_kernel_rsp: AtomicU64,
    current_thread_id: AtomicU64,
    switching_from_thread_id: AtomicU64,
    current_thread_slot: AtomicU64,
    syscall_user_rsp_tmp: AtomicU64,
}

impl PerCpuState {
    const fn new() -> Self {
        Self {
            kernel_page_table_root: AtomicU64::new(0),
            syscall_kernel_rsp: AtomicU64::new(0),
            current_thread_id: AtomicU64::new(0),
            switching_from_thread_id: AtomicU64::new(0),
            current_thread_slot: AtomicU64::new(u64::MAX),
            syscall_user_rsp_tmp: AtomicU64::new(0),
        }
    }
}

static CPU_STATES: [PerCpuState; MAX_CPUS] = [const { PerCpuState::new() }; MAX_CPUS];

#[inline]
fn state_for_current_cpu() -> &'static PerCpuState {
    &CPU_STATES[current_cpu_id()]
}

pub fn kernel_page_table_root() -> u64 {
    state_for_current_cpu()
        .kernel_page_table_root
        .load(Ordering::SeqCst)
}

#[cfg(target_arch = "x86_64")]
pub fn kernel_cr3() -> u64 {
    kernel_page_table_root()
}

pub fn set_syscall_kernel_rsp(rsp: u64) {
    state_for_current_cpu()
        .syscall_kernel_rsp
        .store(rsp, Ordering::SeqCst);
    // x86 は KPTI の入口専用ページを持つ。ARM の信頼された EL1 スタックは
    // 例外処理と実行再開の仕組みで保持し、ユーザー空間の TLS には依存しない。
    #[cfg(target_arch = "x86_64")]
    selected::set_syscall_entry_stack(rsp);
}

pub fn syscall_kernel_rsp() -> u64 {
    state_for_current_cpu()
        .syscall_kernel_rsp
        .load(Ordering::SeqCst)
}

pub fn current_thread_raw_id() -> u64 {
    state_for_current_cpu()
        .current_thread_id
        .load(Ordering::SeqCst)
}

/// スレッドキューをロックし、切り替え先を公開する前に呼び出す。
/// アセンブリでスタックを切り替えるまで、切り替え元の実行状態は使用中。
pub(crate) fn begin_thread_switch(outgoing: u64) -> *mut u64 {
    let marker = &state_for_current_cpu().switching_from_thread_id;
    marker.store(outgoing, Ordering::SeqCst);
    marker.as_ptr()
}

/// キューのロックで切り替え先の公開とスレッドの削除を直列化する。
/// 現在のスレッド ID が変わった後も、切り替え元の ID がゼロに戻るまでは
/// そのスタックと実行状態を保護する。
pub(crate) fn thread_is_cpu_referenced(thread_id: u64) -> bool {
    thread_id != 0
        && CPU_STATES.iter().any(|state| {
            state.current_thread_id.load(Ordering::SeqCst) == thread_id
                || state.switching_from_thread_id.load(Ordering::SeqCst) == thread_id
        })
}

pub fn set_current_thread_raw_id(id: u64) {
    let current = current_thread_raw_id();
    if current == 2 || current == 3 || id == 2 || id == 3 {
        crate::debug!("[PERCPU] set_current_thread_raw_id {} -> {}", current, id);
    }
    state_for_current_cpu()
        .current_thread_id
        .store(id, Ordering::SeqCst);
}

pub fn current_thread_slot() -> Option<usize> {
    let raw = state_for_current_cpu()
        .current_thread_slot
        .load(Ordering::SeqCst);
    if raw == u64::MAX {
        None
    } else {
        Some(raw as usize)
    }
}

pub fn set_current_thread_slot(slot: Option<usize>) {
    let raw = slot.map(|value| value as u64).unwrap_or(u64::MAX);
    let current = state_for_current_cpu()
        .current_thread_slot
        .load(Ordering::SeqCst);

    if matches!(current, 2 | 3) || matches!(raw, 2 | 3) || raw > 1024 {
        log_slot_change(current, raw);
    }

    state_for_current_cpu()
        .current_thread_slot
        .store(raw, Ordering::SeqCst);
}

fn log_slot_change(current: u64, next: u64) {
    match (current, next) {
        (u64::MAX, u64::MAX) => crate::debug!("[PERCPU] set_current_thread_slot None -> None"),
        (u64::MAX, to) => crate::debug!("[PERCPU] set_current_thread_slot None -> {}", to),
        (from, u64::MAX) => crate::debug!("[PERCPU] set_current_thread_slot {} -> None", from),
        (from, to) => crate::debug!("[PERCPU] set_current_thread_slot {} -> {}", from, to),
    }
}

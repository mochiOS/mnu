//! ネイティブ例外の入口を設定する。スレッドと VM の所有権管理は共通とし、
//! CPU レジスタの遷移はここで選択する。
#[cfg(target_arch = "x86_64")]
#[path = "../arch/x86_64/syscall_entry.rs"]
mod selected;
#[cfg(target_arch = "aarch64")]
#[path = "../arch/aarch64/syscall_entry.rs"]
mod selected;
pub use selected::*;

pub fn current_thread_user_page_table() -> Option<u64> {
    let table = crate::task::current_thread_slot()
        .and_then(|slot| crate::task::with_thread_at_slot(slot, |t| t.process_id()))
        .and_then(|pid| crate::task::with_process(pid, |p| p.page_table()))
        .flatten();
    if table.is_some() {
        return table;
    }

    let tid = crate::task::current_thread_id()?;
    let pid = crate::task::with_thread(tid, |t| t.process_id())?;

    crate::task::with_process(pid, |p| p.page_table()).flatten()
}

pub fn switch_to_current_thread_user_page_table() {
    if let Some(user_pt) = current_thread_user_page_table() {
        crate::mem::paging::switch_page_table(user_pt);
    }
}

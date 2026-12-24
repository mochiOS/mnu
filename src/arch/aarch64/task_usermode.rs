//! EL0 入口でタスクが所有するアドレス空間と例外スタックを選ぶ。
use crate::arch::exception::SyscallUserContext;
use mnu_abi::status::Error;

fn current_user_root() -> Option<u64> {
    let id = crate::task::current_thread_id()?;
    let process = crate::task::with_thread(id, |thread| thread.process_id())?;
    // プロセスの検索や遷移の前にスレッドキューのロックを解放する。
    crate::task::with_process(process, |process| process.page_table())?
        .filter(|root| *root != 0 && root & 4095 == 0)
}

/// x0 と TLS だけを初期化して新規スレッドに入る。
///
/// # 安全条件
/// 現スレッドがこのプロセスとカーネルスタックを保持すること。entry は実行可能領域、user_stack は書き込み可能領域を指すこと。
pub unsafe fn jump_to_usermode(entry: u64, user_stack: u64, argument: u64) -> ! {
    crate::arch::interrupts::disable();
    let Some(tls) = crate::task::current_thread_id()
        .and_then(|id| crate::task::with_thread(id, |thread| thread.fs_base()))
    else {
        crate::task::scheduler::exit_current_process(Error::NotReady.into_raw());
    };
    let mut context = SyscallUserContext::empty();
    context.instruction_pointer = entry;
    context.stack_pointer = user_stack;
    // 呼び出し元が選択したプロセスと両スタックのマッピングを保持している。
    unsafe { resume_usermode(context, argument, tls) }
}

/// 現スレッドの全レジスタを復元して再開する。
///
/// # 安全条件
/// 現プロセスとそのカーネルスタックを保持し、スケジュールを禁止し、ロックをすべて解放してから遷移すること。
/// PC と SP は VM の実行・書き込み権限の検証を通過済みであること。
pub unsafe fn resume_usermode(context: SyscallUserContext, result: u64, tls: u64) -> ! {
    crate::arch::interrupts::disable();
    let Some(root) = current_user_root() else {
        crate::task::scheduler::exit_current_process(Error::NotReady.into_raw());
    };
    let kernel_stack = crate::percpu::syscall_kernel_rsp();
    if !context.valid()
        || tls > 0x0000_7fff_ffff_ffff
        || kernel_stack == 0
        || kernel_stack & 15 != 0
    {
        crate::task::scheduler::exit_current_process(Error::InvalidArgument.into_raw());
    }
    // 現プロセスが TTBR0 のルートを所有する。TTBR1 はカーネルコード、保存レジスタ、例外ベクター、信頼済みスタックを維持する。
    unsafe {
        crate::cpu::reassert_runtime_hardening();
        crate::mem::paging::switch_page_table(root);
        match crate::arch::usermode::resume_user(&context, result, tls, kernel_stack) {
            Ok(never) => match never {},
            Err(_) => {
                crate::task::scheduler::exit_current_process(Error::InvalidArgument.into_raw())
            }
        }
    }
}

//! 呼び出し元の CPU コンテキストのみを扱う。言語固有の TLS 配置やメモリ所有権には関与しない。
use mnu_abi::status::Error;

pub fn set_base(base: u64, reserved: u64) -> u64 {
    if reserved != 0 {
        return Error::InvalidArgument.into_raw();
    }
    // レジスタ値なのでマッピングの参照や権限付与は行わない。
    if base != 0 && !super::is_canonical_user_range(base, 0) {
        return Error::InvalidAddress.into_raw();
    }
    crate::arch::interrupts::without_interrupts(|| {
        let Some(thread) = crate::task::current_thread_id() else {
            return Error::NotReady.into_raw();
        };
        match crate::task::with_thread_mut(thread, |thread| {
            thread.set_fs_base(base);
            // 次のシステムコール復帰を含め、タイマーがスレッドを移動・保存する前に
            // 実レジスタと保存状態を一致させる。
            unsafe { crate::arch::tls::write_user_base(base) };
        }) {
            Some(()) => mnu_abi::SUCCESS,
            None => Error::NotReady.into_raw(),
        }
    })
}

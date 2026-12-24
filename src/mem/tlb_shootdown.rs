//! 全変換の無効化要求を各 CPU に送る。
//! 要求の処理中はプロセス表やアロケーターのロックを取得しない。
use super::tlb_rendezvous::Rendezvous;
use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) const VECTOR: u8 = 49;
static LEDGER: Rendezvous<{ crate::percpu::MAX_CPUS }> = Rendezvous::new();
static ONLINE: AtomicU64 = AtomicU64::new(0);

/// ユーザーモードに入る前に登録した CPU だけを数える。ファームウェアが列挙しても起動できなかった CPU は除く。
pub(crate) fn online_cpu_count() -> u32 {
    ONLINE.load(Ordering::Acquire).count_ones()
}

/// IDT と APIC の初期化後、ユーザーモードに入る前に呼ぶ。新しい CPU に以前の変換は残っていない。
/// ユーザー空間へ移るときに CR3 を設定する。将来 CPU を取り外す場合は事前に未完了の要求を処理する。
pub(crate) fn mark_current_cpu_online() {
    service_pending();
    ONLINE.fetch_or(1u64 << crate::percpu::current_cpu_id(), Ordering::Release);
}

/// 割り込みを禁止した状態で、CPU 間割り込みの処理中またはロック待ちの間に呼ぶ。
pub(crate) fn service_pending() {
    let cpu = crate::percpu::current_cpu_id();
    let _ = LEDGER.service(cpu, || {
        super::paging::flush_all_translations_local();
        Ok::<_, ()>(())
    });
}

/// ページ表の編集後に呼び、成功するまで元のフレームを保持する。
/// 割り込み禁止中にロックを待つ CPU も要求を処理し、ロックと応答の相互待ちを防ぐ。
pub(crate) fn invalidate_all() -> Result<(), ()> {
    crate::arch::interrupts::without_interrupts(|| {
        let targets = ONLINE.load(Ordering::Acquire);
        let publication = LEDGER.publish(targets).map_err(|_| ())?;
        let current = crate::percpu::current_cpu_id();
        service_pending();
        notify_peers(current, targets)?;

        while !publication.complete() {
            service_pending();
            core::hint::spin_loop();
        }
        Ok(())
    })
}

fn notify_peers(current: usize, targets: u64) -> Result<(), ()> {
    for cpu in 0..crate::percpu::MAX_CPUS {
        if cpu != current
            && targets & (1u64 << cpu) != 0
            && !crate::smp::send_fixed_ipi(cpu as u32, VECTOR)
        {
            return Err(());
        }
    }
    Ok(())
}

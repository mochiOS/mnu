//! EL1 変換レジスタ。TTBR1 で特権上位領域を維持しプロセス切り替え時には TTBR0 だけを置換する。VM 方針は別に管理する。
use super::{paging::PhysFrame, PhysAddr, VirtAddr};
use core::arch::asm;

const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;

/// VM のページテーブルロックを取らず、現在の EL1 ステージ 1 変換を調べる。EL2 下ではゲスト物理アドレスを返す。
/// 呼び出し元は使用中のカーネルバッファのマッピングを保持する。
pub(crate) fn current_guest_physical(address: VirtAddr) -> Option<PhysAddr> {
    crate::arch::interrupts::without_interrupts(|| {
        let previous: u64;
        let translated: u64;
        // EL1 自身のマッピングを変換する。IRQ を禁止して PAR_EL1 の一時値を現 CPU に限定し、元の値を復元する。
        unsafe {
            asm!(
                "mrs {previous}, par_el1",
                "at s1e1r, {address}",
                "isb",
                "mrs {translated}, par_el1",
                "msr par_el1, {previous}",
                previous = out(reg) previous,
                translated = out(reg) translated,
                address = in(reg) address.as_u64(),
                options(nostack, preserves_flags),
            );
        }
        let _ = previous;
        if translated & 1 != 0 || translated & 0x000f_0000_0000_0000 != 0 {
            return None;
        }
        Some(PhysAddr::new(
            (translated & ADDRESS_MASK) | (address.as_u64() & 4095),
        ))
    })
}

pub fn active_kernel_root() -> PhysFrame {
    let value: u64;
    unsafe { asm!("mrs {}, ttbr1_el1", out(reg) value, options(nomem, nostack, preserves_flags)) };
    PhysFrame::containing_address(PhysAddr::new(value & ADDRESS_MASK))
}

pub fn active_user_root() -> PhysFrame {
    let value: u64;
    unsafe { asm!("mrs {}, ttbr0_el1", out(reg) value, options(nomem, nostack, preserves_flags)) };
    PhysFrame::containing_address(PhysAddr::new(value & ADDRESS_MASK))
}

pub fn is_root_active(physical: u64) -> bool {
    active_user_root().start_address().as_u64() == physical
        || active_kernel_root().start_address().as_u64() == physical
}

/// # 安全条件
/// EL1 が 4 KiB、48 ビット、TCR.A1 == 0 の構成を使うこと。VM は物理アドレス範囲内に有効な下位ルートを保持し、ローカルな状態変更を排除する。
/// カーネルコード、スタック、ベクターは TTBR1 で維持する。
pub unsafe fn activate_user_root(frame: PhysFrame) {
    // 共通スケジューラは ASID を割り当てないため、ASID 0 を使いグローバル項目を含む旧ローカル状態を破棄する。
    // ASID を明示的に所有する場合は Config::switch_lower_root を使う。
    unsafe {
        asm!("dsb ishst", "msr ttbr0_el1, {}", "isb", in(reg) frame.start_address().as_u64(), options(nostack, preserves_flags));
    }
    flush_all_local();
}

/// # 安全条件
/// 上位領域の実行中コード、スタック、ベクターを適切な権限で維持すること。
/// 他 CPU が古いルートを使い終わるまで VM がそのルートと中間テーブルを保持する。
pub unsafe fn activate_kernel_root(frame: PhysFrame) {
    unsafe {
        asm!("dsb ishst", "msr ttbr1_el1, {}", "isb", in(reg) frame.start_address().as_u64(), options(nostack, preserves_flags));
    }
    flush_all_local();
}

/// グローバル変換を含め、全ローカル ASID でこの仮想アドレスを無効化する。
pub fn flush_page_local(address: VirtAddr) {
    unsafe {
        asm!("dsb ishst", "tlbi vaae1, {}", "dsb ish", "isb",
            in(reg) (address.as_u64() >> 12) & ((1u64 << 44) - 1), options(nostack, preserves_flags));
    }
}

/// ローカルなステージ 1 無効化を完了する。呼び出し元は CPU の実行状態を維持する。
pub fn flush_all_local() {
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        );
    }
}

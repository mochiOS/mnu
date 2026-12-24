//! 無効命令例外の診断。読み取れない箇所があっても残りの情報を記録する。

use crate::error;
use x86_64::structures::idt::InterruptStackFrame;

const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const DUMP_BYTES: usize = 16;
const UNREADABLE_BYTE: u8 = 0xff;

fn read_phys_u8(phys_off: u64, phys_addr: u64) -> Option<u8> {
    let virt = phys_addr.checked_add(phys_off)? as *const u8;
    Some(unsafe { core::ptr::read_volatile(virt) })
}

fn read_phys_u64_le(phys_off: u64, phys_addr: u64) -> Option<u64> {
    let mut bytes = [0u8; 8];
    for (i, b) in bytes.iter_mut().enumerate() {
        let addr = phys_addr.checked_add(i as u64)?;
        *b = read_phys_u8(phys_off, addr)?;
    }
    Some(u64::from_le_bytes(bytes))
}

fn read_page_table_entry(phys_off: u64, table_phys: u64, index: usize) -> Option<u64> {
    let entry_addr = table_phys.checked_add((index as u64).checked_mul(8)?)?;
    read_phys_u64_le(phys_off, entry_addr)
}

fn log_page_table_entry(level: &str, index: usize, entry: u64) {
    error!(
        "{} entry {}: raw={:#018x}, addr={:#x}, P={}, W={}, U={}, PS={}, NX={}",
        level,
        index,
        entry,
        entry & ADDR_MASK,
        (entry & (1 << 0)) != 0,
        (entry & (1 << 1)) != 0,
        (entry & (1 << 2)) != 0,
        (entry & (1 << 7)) != 0,
        (entry & (1 << 63)) != 0
    );
}

fn translate_virt_to_phys(l4_phys: u64, phys_off: u64, virt_addr: u64) -> Option<u64> {
    use crate::arch::memory::VirtAddr;

    let _ = VirtAddr::try_new(virt_addr).ok()?;

    let l4_idx = ((virt_addr >> 39) & 0x1ff) as usize;
    let l3_idx = ((virt_addr >> 30) & 0x1ff) as usize;
    let l2_idx = ((virt_addr >> 21) & 0x1ff) as usize;
    let l1_idx = ((virt_addr >> 12) & 0x1ff) as usize;

    let e4 = read_page_table_entry(phys_off, l4_phys, l4_idx)?;
    if (e4 & 1) == 0 {
        return None;
    }

    let l3_phys = e4 & ADDR_MASK;
    let e3 = read_page_table_entry(phys_off, l3_phys, l3_idx)?;
    if (e3 & 1) == 0 {
        return None;
    }
    if (e3 & (1 << 7)) != 0 {
        let base = e3 & 0x000f_ffff_c000_0000;
        return Some(base | (virt_addr & 0x3fff_ffff));
    }

    let l2_phys = e3 & ADDR_MASK;
    let e2 = read_page_table_entry(phys_off, l2_phys, l2_idx)?;
    if (e2 & 1) == 0 {
        return None;
    }
    if (e2 & (1 << 7)) != 0 {
        let base = e2 & 0x000f_ffff_ffe0_0000;
        return Some(base | (virt_addr & 0x1f_ffff));
    }

    let l1_phys = e2 & ADDR_MASK;
    let e1 = read_page_table_entry(phys_off, l1_phys, l1_idx)?;
    if (e1 & 1) == 0 {
        return None;
    }

    let base = e1 & ADDR_MASK;
    Some(base | (virt_addr & 0xfff))
}

fn read_virtual_u8(l4_phys: u64, phys_off: u64, virt_addr: u64) -> Option<u8> {
    let phys = translate_virt_to_phys(l4_phys, phys_off, virt_addr)?;
    read_phys_u8(phys_off, phys)
}

fn read_virtual_u64_le(l4_phys: u64, phys_off: u64, virt_addr: u64) -> Option<u64> {
    let mut bytes = [0u8; 8];
    for (i, b) in bytes.iter_mut().enumerate() {
        let addr = virt_addr.checked_add(i as u64)?;
        *b = read_virtual_u8(l4_phys, phys_off, addr)?;
    }
    Some(u64::from_le_bytes(bytes))
}

pub(super) fn dump_invalid_opcode_diagnostics(stack_frame: &InterruptStackFrame) {
    use x86_64::registers::control::Cr3;

    const STACK_WORDS: usize = 8;
    const UNREADABLE_WORD: u64 = u64::MAX;

    error!("===== INVALID OPCODE DEBUG DUMP BEGIN =====");
    error!("{:#?}", stack_frame);

    let current_tid = crate::task::current_thread_id();
    error!("Current context: tid={:?}", current_tid);

    let Some(phys_off) = crate::mem::paging::physical_memory_offset() else {
        error!("Cannot dump address-space details: physical_memory_offset unavailable");
        error!("===== INVALID OPCODE DEBUG DUMP END =====");
        return;
    };

    let (cr3_frame, _) = Cr3::read();
    let l4_phys = cr3_frame.start_address().as_u64();
    error!("Active CR3 L4 physical address: {:#x}", l4_phys);

    let rip = stack_frame.instruction_pointer.as_u64();
    let rsp = stack_frame.stack_pointer.as_u64();

    if let Some(pa) = translate_virt_to_phys(l4_phys, phys_off, rip) {
        error!("RIP mapping: virt={:#x} -> phys={:#x}", rip, pa);
    } else {
        error!(
            "RIP mapping: virt={:#x} is not mapped or non-canonical",
            rip
        );
    }

    let inst = read_bytes(l4_phys, phys_off, rip);
    error!(
        "Instruction bytes @ {:#x}: {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x}",
        rip,
        inst[0], inst[1], inst[2], inst[3],
        inst[4], inst[5], inst[6], inst[7],
        inst[8], inst[9], inst[10], inst[11],
        inst[12], inst[13], inst[14], inst[15],
    );

    log_page_walk(l4_phys, phys_off, rip);

    let mut stack_words = [UNREADABLE_WORD; STACK_WORDS];
    for (i, word) in stack_words.iter_mut().enumerate() {
        *word = rsp
            .checked_add((i as u64) * 8)
            .and_then(|addr| read_virtual_u64_le(l4_phys, phys_off, addr))
            .unwrap_or(UNREADABLE_WORD);
    }

    error!(
        "Stack @ RSP {:#x}: {:#018x} {:#018x} {:#018x} {:#018x} {:#018x} {:#018x} {:#018x} {:#018x}",
        rsp,
        stack_words[0], stack_words[1], stack_words[2], stack_words[3],
        stack_words[4], stack_words[5], stack_words[6], stack_words[7],
    );
    for (i, &candidate) in stack_words.iter().enumerate() {
        log_candidate(l4_phys, phys_off, i, candidate);
    }

    error!("===== INVALID OPCODE DEBUG DUMP END =====");
}

fn read_bytes(l4_phys: u64, phys_off: u64, start: u64) -> [u8; DUMP_BYTES] {
    let mut bytes = [UNREADABLE_BYTE; DUMP_BYTES];

    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = start
            .checked_add(i as u64)
            .and_then(|addr| read_virtual_u8(l4_phys, phys_off, addr))
            .unwrap_or(UNREADABLE_BYTE);
    }

    bytes
}

fn log_page_walk(l4_phys: u64, phys_off: u64, rip: u64) {
    let Some(e4) = log_entry(phys_off, l4_phys, "P4", (rip >> 39) as usize & 0x1ff) else {
        return;
    };

    let Some(e3) = log_entry(phys_off, e4 & ADDR_MASK, "P3", (rip >> 30) as usize & 0x1ff) else {
        return;
    };
    if e3 & (1 << 7) != 0 {
        error!("P3 entry indicates 1GiB huge page mapping");
        return;
    }

    let Some(e2) = log_entry(phys_off, e3 & ADDR_MASK, "P2", (rip >> 21) as usize & 0x1ff) else {
        return;
    };
    if e2 & (1 << 7) != 0 {
        error!("P2 entry indicates 2MiB huge page mapping");
        return;
    }

    let index = (rip >> 12) as usize & 0x1ff;
    if let Some(entry) = read_page_table_entry(phys_off, e2 & ADDR_MASK, index) {
        log_page_table_entry("P1", index, entry);
    } else {
        error!("Failed to read P1 entry {}", index);
    }
}

fn log_entry(phys_off: u64, table: u64, level: &str, index: usize) -> Option<u64> {
    let Some(entry) = read_page_table_entry(phys_off, table, index) else {
        error!("Failed to read {} entry {}", level, index);
        return None;
    };

    log_page_table_entry(level, index, entry);
    if entry & 1 == 0 {
        error!("{} entry {} is not present", level, index);
        return None;
    }

    Some(entry)
}

fn log_candidate(l4_phys: u64, phys_off: u64, i: usize, candidate: u64) {
    if !(0x4000_0000u64..0x5000_0000u64).contains(&candidate) {
        return;
    }

    let func_va = candidate.checked_add(0x40);
    if let Some(func_ptr) = func_va.and_then(|addr| read_virtual_u64_le(l4_phys, phys_off, addr)) {
        error!(
            "Possible FILE at stack[{}] {:#x}: funcptr[+0x40] = {:#x}",
            i, candidate, func_ptr
        );
    } else {
        error!(
            "Possible FILE at stack[{}] {:#x}: funcptr[+0x40] unreadable",
            i, candidate
        );
    }

    let bytes = read_bytes(l4_phys, phys_off, candidate);
    error!(
                "Bytes @ {:#x}: {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x}",
                candidate,
                bytes[0], bytes[1], bytes[2], bytes[3],
                bytes[4], bytes[5], bytes[6], bytes[7],
                bytes[8], bytes[9], bytes[10], bytes[11],
                bytes[12], bytes[13], bytes[14], bytes[15],
            );
}

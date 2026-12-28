//! CExt の ELF セクションを調べ、相対再配置と初期化シンボルの検索を行う。

use super::{read_u32, read_u64};

const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const SHF_ALLOC: u64 = 0x2;
const SHT_RELA: u32 = 4;
#[cfg(target_arch = "x86_64")]
const RELATIVE: u32 = 8;
#[cfg(target_arch = "aarch64")]
const RELATIVE: u32 = 1027;

pub(super) fn apply_relocations(
    elf: &[u8],
    eh: &crate::elf::Elf64Ehdr,
    base: u64,
    min_vaddr: u64,
    max_vaddr: u64,
    mapped: impl Fn(u64, u64) -> bool,
) -> Option<()> {
    let shoff = eh.e_shoff as usize;
    let shentsz = eh.e_shentsize as usize;
    let shnum = eh.e_shnum as usize;
    if shoff == 0 || shentsz == 0 || shnum == 0 {
        return Some(());
    }
    if shoff.checked_add(shentsz.checked_mul(shnum)?)? > elf.len() {
        return None;
    }

    for i in 0..shnum {
        let sh_off = shoff + i * shentsz;
        let sh_type = read_u32(elf, sh_off + 4)?;
        let sh_flags = read_u64(elf, sh_off + 8)?;
        if sh_type != SHT_RELA || (sh_flags & SHF_ALLOC) == 0 {
            continue;
        }
        apply_section(elf, sh_off, base, min_vaddr, max_vaddr, &mapped)?;
    }
    Some(())
}

fn apply_section(
    elf: &[u8],
    sh_off: usize,
    base: u64,
    min_vaddr: u64,
    max_vaddr: u64,
    mapped: impl Fn(u64, u64) -> bool,
) -> Option<()> {
    let rela_off = usize::try_from(read_u64(elf, sh_off + 24)?).ok()?;
    let rela_size = usize::try_from(read_u64(elf, sh_off + 32)?).ok()?;
    let rela_entsize = usize::try_from(read_u64(elf, sh_off + 56)?).ok()?;
    if rela_entsize == 0 || rela_entsize < 24 || rela_size % rela_entsize != 0 {
        return None;
    }
    let rela_end = rela_off.checked_add(rela_size)?;
    if rela_end > elf.len() {
        return None;
    }

    let count = rela_size / rela_entsize;
    for r in 0..count {
        let ent = rela_off + r * rela_entsize;
        let r_offset = read_u64(elf, ent)?;
        let r_info = read_u64(elf, ent + 8)?;
        let r_addend = i64::from_le_bytes(elf.get(ent + 16..ent + 24)?.try_into().ok()?);
        let r_type = (r_info & 0xffff_ffff) as u32;
        if r_type != RELATIVE {
            if super::STRICT_RELOCATIONS && r_type != 0 {
                return None;
            }
            continue;
        }

        let reloc_vaddr = r_offset;
        let reloc_end = reloc_vaddr.checked_add(8)?;
        if reloc_vaddr < min_vaddr || reloc_end > max_vaddr {
            return None;
        }
        let address = if base == 0 {
            reloc_vaddr
        } else {
            base.checked_add(reloc_vaddr.checked_sub(min_vaddr)?)?
        };
        // PT_LOAD の隙間は予約範囲内でもマップされていない。
        if !mapped(address, 8) {
            return None;
        }
        let dst = address as *mut u64;
        let bias = if base == 0 {
            0
        } else {
            base as i128 - min_vaddr as i128
        };
        let value_i128 = bias + r_addend as i128;
        if value_i128 < 0 || value_i128 > u64::MAX as i128 {
            return None;
        }
        let value = value_i128 as u64;
        unsafe {
            core::ptr::write_unaligned(dst, value);
        }
    }

    Some(())
}

pub(super) fn find_symbol_runtime_addr(
    elf: &[u8],
    eh: &crate::elf::Elf64Ehdr,
    symbol_name: &str,
    base: u64,
    min_vaddr: u64,
) -> Option<u64> {
    let shoff = eh.e_shoff as usize;
    let shentsz = eh.e_shentsize as usize;
    let shnum = eh.e_shnum as usize;
    if shoff == 0 || shentsz == 0 || shnum == 0 {
        return None;
    }

    for si in 0..shnum {
        let sh_off = shoff + si * shentsz;
        let sh_type = read_u32(elf, sh_off + 4)?;
        if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
            continue;
        }
        let symtab_offset = usize::try_from(read_u64(elf, sh_off + 24)?).ok()?;
        let symtab_size = usize::try_from(read_u64(elf, sh_off + 32)?).ok()?;
        let sh_link = read_u32(elf, sh_off + 40)? as usize;
        let symtab_entsize = usize::try_from(read_u64(elf, sh_off + 56)?).ok()?;
        if symtab_entsize < 24 || symtab_size == 0 {
            continue;
        }
        if sh_link >= shnum {
            continue;
        }
        let link_sh_off = shoff + sh_link * shentsz;
        let strtab_offset = usize::try_from(read_u64(elf, link_sh_off + 24)?).ok()?;
        let strtab_size = usize::try_from(read_u64(elf, link_sh_off + 32)?).ok()?;

        if symtab_offset.checked_add(symtab_size)? > elf.len()
            || strtab_offset.checked_add(strtab_size)? > elf.len()
        {
            return None;
        }
        let Some(value) = search_symbols(
            elf,
            symbol_name,
            symtab_offset,
            symtab_size / symtab_entsize,
            symtab_entsize,
            strtab_offset,
            strtab_size,
        )?
        else {
            continue;
        };
        return if base == 0 {
            Some(value)
        } else {
            base.checked_add(value.checked_sub(min_vaddr)?)
        };
    }
    None
}

/// 読み取り失敗と、この表に該当シンボルがない場合を区別する。
fn search_symbols(
    elf: &[u8],
    symbol_name: &str,
    symtab_offset: usize,
    nsyms: usize,
    symtab_entsize: usize,
    strtab_offset: usize,
    strtab_size: usize,
) -> Option<Option<u64>> {
    for i_sym in 0..nsyms {
        let sym_off = symtab_offset + i_sym * symtab_entsize;
        let st_name = read_u32(elf, sym_off)? as usize;
        let st_value = read_u64(elf, sym_off + 8)?;
        if st_name >= strtab_size {
            continue;
        }
        let name_off = strtab_offset + st_name;
        if name_off >= elf.len() {
            continue;
        }
        let mut end = name_off;
        while end < strtab_offset + strtab_size && elf[end] != 0 {
            end += 1;
        }
        if end == strtab_offset + strtab_size {
            continue;
        }
        let Ok(name_str) = core::str::from_utf8(&elf[name_off..end]) else {
            continue;
        };
        if name_str == symbol_name {
            return Some(Some(st_value));
        }
    }
    Some(None)
}

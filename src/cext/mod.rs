//! CEXT の実行イメージと起動順を管理する。

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

pub mod domain;
pub(crate) mod worker;
pub use worker::{bind_device, bind_platform};
mod provider;
pub mod runtime;
mod sections;

use sections::{apply_relocations, find_symbol_runtime_addr};

const STRICT_RELOCATIONS: bool = true;
static NEXT_MODULE_LOAD_BASE: AtomicU64 = AtomicU64::new(0);

fn load_boot_modules() -> bool {
    let bytes = crate::init::boot_data::boot_module_bytes();
    if bytes.is_empty() {
        return true;
    }
    let Ok(module) = mnu_abi::boot_module::decode(bytes) else {
        return false;
    };
    let Ok(entries) = mnu_abi::boot_extensions::decode(module.native_modules) else {
        return false;
    };
    provider::activate(entries)
}

#[inline]
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[inline]
fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

struct LoadedElf {
    base: u64,
    min_vaddr: u64,
    max_vaddr: u64,
    segments: Vec<LoadedSegment>,
    release_on_drop: bool,
}

struct LoadedSymbol {
    address: u64,
    image: LoadedElf,
}

impl LoadedSymbol {
    fn keep_mapped(&mut self) {
        self.image.keep_mapped();
    }
}

impl LoadedElf {
    fn keep_mapped(&mut self) {
        self.release_on_drop = false;
    }
}

impl Drop for LoadedElf {
    fn drop(&mut self) {
        if !self.release_on_drop {
            return;
        }
        for segment in &self.segments {
            let _ = crate::mem::paging::release_kernel_range(segment.vaddr, segment.memsz);
        }
    }
}

#[derive(Clone, Copy)]
struct LoadedSegment {
    vaddr: u64,
    memsz: u64,
    writable: bool,
    executable: bool,
}

impl LoadedSegment {
    fn contains(&self, address: u64, length: u64) -> bool {
        address
            .checked_sub(self.vaddr)
            .and_then(|offset| offset.checked_add(length))
            .is_some_and(|end| end <= self.memsz)
    }
}

#[inline]
fn align_up_4k(v: u64) -> Option<u64> {
    v.checked_add(0xfff).map(|x| x & !0xfff)
}

fn alloc_module_base(span: u64) -> Option<u64> {
    let module_cfg = crate::config::kernel().cext;
    let size = align_up_4k(span)?;
    let step = size.checked_add(module_cfg.module_load_guard)?;
    if NEXT_MODULE_LOAD_BASE.load(Ordering::Acquire) == 0 {
        NEXT_MODULE_LOAD_BASE.store(module_cfg.module_load_base_start, Ordering::Release);
    }
    let mut cur = NEXT_MODULE_LOAD_BASE.load(Ordering::Relaxed);
    loop {
        let next = cur.checked_add(step)?;
        match NEXT_MODULE_LOAD_BASE.compare_exchange(cur, next, Ordering::AcqRel, Ordering::Relaxed)
        {
            Ok(_) => return Some(cur),
            Err(actual) => cur = actual,
        }
    }
}

fn load_elf_symbol(elf: &[u8], symbol_name: &str) -> Option<LoadedSymbol> {
    let eh = crate::elf::parse_elf_header(elf)?;
    let loaded = load_elf_image(elf, &eh)?;
    let reloc_ok = apply_relocations(
        elf,
        &eh,
        loaded.base,
        loaded.min_vaddr,
        loaded.max_vaddr,
        |address, len| {
            loaded
                .segments
                .iter()
                .any(|segment| segment.contains(address, len))
        },
    );
    let restore_ok = finalize_loaded_elf(&loaded);
    reloc_ok?;
    restore_ok?;
    let address = find_symbol_runtime_addr(elf, &eh, symbol_name, loaded.base, loaded.min_vaddr)?;
    Some(LoadedSymbol {
        address,
        image: loaded,
    })
}

const PT_LOAD: u32 = 1;
const ET_DYN: u16 = 3;
const CEXT_LOAD_VADDR_MIN: u64 = 0x0000_6000_0000_0000;
const CEXT_LOAD_VADDR_MAX: u64 = 0x0000_7FFF_FFFF_FFFF;

fn load_elf_image(elf: &[u8], eh: &crate::elf::Elf64Ehdr) -> Option<LoadedElf> {
    let phoff = eh.e_phoff as usize;
    let phentsize = eh.e_phentsize as usize;
    let phnum = eh.e_phnum as usize;
    if phoff == 0 || phentsize == 0 || phnum == 0 {
        return None;
    }

    let mut min_vaddr = u64::MAX;
    let mut max_vaddr = 0u64;

    for i in 0..phnum {
        let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let ph = crate::elf::parse_phdr(elf, off)?;
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        min_vaddr = min_vaddr.min(ph.p_vaddr);
        max_vaddr = max_vaddr.max(ph.p_vaddr.checked_add(ph.p_memsz)?);
    }
    if min_vaddr == u64::MAX || max_vaddr <= min_vaddr {
        return None;
    }
    let is_dyn = eh.e_type == ET_DYN;
    let base = if is_dyn {
        alloc_module_base(max_vaddr.checked_sub(min_vaddr)?)?
    } else {
        0
    };
    let vaddr_bias = if is_dyn {
        base.checked_sub(min_vaddr)?
    } else {
        0
    };
    let mut loaded = LoadedElf {
        base,
        min_vaddr,
        max_vaddr,
        segments: Vec::new(),
        release_on_drop: true,
    };
    loaded.segments.try_reserve_exact(phnum).ok()?;

    for i in 0..phnum {
        let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let ph = crate::elf::parse_phdr(elf, off)?;
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let writable = (ph.p_flags & 0x2) != 0;
        let executable = (ph.p_flags & 0x1) != 0;
        if writable && executable {
            return None;
        }
        let filesz = usize::try_from(ph.p_filesz).ok()?;
        let memsz = usize::try_from(ph.p_memsz).ok()?;
        if filesz > memsz {
            return None;
        }
        let seg_vaddr = ph.p_vaddr.checked_add(vaddr_bias)?;
        let seg_end = seg_vaddr.checked_add(ph.p_memsz.checked_sub(1)?)?;
        if seg_vaddr < CEXT_LOAD_VADDR_MIN || seg_end > CEXT_LOAD_VADDR_MAX {
            crate::warn!(
                "cext: rejecting PT_LOAD outside cext range [{:#x}, {:#x}] at {:#x}-{:#x}",
                CEXT_LOAD_VADDR_MIN,
                CEXT_LOAD_VADDR_MAX,
                seg_vaddr,
                seg_end
            );
            return None;
        }
        let src_off = usize::try_from(ph.p_offset).ok()?;
        let src_end = src_off.checked_add(filesz)?;
        if src_end > elf.len() {
            return None;
        }
        let src = &elf[src_off..src_end];
        crate::mem::paging::map_and_copy_segment(
            seg_vaddr,
            ph.p_filesz,
            ph.p_memsz,
            src,
            true,
            false,
        )
        .ok()?;
        loaded.segments.push(LoadedSegment {
            vaddr: seg_vaddr,
            memsz: ph.p_memsz,
            writable,
            executable,
        });
    }

    Some(loaded)
}

fn finalize_loaded_elf(loaded: &LoadedElf) -> Option<()> {
    for segment in &loaded.segments {
        crate::mem::paging::protect_current_range(
            segment.vaddr,
            segment.memsz,
            true,
            segment.writable,
            segment.executable,
        )
        .ok()?;
    }
    Some(())
}

#[inline]
pub fn init_runtime_config() {
    let _ = crate::config::kernel().cext;
}

pub fn load_modules() -> crate::Result<()> {
    if !load_boot_modules() {
        crate::warn!("cext: boot extension validation or activation failed");
        return Err(crate::Kernel::InvalidParam);
    }
    Ok(())
}

//! CExt の固定ヘッダー、名前、依存関係、ELF 本体を読み取る。

use super::{MCX_CEXT_ABI, read_u32, read_u64};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const HEADER_SIZE: usize = 32;

struct CextHeader {
    module_version: u16,
    name_len: usize,
    dep_count: usize,
    header_size: usize,
    elf_size: usize,
}

pub(super) struct CextMeta {
    pub(super) name: String,
    _deps: Vec<String>,
    pub(super) module_version: u16,
    pub(super) elf: Vec<u8>,
}

pub(super) fn parse_cext(bytes: &[u8]) -> Option<CextMeta> {
    let header = parse_header(bytes)?;
    if header.header_size > bytes.len() {
        return None;
    }

    let mut cursor = HEADER_SIZE;
    let name_end = cursor.checked_add(header.name_len)?;
    let name = core::str::from_utf8(bytes.get(cursor..name_end)?).ok()?;
    cursor = name_end;

    let mut deps = Vec::with_capacity(header.dep_count);
    for _ in 0..header.dep_count {
        let dep_len = read_u16(bytes, cursor)? as usize;
        cursor = cursor.checked_add(2)?;
        let dep_end = cursor.checked_add(dep_len)?;
        let dep = core::str::from_utf8(bytes.get(cursor..dep_end)?).ok()?;
        deps.push(dep.to_string());
        cursor = dep_end;
    }

    if cursor != header.header_size {
        return None;
    }

    let elf_start = header.header_size;
    let elf_end = elf_start.checked_add(header.elf_size)?;
    if elf_end > bytes.len() {
        return None;
    }

    Some(CextMeta {
        name: name.to_string(),
        _deps: deps,
        module_version: header.module_version,
        elf: bytes[elf_start..elf_end].to_vec(),
    })
}

fn parse_header(bytes: &[u8]) -> Option<CextHeader> {
    if bytes.len() < HEADER_SIZE {
        return None;
    }
    if bytes.get(0..4)? != b"MCEX" {
        return None;
    }

    let abi = read_u16(bytes, 4)?;
    if abi != MCX_CEXT_ABI {
        return None;
    }

    let module_version = read_u16(bytes, 6)?;
    let name_len = read_u16(bytes, 8)? as usize;
    let dep_count = read_u16(bytes, 10)? as usize;
    let header_size = read_u32(bytes, 12)? as usize;
    let elf_size = read_u64(bytes, 16)? as usize;
    if header_size < HEADER_SIZE {
        return None;
    }

    Some(CextHeader {
        module_version,
        name_len,
        dep_count,
        header_size,
        elf_size,
    })
}

#[inline]
fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

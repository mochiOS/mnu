//! 実際の共有オブジェクトに対してカーネルのシンボル検索と相対再配置を検査する。
//! 出力領域は通常のデータ領域で、ホストでは拡張コードを実行しない。
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

#[allow(dead_code)]
#[path = "../../../src/elf/loader.rs"]
mod elf;
#[path = "../../../src/cext/sections.rs"]
mod sections;

use std::io::Write;
use std::process::{Command, Stdio};

const STRICT_RELOCATIONS: bool = true;

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

#[test]
fn resolves_v1_entry_and_relocates_its_address() {
    let output = std::env::temp_dir().join(format!("cext-{}.so", std::process::id()));
    let mut cc = Command::new("cc")
        .args([
            "-shared",
            "-nostdlib",
            "-fPIC",
            "-Wl,-Bsymbolic",
            "-x",
            "c",
            "-",
            "-o",
        ])
        .arg(&output)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    cc.stdin
        .take()
        .unwrap()
        .write_all(
            br#"
        const void *mcx_entry_v1(void) { return 0; }
        const void *entry_address = &mcx_entry_v1;
    "#,
        )
        .unwrap();
    assert!(cc.wait().unwrap().success());
    let data = std::fs::read(&output).unwrap();
    std::fs::remove_file(output).unwrap();

    let header = elf::parse_elf_header(&data).unwrap();
    let mut image = vec![0u8; 1024 * 1024];
    let base = image.as_mut_ptr() as u64;
    let find = |name| sections::find_symbol_runtime_addr(&data, &header, name, base, 0);
    let entry = find(mnu_abi::cext::ENTRY_SYMBOL).unwrap();
    let slot = find("entry_address").unwrap();
    assert_eq!(find("mnu_module_init"), None);
    let limit = image.len() as u64;
    assert_eq!(
        sections::apply_relocations(&data, &header, base, 0, limit, |_, _| false),
        None
    );
    assert_eq!(read_u64(&image, (slot - base) as usize), Some(0));
    sections::apply_relocations(&data, &header, base, 0, limit, |address, length| {
        address == slot && length == 8
    })
    .unwrap();
    assert_eq!(read_u64(&image, (slot - base) as usize), Some(entry));

    let mut unsupported = data.clone();
    let rela = (0..header.e_shnum as usize)
        .map(|i| header.e_shoff as usize + i * header.e_shentsize as usize)
        .find(|&at| read_u32(&data, at + 4) == Some(4) && read_u64(&data, at + 8).unwrap() & 2 != 0)
        .unwrap();
    let info = read_u64(&data, rela + 24).unwrap() as usize + 8;
    unsupported[info..info + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        sections::apply_relocations(&unsupported, &header, base, 0, limit, |_, _| true),
        None
    );
}

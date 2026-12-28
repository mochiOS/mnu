//! 検証した索引を先頭から起動する。拡張ごとのシンボルや装置種別は持たない。

use alloc::vec::Vec;
use mnu_abi::boot_extensions::Modules;
use mnu_abi::cext::{self, Extension, Package};

use super::{load_elf_symbol, runtime, LoadedSymbol};

fn entry(module: &LoadedSymbol) -> Option<Extension> {
    let contains = |address: u64, length: u64, code: bool| {
        module.image.segments.iter().any(|segment| {
            segment.executable == code
                && !(code && segment.writable)
                && segment.contains(address, length)
        })
    };
    if !contains(module.address, 1, true) {
        return None;
    }
    // 起動イメージで選択済みの実行セグメントだけを呼ぶ。旧ABIのシンボルは探索しない。
    let init: cext::Entry = unsafe { core::mem::transmute(module.address) };
    let descriptor = unsafe { init() };
    if !descriptor.is_aligned() || !contains(descriptor as u64, Extension::SIZE.into(), false) {
        return None;
    }
    // 関数ポインタを型付きで読む前に、全ての参照先を同じイメージ内に限定する。
    // 再配置を含む .data.rel.ro は ELF の RW セグメントに入る。
    // 検査対象と実際に呼び出す関数表が同じになるよう一度だけコピーする。
    type Descriptor = [u8; Extension::SIZE as usize];
    let bytes = unsafe { descriptor.cast::<Descriptor>().read() };
    for slot in bytes[8..].chunks_exact(8) {
        if !contains(u64::from_ne_bytes(slot.try_into().ok()?), 1, true) {
            return None;
        }
    }
    let ops: Extension = unsafe { core::mem::transmute(bytes) };
    ops.compatible().then_some(ops)
}

fn load(package: Package<'_>) -> Option<u64> {
    let mut module = load_elf_symbol(package.elf, cext::ENTRY_SYMBOL)?;
    let ops = entry(&module)?;
    let provides: Vec<_> = package.provides.iter().collect();
    let requires: Vec<_> = package.requires.iter().collect();
    // An automatic transport declares a stable interface derived from its
    // package name. It consumes a launch slot only after a successful start.
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(cext::NAMED_TRANSPORT_PREFIX)
        .chain_update(package.name)
        .chain_update(".v1")
        .finalize();
    let named = u64::from_le_bytes(digest[..8].try_into().ok()?);
    let automatic = provides.contains(&named).then_some(named);
    runtime::start_image(ops, &provides, &requires, automatic, || {
        module.keep_mapped()
    })
    .ok()
}

pub(super) fn activate(entries: Modules<'_>) -> bool {
    if entries.validate().is_err() {
        return false;
    }
    let mut instances = Vec::new();
    for index in 0..entries.len() {
        let Some(entry) = entries.get(index) else {
            return false;
        };
        let Ok(package) = entries.package(index) else {
            return false;
        };
        if let Some(instance) = load(package) {
            instances.push(instance);
            crate::info!("cext: loaded {} v{}", package.name, package.version);
        } else if entry.required {
            for &id in instances.iter().rev() {
                let _ = runtime::stop(id);
            }
            return false;
        }
    }
    true
}

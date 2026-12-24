//! 実行ファイルと CExt の読み込みで共有する ELF64 解析処理。
//!
//! ユーザーイメージの構築と再配置は syscall::exec::image が担う。

pub mod loader;

pub use loader::{
    entry_point, parse_elf_header, parse_phdr, Elf64Ehdr, Elf64Phdr, PT_LOAD, PT_NULL,
};

//! CEXT ABI v1。起動索引、拡張のABI、個々の通信規約は別々に版を持つ。

pub const ABI: u16 = 1;
pub const PACKAGE_MAGIC: [u8; 4] = *b"MCX1";
pub const ENTRY_SYMBOL: &str = "mcx_entry_v1";
pub const MAX_INTERFACES: usize = 16;
pub const MAX_NAME: usize = 127;

pub type Instance = u64;
pub type Status = i32;
/// 送信後の結果を確認できなかった。完了済みの失敗と区別し、自動再送しない。
pub const OUTCOME_UNKNOWN: Status = i32::MIN;
pub type Entry = unsafe extern "C" fn() -> *const Extension;

/// 呼出し中だけ有効。非同期で保持できるのは識別子と貸出し済みのハンドルだけ。
#[repr(C)]
pub struct Request {
    pub id: u64,
    pub generation: u64,
    pub buffer: u64,
    pub offset: u64,
    pub length: u32,
    pub operation: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Grant {
    pub interface: u64,
    pub handle: u64,
}

#[repr(C)]
pub struct Host {
    pub abi: u16,
    pub size: u16,
    pub reserved: u32,
    pub publish: extern "C" fn(Instance, u64, u64) -> Status,
    pub complete: extern "C" fn(Instance, u64, u64, Status, u32) -> Status,
    pub notify: extern "C" fn(Instance, u64) -> Status,
    pub release: extern "C" fn(Instance, u64) -> Status,
}

/// Boot-selected transport interfaces, hashed by pack-cext-v1.py.
/// These are publication names. Only the trusted boot image selects peers.
pub const BOOT_TRANSPORT: u64 = 0x72d1e0884c71de2a;
pub const DEVICE_TRANSPORTS: [u64; 4] = [
    0xd7244b0f24b4198b,
    0x552d4a3f07596ae2,
    0xdc15abdc04b5bf91,
    0xe35fd7be5ff50843,
];

/// Size-negotiated prefix extension for synchronous boot transports. The
/// borrowed frame expires on return from submit. Pinned pages stay owned by
/// the platform until reset. Neither address crosses the IPC boundary.
#[repr(C)]
pub struct TransportHost {
    pub base: Host,
    pub borrow: extern "C" fn(Instance, u64, u32) -> *mut u8,
    pub milliseconds: extern "C" fn() -> u64,
    pub pin: extern "C" fn(Instance, u32) -> Pinned,
}

#[derive(Default)]
#[repr(C)]
pub struct Pinned {
    pub mapped: u64,
    pub device: u64,
}

/// 記述子と関数はインスタンス停止後もイメージの存続中は有効。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Extension {
    pub abi: u16,
    pub size: u16,
    pub reserved: u32,
    pub start: unsafe extern "C" fn(Instance, *const Host, *const Grant, u32) -> Status,
    pub submit: unsafe extern "C" fn(Instance, *const Request) -> Status,
    pub cancel: extern "C" fn(Instance, u64) -> Status,
    pub quiesce: extern "C" fn(Instance) -> Status,
    /// start の失敗時にも呼ばれる。途中まで取得した資源だけを返却する。
    pub stop: extern "C" fn(Instance) -> Status,
}

impl Extension {
    pub const SIZE: u16 = core::mem::size_of::<Self>() as u16;
    pub fn compatible(&self) -> bool {
        self.abi == ABI && self.size >= Self::SIZE && self.reserved == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Package<'a> {
    pub name: &'a str,
    pub version: u16,
    pub provides: Interfaces<'a>,
    pub requires: Interfaces<'a>,
    pub elf: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interfaces<'a>(&'a [u8]);

impl<'a> Interfaces<'a> {
    pub fn iter(self) -> impl Iterator<Item = u64> + 'a {
        self.0.chunks_exact(8).map(|chunk| {
            let mut bytes = [0; 8];
            bytes.copy_from_slice(chunk);
            u64::from_le_bytes(bytes)
        })
    }

    fn valid(self) -> bool {
        self.iter()
            .enumerate()
            .all(|(i, id)| id != 0 && !self.iter().take(i).any(|previous| previous == id))
    }
}

/// パッケージは固定ヘッダー、UTF-8名、提供ID列、要求ID列、ELFの順。
/// 配布物の署名検証はブートチェーン側で行う。
impl<'a> Package<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let header = bytes.get(..32)?;
        let word = |i| u16::from_le_bytes([header[i], header[i + 1]]);
        let version = word(6);
        let name_len = usize::from(word(8));
        let provides = usize::from(word(10));
        let requires = usize::from(word(12));
        if header[..4] != PACKAGE_MAGIC
            || word(4) != ABI
            || version == 0
            || !(1..=MAX_NAME).contains(&name_len)
            || !(1..=MAX_INTERFACES).contains(&provides)
            || requires > MAX_INTERFACES
            || word(14) != 0
            || header[24..] != [0; 8]
        {
            return None;
        }
        let start = 32 + name_len;
        let middle = start + 8 * provides;
        let end = middle + 8 * requires;
        let name = core::str::from_utf8(bytes.get(32..start)?).ok()?;
        let provides = Interfaces(bytes.get(start..middle)?);
        let requires = Interfaces(bytes.get(middle..end)?);
        let elf = bytes.get(end..)?;
        let size = u64::from_le_bytes(header[16..24].try_into().ok()?);
        if name.chars().any(char::is_control)
            || !provides.valid()
            || !requires.valid()
            || size != elf.len() as u64
            || !elf.starts_with(b"\x7fELF\x02\x01\x01")
        {
            return None;
        }
        Some(Self {
            name,
            version,
            provides,
            requires,
            elf,
        })
    }
}

// ABI v1 は64ビットのホストと拡張で共有する。
const _: () = {
    assert!(core::mem::size_of::<Request>() == 40);
    assert!(core::mem::size_of::<Grant>() == 16);
    assert!(core::mem::size_of::<Host>() == 40);
    assert!(Extension::SIZE == 48);
};

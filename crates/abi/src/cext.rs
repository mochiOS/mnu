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

/// Boot-selected transport interfaces, hashed by the CEXT packer.
/// These are publication names. Only the trusted boot image selects peers.
pub const BOOT_TRANSPORT: u64 = 0x72d1e0884c71de2a;
pub const NAMED_TRANSPORT_PREFIX: &str = "org.mochios.transport.named.";
/// The first four IDs are the original V1 transports. The host tool checks
/// every slot against the digest of org.mochios.transport.device{n}.v1.
pub const DEVICE_TRANSPORTS: [u64; 64] = [
    0xd724_4b0f_24b4_198b,
    0x552d_4a3f_0759_6ae2,
    0xdc15_abdc_04b5_bf91,
    0xe35f_d7be_5ff5_0843,
    0x45ab_dcf7_5905_39f2,
    0xac84_340d_b14e_6ed9,
    0x3adb_f230_673d_e63a,
    0x2721_e9c1_393e_2c13,
    0x66d4_1135_49a4_bb65,
    0xfcfd_1021_8e81_35c8,
    0x4c75_bfe6_1a21_a80f,
    0xf053_bee9_1978_05ef,
    0xbce2_7b8a_3e33_c7a5,
    0xaeb9_aeae_984b_c5ed,
    0x3953_5a93_c205_b902,
    0xfa0f_8886_5cb9_60f5,
    0x08a6_e2b8_ef5d_d531,
    0xe579_d1ba_2c18_7213,
    0x688a_3b31_5458_35f1,
    0x7040_1e3f_8b46_0172,
    0x1b21_6a9e_2d90_7964,
    0x3404_a020_73d3_a3fd,
    0x32f4_2259_e4e5_ffe0,
    0xe132_6dfc_7a69_ce07,
    0xaac6_5174_9baf_b352,
    0x25c3_67e1_5bf2_a4f4,
    0x51bc_5bd5_b632_a902,
    0xdc6f_1cd7_f738_5b34,
    0x7c48_bf3b_c9b5_484f,
    0x2dc1_ce55_3b4c_63bc,
    0xa789_44d8_66ff_fadb,
    0x4570_cc86_f01a_537f,
    0xab4c_94bd_483c_640f,
    0xcb17_846e_83aa_c212,
    0xf7cc_6d95_c1e3_5779,
    0x1f14_3504_f0bf_e692,
    0x82bd_276d_404e_9ac8,
    0xbd5f_d5c3_4ed7_bb96,
    0x286d_6e06_86bc_fb5c,
    0x09a8_5832_fc82_1216,
    0x5844_264e_a55e_0320,
    0xf6f0_d088_0f47_f9c5,
    0x554e_ffdc_1fec_5c9d,
    0xce75_870b_d108_f189,
    0xb7a9_8b93_e121_3ff4,
    0xfa90_73f6_a773_4279,
    0x175a_372e_ae48_d662,
    0x65c7_af61_64c3_564f,
    0xf073_e645_7ed9_f344,
    0x16e0_e133_7f25_e333,
    0x8fd4_4ee7_23f3_eca5,
    0x1884_1ba0_3ccd_34f5,
    0x9074_7d7e_e0ee_4830,
    0xaba9_c61f_fbc8_61ff,
    0x7e94_6b2e_6ca6_d8a9,
    0xa6ef_ce47_431c_8ae4,
    0x5675_1fb5_4acf_a174,
    0x4fca_230f_e79d_de3c,
    0x7d03_0f36_ab1f_a9d2,
    0x347b_05c7_f5b1_e0b3,
    0x81ca_09ee_dd14_eb3f,
    0xe217_9d54_017f_2dae,
    0xa7ef_7d48_9929_b8f5,
    0x7e4c_5676_821f_4a7f,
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

//! 委譲済み端点で一往復するコピー転送。操作語と本文は接続先だけが解釈する。
pub const VERSION: u16 = 1;
pub const HEADER: usize = 40;
pub const MAX_PAYLOAD: usize = 4096;
pub const MAX_FRAME: usize = HEADER + MAX_PAYLOAD;
pub const DEVICE_BASE: u64 = 0x4d43_5802_0000_0000;
pub const DEVICE_SLOTS: u64 = 4;
pub const BOOT_CONNECTION: u64 = 0x4d43_5801_0000_0001;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub generation: u64,
    pub request: u64,
    pub operation: u64,
    pub argument: u64,
    pub status: i32,
}

impl Header {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let header = bytes.get(..HEADER)?;
        let size = u16::from_le_bytes(header[2..4].try_into().ok()?) as usize;
        if header[..2] != VERSION.to_le_bytes()
            || size > MAX_PAYLOAD
            || bytes.len() != HEADER + size
        {
            return None;
        }
        Some(Self {
            status: i32::from_le_bytes(header[4..8].try_into().ok()?),
            generation: u64::from_le_bytes(header[8..16].try_into().ok()?),
            request: u64::from_le_bytes(header[16..24].try_into().ok()?),
            operation: u64::from_le_bytes(header[24..32].try_into().ok()?),
            argument: u64::from_le_bytes(header[32..40].try_into().ok()?),
        })
    }

    pub fn write(self, bytes: &mut [u8]) -> Option<()> {
        let size = bytes.len().checked_sub(HEADER)?;
        if size > MAX_PAYLOAD {
            return None;
        }
        bytes[..2].copy_from_slice(&VERSION.to_le_bytes());
        bytes[2..4].copy_from_slice(&(size as u16).to_le_bytes());
        bytes[4..8].copy_from_slice(&self.status.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.generation.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.request.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.operation.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.argument.to_le_bytes());
        Some(())
    }
}

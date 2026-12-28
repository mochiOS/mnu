//! 委譲済み端点で一往復するコピー転送。操作語と本文は接続先だけが解釈する。
pub const VERSION: u16 = 1;
pub const HEADER: usize = 40;
pub const MAX_PAYLOAD: usize = 4096;
pub const MAX_FRAME: usize = HEADER + MAX_PAYLOAD;
pub const DEVICE_BASE: u64 = 0x4d43_5802_0000_0000;
pub const DEVICE_SLOTS: u64 = 64;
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

/// Operations on an already-authorized storage.block.v1 endpoint.
pub mod block {
    pub const INFO: u64 = 1;
    pub const READ: u64 = 2;
    pub const WRITE: u64 = 3;
    pub const FLUSH: u64 = 4;
    pub const ORIGIN: u64 = 8;
    pub const READ_ONLY: u64 = 1 << 62;
}

/// PlugKit v2 device discovery. The instance travels in the reply word.
/// The connection generation and authority come from the inherited endpoint.
pub const IDENTIFY_DEVICE: u64 = 0x504c_5502;
pub const OFFER_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceOffer<'a> {
    pub instance: u64,
    pub major: u32,
    pub package: &'a str,
    pub class: &'a str,
    pub protocol: &'a str,
    pub root: &'a str,
}

impl<'a> DeviceOffer<'a> {
    fn valid(&self) -> bool {
        self.instance != 0
            && self.major != 0
            && [self.package, self.class, self.protocol, self.root]
                .iter()
                .all(|s| !s.is_empty() && !s.chars().any(char::is_control))
            && !matches!(self.root, "." | "..")
            && self
                .root
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    }

    pub fn encode(&self) -> Option<[u8; OFFER_BYTES]> {
        if !self.valid() {
            return None;
        }
        let mut bytes = [0; OFFER_BYTES];
        bytes[..4].copy_from_slice(&self.major.to_le_bytes());
        let mut fields = &mut bytes[4..];
        for name in [self.package, self.class, self.protocol, self.root] {
            let (field, rest) = fields.split_at_mut_checked(name.len().checked_add(1)?)?;
            field[..name.len()].copy_from_slice(name.as_bytes());
            fields = rest;
        }
        Some(bytes)
    }

    pub fn decode(instance: u64, bytes: &'a [u8]) -> Option<Self> {
        let frame: &[u8; OFFER_BYTES] = bytes.try_into().ok()?;
        let mut names = core::str::from_utf8(&frame[4..]).ok()?.split('\0');
        let offer = Self {
            instance,
            major: u32::from_le_bytes(frame[..4].try_into().ok()?),
            package: names.next()?,
            class: names.next()?,
            protocol: names.next()?,
            root: names.next()?,
        };
        (frame.last() == Some(&0) && names.all(str::is_empty) && offer.valid()).then_some(offer)
    }
}

#[cfg(test)]
mod offer_tests {
    use super::*;

    #[test]
    fn device_offer_is_exact_and_carries_no_endpoint() {
        let offer = DeviceOffer {
            instance: 7,
            major: 1,
            package: "pkg",
            class: "block",
            protocol: "example",
            root: "storage",
        };
        let frame = offer.encode().unwrap();
        let prefix = b"\x01\0\0\0pkg\0block\0example\0storage\0";
        assert_eq!(&frame[..prefix.len()], prefix);
        assert_eq!(DeviceOffer::decode(7, &frame), Some(offer));
        assert!(DeviceOffer::decode(0, &frame).is_none());
        assert!(DeviceOffer::decode(7, &frame[..255]).is_none());
        for root in ["", ".", "..", "../storage", "a/b", "a\0b"] {
            assert!(DeviceOffer { root, ..offer }.encode().is_none());
        }
        let mut bad = frame;
        bad[250] = 1;
        assert!(DeviceOffer::decode(7, &bad).is_none());
        assert!(DeviceOffer { major: 0, ..offer }.encode().is_none());
        assert!(DeviceOffer { class: "", ..offer }.encode().is_none());
    }
}

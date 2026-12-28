//! Wire format on the boot connection. Only IDENTIFY is common to both
//! transports. The result selects either relative volume I/O or a raw queue.
//! The block endpoints exported by the provider have their own operation set.

use crate::{DeviceControlRequest, DeviceControlResponse};

pub const IDENTIFY: u64 = 1;
pub const SYSTEM_READ: u64 = 2;
pub const DATA_READ: u64 = 3;
pub const DATA_WRITE: u64 = 4;
pub const DATA_FLUSH: u64 = 5;
pub const DATA_SECTORS: u64 = 6;
pub const SYSTEM_ORIGIN: u64 = 7;
pub const DATA_ORIGIN: u64 = 8;

pub const CONTROL: u64 = 16;
pub const REGION_READ: u64 = 17;
pub const REGION_WRITE: u64 = 18;
pub const REGION_FLUSH: u64 = 19;
pub const DESCRIBE: u64 = 20;
pub const STATE_READ: u64 = 21;
pub const STATE_WRITE: u64 = 22;
pub const RELEASE_UPDATE: u64 = 23;
pub const QUERY_UPDATE: u64 = 24;

pub const NATIVE_QUEUE: u64 = 1 << 48;
pub const CONTROL_BYTES: usize = 40;
pub const SECTOR_BYTES: usize = 512;

pub fn volumes(system_sectors: u64, data: bool) -> Option<u64> {
    let sectors = u32::try_from(system_sectors).ok()?;
    (sectors != 0).then_some(u64::from(sectors) | (u64::from(data) << 32))
}

pub fn decode_volumes(word: u64) -> Option<(u64, bool)> {
    let sectors = u64::from(word as u32);
    (sectors != 0 && word >> 32 <= 1).then_some((sectors, word >> 32 == 1))
}

/// A catalogue region or an update reservation occupies the upper word.
/// Which namespace applies is fixed by the endpoint.
pub fn tagged(operation: u64, id: u32) -> u64 {
    operation | (u64::from(id) << 32)
}

pub fn split(operation: u64) -> (u64, u32) {
    (u64::from(operation as u32), (operation >> 32) as u32)
}

pub fn is_region(id: u32) -> bool {
    id & 0x8000_0000 != 0
}

fn fields(bytes: &[u8]) -> Option<(u32, [u64; 4])> {
    let frame: &[u8; CONTROL_BYTES] = bytes.try_into().ok()?;
    let mut values = [0; 4];
    for (value, slot) in values.iter_mut().zip(frame[8..].chunks_exact(8)) {
        *value = u64::from_le_bytes(slot.try_into().ok()?);
    }
    Some((u32::from_le_bytes(frame[4..8].try_into().ok()?), values))
}

fn control(header: [u8; 4], id: u32, values: [u64; 4]) -> [u8; CONTROL_BYTES] {
    let mut frame = [0; CONTROL_BYTES];
    frame[..4].copy_from_slice(&header);
    frame[4..8].copy_from_slice(&id.to_le_bytes());
    for (slot, value) in frame[8..].chunks_exact_mut(8).zip(values) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    frame
}

impl DeviceControlRequest {
    pub fn encode(self) -> Option<[u8; CONTROL_BYTES]> {
        (self.reserved0 == 0).then(|| {
            control(
                u32::from(self.operation).to_le_bytes(),
                self.device_id,
                self.arguments,
            )
        })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (device_id, arguments) = fields(bytes)?;
        let operation = u16::from_le_bytes(bytes[..2].try_into().ok()?);
        (bytes[2..4] == [0; 2]).then_some(Self {
            operation,
            reserved0: 0,
            device_id,
            arguments,
        })
    }
}

impl DeviceControlResponse {
    pub fn encode(self) -> [u8; CONTROL_BYTES] {
        control(self.status.to_le_bytes(), self.device_id, self.values)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (device_id, values) = fields(bytes)?;
        let status = u32::from_le_bytes(bytes[..4].try_into().ok()?);
        Some(Self {
            status,
            device_id,
            values,
        })
    }
}

pub mod virtqueue {
    pub const PROBE: u64 = 2;
    pub const SELECT: u64 = 3;
    pub const INPUT: u8 = 4;
    pub const OUTPUT: u8 = 5;
    pub const COMMAND: u8 = 6;
    pub const MAX_DEVICES: usize = 17;
    pub const CONFIG_BYTES: usize = 24;
    pub const PRESENT: u64 = 1 << 32;

    pub fn transfer(direction: u8, index: u8, command: u32) -> u64 {
        u64::from(direction) | (u64::from(index) << 8) | (u64::from(command) << 16)
    }

    pub fn decode(op: u64) -> Option<(u8, u8, u32)> {
        let direction = op as u8;
        if op >> 48 != 0 || !matches!(direction, INPUT | OUTPUT | COMMAND) {
            return None;
        }
        Some((direction, (op >> 8) as u8, (op >> 16) as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_and_volume_words_are_disjoint() {
        assert_eq!(
            [
                IDENTIFY,
                SYSTEM_READ,
                DATA_READ,
                DATA_WRITE,
                DATA_FLUSH,
                DATA_SECTORS,
                SYSTEM_ORIGIN,
                DATA_ORIGIN
            ],
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(
            [
                CONTROL,
                REGION_READ,
                REGION_WRITE,
                REGION_FLUSH,
                DESCRIBE,
                STATE_READ,
                STATE_WRITE,
                RELEASE_UPDATE,
                QUERY_UPDATE
            ],
            [16, 17, 18, 19, 20, 21, 22, 23, 24]
        );
        assert_eq!(volumes(7, true), Some(0x1_0000_0007));
        assert_eq!(decode_volumes(7), Some((7, false)));
        assert_eq!(decode_volumes(0x1_ffff_ffff), Some((u32::MAX as u64, true)));
        assert_eq!(volumes(0, false), None);
        assert_eq!(volumes(1 << 32, true), None);
        for invalid in [0, 1 << 32, NATIVE_QUEUE, NATIVE_QUEUE | 1, 0x2_0000_0007] {
            assert_eq!(decode_volumes(invalid), None);
        }
        let tagged = tagged(REGION_WRITE, 0x8000_0001);
        assert_eq!(tagged, 0x8000_0001_0000_0012);
        assert_eq!(split(tagged), (REGION_WRITE, 0x8000_0001));
    }

    #[test]
    fn native_commands_preserve_all_command_bits() {
        use virtqueue::*;
        assert_eq!(NATIVE_QUEUE, 0x0001_0000_0000_0000);
        assert_eq!([PROBE, SELECT], [2, 3]);
        assert_eq!([INPUT, OUTPUT, COMMAND], [4, 5, 6]);
        let word = transfer(OUTPUT, 16, 0xdead_beef);
        assert_eq!(word, 0xdead_beef_1005);
        assert_eq!(decode(word), Some((OUTPUT, 16, 0xdead_beef)));
        assert_eq!(decode(word | (1 << 48)), None);
        assert_eq!(decode(SELECT), None);
    }

    #[test]
    fn control_frames_are_exact_and_little_endian() {
        let request = DeviceControlRequest {
            operation: 0x1234,
            reserved0: 0,
            device_id: 1,
            arguments: [2, 3, 4, u64::MAX],
        };
        let mut frame = request.encode().unwrap();
        assert_eq!(&frame[..9], &[0x34, 0x12, 0, 0, 1, 0, 0, 0, 2]);
        assert_eq!(DeviceControlRequest::decode(&frame), Some(request));
        frame[2] = 1;
        assert_eq!(DeviceControlRequest::decode(&frame), None);
        assert_eq!(DeviceControlRequest::decode(&frame[..39]), None);
        let reply = DeviceControlResponse {
            status: u32::MAX,
            device_id: 7,
            values: [0, 1, 2, 3],
        };
        assert_eq!(DeviceControlResponse::decode(&reply.encode()), Some(reply));
    }
}

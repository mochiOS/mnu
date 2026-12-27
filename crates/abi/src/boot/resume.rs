//! Optional x86 resume handoff in a separate real-mode page. No firmware
//! pointers are dereferenced by this ABI module.
use super::*;

pub const PAGE_BYTES: u64 = 4096;
const MAGIC: [u8; 8] = *b"MNUS3V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Resume {
    magic: [u8; 8],
    pub facs: u64,
    pub page: u32,
    pub sleep_type: u8,
    reserved: [u8; 3],
}

fn contains(map: &[MemoryRegion], start: u64, len: u64, kind: MemoryType) -> bool {
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    let mut covered = false;
    for region in map {
        let Some(limit) = region.start.checked_add(region.len) else {
            return false;
        };
        if start < limit && region.start < end && region.len != 0 {
            if covered || region.region_type != kind || region.start > start || limit < end {
                return false;
            }
            covered = true;
        }
    }
    covered
}

impl BootInfo {
    /// The v4 reserved slot is meaningful only with the matching feature bit.
    pub fn resume_range(&self) -> Option<PhysicalRange> {
        let start = u64::from(self._reserved2);
        if self.feature_flags & BOOT_FEATURE_RESUME_PAGE == 0
            || self.feature_flags & BOOT_FEATURE_PLATFORM_POWER == 0
            || self.feature_flags & BOOT_FEATURE_HYPERVISOR_DOMAIN != 0
            || self.architecture != BOOT_ARCH_X86_64
            || !self.power.valid()
            || self.power.sleep_port == 0
            || start == 0
            || start >= 0x100000
            || start % PAGE_BYTES != 0
        {
            return None;
        }
        for (addr, size) in [
            (self.smp_trampoline_addr, self.smp_trampoline_size),
            (self.initfs_addr, self.initfs_size),
            (self.rootfs_addr, self.rootfs_size),
        ] {
            if size != 0 && addr < start + PAGE_BYTES && start < addr.checked_add(size)? {
                return None;
            }
        }
        Some(PhysicalRange {
            start,
            len: PAGE_BYTES,
        })
    }
}

impl Resume {
    pub const OFFSET: u64 = PAGE_BYTES - size_of::<Self>() as u64;

    pub fn new(page: u32, facs: u64, sleep_type: u8) -> Self {
        Self {
            magic: MAGIC,
            facs,
            page,
            sleep_type,
            reserved: [0; 3],
        }
    }

    pub fn address(info: &BootInfo, map: &[MemoryRegion]) -> Option<u64> {
        let page = info.resume_range()?;
        contains(map, page.start, page.len, MemoryType::BootloaderReclaimable)
            .then_some(page.start + Self::OFFSET)
    }

    pub fn valid(self, info: &BootInfo, map: &[MemoryRegion]) -> bool {
        self.magic == MAGIC
            && self.reserved == [0; 3]
            && self.page == info._reserved2
            && Self::address(info, map).is_some()
            && self.sleep_type <= 7
            && self.sleep_type != info.power.sleep_type
            && self.facs != 0
            && self.facs % 64 == 0
            && contains(map, self.facs, 64, MemoryType::AcpiNvs)
    }
}

#[cfg(test)]
#[cfg(target_arch = "x86_64")]
mod tests {
    use super::*;
    fn setup() -> (BootInfo, [MemoryRegion; 2]) {
        let mut info = BootInfo::empty();
        info.feature_flags = BOOT_FEATURE_PLATFORM_POWER | BOOT_FEATURE_RESUME_PAGE;
        info.power.sleep_port = 0x400;
        info._reserved2 = 0x7000;
        info.smp_trampoline_addr = 0x8000;
        info.smp_trampoline_size = PAGE_BYTES;
        (
            info,
            [
                MemoryRegion {
                    start: 0x6000,
                    len: 0x4000,
                    region_type: MemoryType::BootloaderReclaimable,
                },
                MemoryRegion {
                    start: 0x100000,
                    len: 0x1000,
                    region_type: MemoryType::AcpiNvs,
                },
            ],
        )
    }

    #[test]
    fn reserve_separate_low_page_and_preserve_facs() {
        let (info, map) = setup();
        assert!(info.validate().is_ok());
        let data = Resume::new(0x7000, 0x100000, 1);
        assert!(data.valid(&info, &map));
        assert_eq!(
            Resume::address(&info, &map),
            Some(0x8000 - size_of::<Resume>() as u64)
        );
        let mut out = [map[0]; 4];
        let count = build_reclaimed_memory_map(
            &map,
            &[
                info.resume_range().unwrap(),
                PhysicalRange {
                    start: 0x8000,
                    len: PAGE_BYTES,
                },
            ],
            &mut out,
        )
        .unwrap();
        assert_eq!(count, 4);
        assert_eq!(
            out[1],
            MemoryRegion {
                start: 0x7000,
                len: 8192,
                region_type: MemoryType::KernelImage
            }
        );
        assert_eq!(out[3], map[1]);
    }

    #[test]
    fn rejects_aliases_domains_and_untrusted_firmware() {
        let (mut info, mut map) = setup();
        for page in [0, 1, 0x7001, 0x8000, 0x100000, u32::MAX] {
            info._reserved2 = page;
            assert!(info.validate().is_err());
        }
        info._reserved2 = 0x7000;
        for facs in [0, 0x7000, 0x100001, 0x101000, u64::MAX - 63] {
            assert!(!Resume::new(0x7000, facs, 1).valid(&info, &map));
        }
        for ty in [0, 8] {
            assert!(!Resume::new(0x7000, 0x100000, ty).valid(&info, &map));
        }
        map[0].region_type = MemoryType::Usable;
        assert!(Resume::address(&info, &map).is_none());
        info.feature_flags |= BOOT_FEATURE_HYPERVISOR_DOMAIN;
        assert!(info.resume_range().is_none());
        info.feature_flags = 0;
        assert!(info.resume_range().is_none());
    }
}

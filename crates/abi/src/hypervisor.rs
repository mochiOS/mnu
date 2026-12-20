use core::mem::size_of;

pub const DOMAIN_BOOT_MAGIC: u64 = u64::from_le_bytes(*b"MNUDOM\0\0");
pub const DOMAIN_BOOT_VERSION: u32 = 14;
pub const DOMAIN_CRASH_MAGIC: u64 = u64::from_le_bytes(*b"MNUCRSH\0");
pub const DOMAIN_CRASH_VERSION: u16 = 1;

pub const HYPERVISOR_BACKEND_INTEL_VMX: u32 = 1;
pub const HYPERVISOR_BACKEND_AMD_SVM: u32 = 2;
pub const HYPERVISOR_BACKEND_ARM_EL2: u32 = 3;

pub const DOMAIN_ROLE_SYSTEM: u32 = 1;
pub const DOMAIN_ROLE_HARDWARE: u32 = 2;
pub const DOMAIN_ROLE_APPLICATION: u32 = 3;
pub const DOMAIN_ROLE_IPM: u32 = 4;
/// A driver frontend with no physical device authority.
pub const DOMAIN_ROLE_DRIVER: u32 = 5;

pub const DOMAIN_FEATURE_CONSOLE_WRITE: u64 = 1 << 0;
pub const DOMAIN_FEATURE_YIELD: u64 = 1 << 1;
pub const DOMAIN_FEATURE_SHUTDOWN: u64 = 1 << 2;
pub const DOMAIN_FEATURE_READY: u64 = 1 << 3;
pub const DOMAIN_FEATURE_WAIT: u64 = 1 << 4;
pub const DOMAIN_FEATURE_EVENT_CHANNEL: u64 = 1 << 5;
pub const DOMAIN_FEATURE_GRANT_TABLE: u64 = 1 << 6;
pub const DOMAIN_FEATURE_SHARED_RING: u64 = 1 << 7;
pub const DOMAIN_FEATURE_EVENT_IRQ: u64 = 1 << 8;
pub const DOMAIN_FEATURE_VIRTUAL_APIC: u64 = 1 << 9;
pub const DOMAIN_FEATURE_CRASH_QUERY: u64 = 1 << 10;
pub const DOMAIN_FEATURE_DEVICE_QUERY: u64 = 1 << 11;
pub const DOMAIN_FEATURE_DEVICE_OWNERSHIP: u64 = 1 << 12;
pub const DOMAIN_FEATURE_DEVICE_RESOURCES: u64 = 1 << 13;
pub const DOMAIN_FEATURE_DEVICE_ACTIVATION: u64 = 1 << 14;
pub const DOMAIN_FEATURE_GRANT_QUERY: u64 = 1 << 15;
pub const DOMAIN_FEATURE_EVENT_POLL: u64 = 1 << 16;
pub const DOMAIN_FEATURE_FRAMEBUFFER: u64 = 1 << 17;
pub const DOMAIN_FEATURE_VIRTUAL_GIC: u64 = 1 << 18;
/// Optional trusted platform UTC source. No civil-time device is exposed to
/// the Domain; callers must retain their own userspace clock-read policy.
pub const DOMAIN_FEATURE_REALTIME: u64 = 1 << 19;

pub const FRAMEBUFFER_FORMAT_RGB: u32 = 1;
pub const FRAMEBUFFER_FORMAT_BGR: u32 = 2;
pub const FRAMEBUFFER_FORMAT_MEDIATED: u32 = 1 << 31;
pub const FRAMEBUFFER_FORMAT_SHARED_SURFACE: u32 = 1 << 30;
pub const FIRMWARE_FRAMEBUFFER_MAX_TRANSFER: usize = 64 * 1024;

pub const DOMAIN_CAPABILITY_DEVICE_QUERY: u64 = 1 << 0;
pub const DOMAIN_CAPABILITY_DEVICE_CLAIM: u64 = 1 << 1;

pub const PCI_DEVICE_STATE_QUARANTINED: u8 = 1;
pub const PCI_DEVICE_STATE_FIRMWARE_DEFERRED: u8 = 2;
pub const PCI_DEVICE_STATE_CLAIMED_DISABLED: u8 = 3;
pub const PCI_DEVICE_STATE_ACTIVE: u8 = 4;
pub const PCI_DEVICE_FLAG_CLAIMABLE: u32 = 1 << 0;
pub const PCI_DEVICE_FLAG_EPHEMERAL: u32 = 1 << 1;
pub const PCI_DEVICE_FLAG_READ_ONLY: u32 = 1 << 2;
pub const PCI_DEVICE_FLAG_PARTITIONED: u32 = 1 << 3;
pub const PCI_RESOURCE_KIND_MMIO: u8 = 1;
pub const PCI_RESOURCE_FLAG_READABLE: u32 = 1 << 0;
pub const PCI_RESOURCE_FLAG_WRITABLE: u32 = 1 << 1;
pub const PCI_DEVICE_INTERRUPT_CONFIG: usize = 0;
pub const PCI_DEVICE_INTERRUPT_QUEUE: usize = 1;
pub const PCI_DEVICE_INTERRUPT_COUNT: usize = 2;

pub const EVENT_CHANNEL_VECTOR: u8 = 0x40;
pub const DOMAIN_MANAGEMENT_VECTOR: u8 = 0x41;

pub const DOMAIN_CRASH_STATUS_CRASHED: u32 = 1;
pub const DOMAIN_CRASH_STATUS_RESTARTED: u32 = 2;

pub const EVENT_CHANNEL_NO_EVENT: u64 = 0;
pub const GRANT_REF_INVALID: u64 = 0;
pub const GRANT_FLAG_WRITABLE: u64 = 1 << 0;
pub const GRANT_RANGE_PAGE_COUNT_SHIFT: u32 = 32;
pub const GRANT_RANGE_FLAGS_MASK: u64 = u32::MAX as u64;
pub const DOMAIN_DEVICE_ADDRESS_LIMIT: u64 = 1_u64 << 40;

pub const HYPERCALL_SUCCESS: u64 = 0;
pub const HYPERCALL_UNSUPPORTED: u64 = u64::MAX;
pub const HYPERCALL_INVALID_ARGUMENT: u64 = u64::MAX - 1;

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypercallNumber {
    ConsoleWrite = 0,
    Yield = 1,
    Shutdown = 2,
    Ready = 3,
    Wait = 4,
    EventSend = 5,
    EventWait = 6,
    GrantCreate = 7,
    GrantMap = 8,
    GrantUnmap = 9,
    GrantRevoke = 10,
    EventIrqEnable = 11,
    IrqEoi = 12,
    IrqMask = 13,
    IrqSetTpr = 14,
    DomainCrashQuery = 15,
    DeviceQuery = 16,
    DeviceClaim = 17,
    DeviceRelease = 18,
    DeviceConfigRead = 19,
    DeviceResourceQuery = 20,
    DeviceActivate = 21,
    GrantQuery = 22,
    EventPoll = 23,
    FirmwareFramebufferPresent = 24,
    GrantCreateRange = 25,
    /// No arguments. Return current UTC Unix seconds, or a hypercall error.
    /// Optional: advertised only when a real platform source is available.
    FirmwareRealtimeSeconds = 26,
}

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    Completed = 0,
    InvalidBootInfo = 1,
    Panic = 2,
    InitializationFailed = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainBootInfoError {
    InvalidMagic,
    UnsupportedVersion,
    InvalidStructSize,
    InvalidBackend,
    InvalidRole,
    MissingRequiredHypercall,
    InvalidMemorySize,
    InvalidInterruptResources,
}

/// ハイパーバイザーがmnuの最初のvCPUへ渡す固定長の起動情報です。
///
/// x86_64では、この構造体のゲスト物理アドレスをRDIへ入れて
/// `domain_entry`を呼び出します。アドレスは8バイト境界にそろえます。
/// AArch64では、ゲスト物理アドレスをX0で渡します。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainBootInfo {
    pub magic: u64,
    pub abi_version: u32,
    pub struct_size: u32,
    pub domain_id: u32,
    pub vcpu_id: u32,
    pub hypervisor_backend: u32,
    pub domain_role: u32,
    pub memory_size: u64,
    /// ハイパーバイザーがDomain RAMへ配置した、検証済みの起動モジュールです。
    /// モジュールを使わないDomainでは、両方とも0です。
    pub boot_module_start: u64,
    pub boot_module_size: u64,
    pub feature_flags: u64,
    pub grant_window_start: u64,
    pub grant_window_size: u64,
    pub device_window_start: u64,
    pub device_window_size: u64,
    pub restart_count: u32,
    pub _reserved0: u32,
    pub capabilities: u64,
    /// System Domainへだけ公開される、UEFI GOP由来の表示領域です。
    /// アドレスはDomain内のゲスト物理アドレスです。
    pub framebuffer_addr: u64,
    pub framebuffer_size: u64,
    pub framebuffer_width: u32,
    pub framebuffer_height: u32,
    pub framebuffer_stride: u32,
    pub framebuffer_format: u32,
    pub entropy_seed: [u8; 32],
    pub entropy_seed_valid: u8,
    pub _reserved1: [u8; 7],
    pub arm64_interrupts: super::arm64_interrupts::Resources,
}

impl DomainBootInfo {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        domain_id: u32,
        vcpu_id: u32,
        hypervisor_backend: u32,
        domain_role: u32,
        memory_size: u64,
        boot_module_start: u64,
        boot_module_size: u64,
        grant_window_start: u64,
        grant_window_size: u64,
        device_window_start: u64,
        device_window_size: u64,
        restart_count: u32,
        capabilities: u64,
    ) -> Self {
        Self {
            magic: DOMAIN_BOOT_MAGIC,
            abi_version: DOMAIN_BOOT_VERSION,
            struct_size: size_of::<Self>() as u32,
            domain_id,
            vcpu_id,
            hypervisor_backend,
            domain_role,
            memory_size,
            boot_module_start,
            boot_module_size,
            // Only the existing x86 backends implement this complete feature
            // set. An ARM producer must declare its actually implemented calls
            // explicitly; a bare constructor must not advertise fake devices.
            feature_flags: if matches!(
                hypervisor_backend,
                HYPERVISOR_BACKEND_INTEL_VMX | HYPERVISOR_BACKEND_AMD_SVM
            ) {
                DOMAIN_FEATURE_CONSOLE_WRITE
                    | DOMAIN_FEATURE_YIELD
                    | DOMAIN_FEATURE_SHUTDOWN
                    | DOMAIN_FEATURE_READY
                    | DOMAIN_FEATURE_WAIT
                    | DOMAIN_FEATURE_EVENT_CHANNEL
                    | DOMAIN_FEATURE_GRANT_TABLE
                    | DOMAIN_FEATURE_SHARED_RING
                    | DOMAIN_FEATURE_EVENT_IRQ
                    | DOMAIN_FEATURE_VIRTUAL_APIC
                    | DOMAIN_FEATURE_CRASH_QUERY
                    | DOMAIN_FEATURE_DEVICE_QUERY
                    | DOMAIN_FEATURE_DEVICE_OWNERSHIP
                    | DOMAIN_FEATURE_DEVICE_RESOURCES
                    | DOMAIN_FEATURE_DEVICE_ACTIVATION
                    | DOMAIN_FEATURE_GRANT_QUERY
                    | DOMAIN_FEATURE_EVENT_POLL
            } else {
                0
            },
            grant_window_start,
            grant_window_size,
            device_window_start,
            device_window_size,
            restart_count,
            _reserved0: 0,
            capabilities,
            framebuffer_addr: 0,
            framebuffer_size: 0,
            framebuffer_width: 0,
            framebuffer_height: 0,
            framebuffer_stride: 0,
            framebuffer_format: 0,
            entropy_seed: [0; 32],
            entropy_seed_valid: 0,
            _reserved1: [0; 7],
            arm64_interrupts: super::arm64_interrupts::Resources::empty(),
        }
    }

    pub const fn with_entropy_seed(mut self, entropy_seed: [u8; 32]) -> Self {
        self.entropy_seed = entropy_seed;
        self.entropy_seed_valid = 1;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn with_framebuffer(
        mut self,
        address: u64,
        size: u64,
        width: u32,
        height: u32,
        stride: u32,
        format: u32,
    ) -> Self {
        self.feature_flags |= DOMAIN_FEATURE_FRAMEBUFFER;
        self.framebuffer_addr = address;
        self.framebuffer_size = size;
        self.framebuffer_width = width;
        self.framebuffer_height = height;
        self.framebuffer_stride = stride;
        self.framebuffer_format = format;
        self
    }

    pub fn validate(&self) -> Result<(), DomainBootInfoError> {
        if self.magic != DOMAIN_BOOT_MAGIC {
            return Err(DomainBootInfoError::InvalidMagic);
        }
        if self.abi_version != DOMAIN_BOOT_VERSION {
            return Err(DomainBootInfoError::UnsupportedVersion);
        }
        if self.struct_size < size_of::<Self>() as u32 {
            return Err(DomainBootInfoError::InvalidStructSize);
        }
        if self._reserved0 != 0
            || self._reserved1 != [0; 7]
            || self.entropy_seed_valid > 1
            || self.entropy_seed_valid == 1 && self.entropy_seed == [0; 32]
        {
            return Err(DomainBootInfoError::InvalidStructSize);
        }
        if !matches!(
            self.hypervisor_backend,
            HYPERVISOR_BACKEND_INTEL_VMX
                | HYPERVISOR_BACKEND_AMD_SVM
                | HYPERVISOR_BACKEND_ARM_EL2
        ) {
            return Err(DomainBootInfoError::InvalidBackend);
        }
        if self.hypervisor_backend == HYPERVISOR_BACKEND_ARM_EL2
            && self.feature_flags & DOMAIN_FEATURE_VIRTUAL_APIC != 0
        {
            return Err(DomainBootInfoError::InvalidBackend);
        }
        if !matches!(
            self.domain_role,
            DOMAIN_ROLE_SYSTEM | DOMAIN_ROLE_HARDWARE | DOMAIN_ROLE_APPLICATION | DOMAIN_ROLE_IPM | DOMAIN_ROLE_DRIVER
        ) {
            return Err(DomainBootInfoError::InvalidRole);
        }
        if self.feature_flags & DOMAIN_FEATURE_SHUTDOWN == 0 {
            return Err(DomainBootInfoError::MissingRequiredHypercall);
        }
        let has_framebuffer = self.feature_flags & DOMAIN_FEATURE_FRAMEBUFFER != 0;
        let framebuffer_fields_are_zero = self.framebuffer_addr == 0
            && self.framebuffer_size == 0
            && self.framebuffer_width == 0
            && self.framebuffer_height == 0
            && self.framebuffer_stride == 0
            && self.framebuffer_format == 0;
        let framebuffer_end = self
            .framebuffer_addr
            .checked_add(self.framebuffer_size)
            .unwrap_or(u64::MAX);
        let minimum_size = u64::from(self.framebuffer_stride)
            .saturating_mul(u64::from(self.framebuffer_height))
            .saturating_mul(4);
        if has_framebuffer {
            if self.domain_role != DOMAIN_ROLE_SYSTEM
                || self.framebuffer_addr < self.device_window_start
                || self.framebuffer_size == 0
                || self.framebuffer_width == 0
                || self.framebuffer_height == 0
                || self.framebuffer_stride < self.framebuffer_width
                || self.framebuffer_size < minimum_size
                || framebuffer_end > self.device_window_start + self.device_window_size
                || !matches!(
                    self.framebuffer_format,
                    FRAMEBUFFER_FORMAT_RGB | FRAMEBUFFER_FORMAT_BGR
                )
            {
                return Err(DomainBootInfoError::InvalidMemorySize);
            }
        } else if !framebuffer_fields_are_zero {
            return Err(DomainBootInfoError::InvalidStructSize);
        }
        if self.memory_size == 0 || self.memory_size & 0xfff != 0 {
            return Err(DomainBootInfoError::InvalidMemorySize);
        }
        let module_end = self
            .boot_module_start
            .checked_add(self.boot_module_size)
            .ok_or(DomainBootInfoError::InvalidMemorySize)?;
        if (self.boot_module_start == 0) != (self.boot_module_size == 0)
            || self.boot_module_start & 0xfff != 0
            || module_end > self.memory_size
        {
            return Err(DomainBootInfoError::InvalidMemorySize);
        }
        let Some(grant_window_end) = self.grant_window_start.checked_add(self.grant_window_size)
        else {
            return Err(DomainBootInfoError::InvalidMemorySize);
        };
        if self.grant_window_start & 0xfff != 0
            || self.grant_window_size == 0
            || self.grant_window_size & 0xfff != 0
            || grant_window_end > self.memory_size
            || self.boot_module_size != 0 && module_end > self.grant_window_start
        {
            return Err(DomainBootInfoError::InvalidMemorySize);
        }
        let Some(device_window_end) = self
            .device_window_start
            .checked_add(self.device_window_size)
        else {
            return Err(DomainBootInfoError::InvalidMemorySize);
        };
        if self.device_window_start == 0
            || self.device_window_start & 0xfff != 0
            || self.device_window_size == 0
            || self.device_window_size & 0xfff != 0
            || self.device_window_start < self.memory_size
            || device_window_end > DOMAIN_DEVICE_ADDRESS_LIMIT
        {
            return Err(DomainBootInfoError::InvalidMemorySize);
        }
        if self.feature_flags & DOMAIN_FEATURE_VIRTUAL_GIC != 0 {
            let irq = self.arm64_interrupts;
            if self.hypervisor_backend != HYPERVISOR_BACKEND_ARM_EL2
                || self.feature_flags & DOMAIN_FEATURE_EVENT_IRQ == 0
                || !irq.valid()
                || irq.cpu_interface_base < self.device_window_start
                || irq.cpu_interface_base + irq.cpu_interface_size > device_window_end
                || has_framebuffer && irq.cpu_interface_base < framebuffer_end
                    && self.framebuffer_addr < irq.cpu_interface_base + irq.cpu_interface_size
            {
                return Err(DomainBootInfoError::InvalidInterruptResources);
            }
        } else if self.arm64_interrupts != super::arm64_interrupts::Resources::empty() {
            return Err(DomainBootInfoError::InvalidInterruptResources);
        }
        Ok(())
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDeviceInfo {
    pub requester: u16,
    pub class: u8,
    pub subclass: u8,
    pub state: u8,
    pub _reserved0: [u8; 3],
    pub owner_domain: u32,
    pub flags: u32,
    /// GPT disk GUID in the byte order used on disk.
    pub storage_disk_guid: [u8; 16],
    /// GPT partition type GUID in the byte order used on disk.
    pub storage_partition_type_guid: [u8; 16],
    /// GPT unique partition GUID in the byte order used on disk.
    pub storage_partition_guid: [u8; 16],
}

impl PciDeviceInfo {
    pub fn validate(&self) -> bool {
        self._reserved0 == [0; 3]
            && match self.state {
                PCI_DEVICE_STATE_QUARANTINED => {
                    self.owner_domain == 0
                        && self.flags
                            & !(PCI_DEVICE_FLAG_CLAIMABLE
                                | PCI_DEVICE_FLAG_EPHEMERAL
                                | PCI_DEVICE_FLAG_READ_ONLY
                                | PCI_DEVICE_FLAG_PARTITIONED)
                            == 0
                }
                PCI_DEVICE_STATE_FIRMWARE_DEFERRED => {
                    self.owner_domain == 0 && self.flags & !PCI_DEVICE_FLAG_CLAIMABLE == 0
                }
                PCI_DEVICE_STATE_CLAIMED_DISABLED | PCI_DEVICE_STATE_ACTIVE => {
                    self.owner_domain != 0
                        && self.flags
                            & !(PCI_DEVICE_FLAG_EPHEMERAL
                                | PCI_DEVICE_FLAG_READ_ONLY
                                | PCI_DEVICE_FLAG_PARTITIONED)
                            == 0
                }
                _ => false,
            }
            && if self.flags & PCI_DEVICE_FLAG_PARTITIONED != 0 {
                self.flags & (PCI_DEVICE_FLAG_EPHEMERAL | PCI_DEVICE_FLAG_READ_ONLY) == 0
                    && self.storage_disk_guid != [0; 16]
                    && self.storage_partition_type_guid != [0; 16]
                    && self.storage_partition_guid != [0; 16]
            } else {
                self.storage_disk_guid == [0; 16]
                    && self.storage_partition_type_guid == [0; 16]
                    && self.storage_partition_guid == [0; 16]
            }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDeviceResource {
    pub requester: u16,
    pub bar_index: u8,
    pub kind: u8,
    pub flags: u32,
    pub guest_address: u64,
    pub length: u64,
    pub _reserved0: u64,
}

impl PciDeviceResource {
    pub fn validate(&self) -> bool {
        self.requester != 0
            && self.bar_index < 6
            && self.kind == PCI_RESOURCE_KIND_MMIO
            && self.flags & !(PCI_RESOURCE_FLAG_READABLE | PCI_RESOURCE_FLAG_WRITABLE) == 0
            && self.flags & PCI_RESOURCE_FLAG_READABLE != 0
            && self.guest_address & 0xfff == 0
            && self.length != 0
            && self.length & 0xfff == 0
            && self._reserved0 == 0
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainCrashInfo {
    pub magic: u64,
    pub version: u16,
    pub struct_size: u16,
    pub domain_id: u32,
    pub raw_reason: u64,
    pub fault_address: u64,
    pub fault_info: u64,
    pub restart_count: u32,
    pub status: u32,
}

impl DomainCrashInfo {
    pub const fn new(
        domain_id: u32,
        raw_reason: u64,
        fault_address: u64,
        fault_info: u64,
        restart_count: u32,
        status: u32,
    ) -> Self {
        Self {
            magic: DOMAIN_CRASH_MAGIC,
            version: DOMAIN_CRASH_VERSION,
            struct_size: size_of::<Self>() as u16,
            domain_id,
            raw_reason,
            fault_address,
            fault_info,
            restart_count,
            status,
        }
    }

    pub fn validate(&self) -> bool {
        self.magic == DOMAIN_CRASH_MAGIC
            && self.version == DOMAIN_CRASH_VERSION
            && usize::from(self.struct_size) >= size_of::<Self>()
            && self.domain_id != 0
            && matches!(
                self.status,
                DOMAIN_CRASH_STATUS_CRASHED | DOMAIN_CRASH_STATUS_RESTARTED
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_boot_info_layout_is_fixed() {
        assert_eq!(size_of::<DomainBootInfo>(), 248);
        assert_eq!(core::mem::align_of::<DomainBootInfo>(), 8);
    }

    #[test]
    fn valid_domain_boot_info_is_accepted() {
        let mut info = DomainBootInfo::new(
            1,
            0,
            HYPERVISOR_BACKEND_AMD_SVM,
            DOMAIN_ROLE_SYSTEM,
            2 * 1024 * 1024,
            0x18_0000,
            0x2_0000,
            0x1f_0000,
            0x1_0000,
            0x1000_0000,
            0x4_0000,
            0,
            0,
        );
        assert_eq!(info.validate(), Ok(()));
        info.domain_role = DOMAIN_ROLE_IPM;
        assert_eq!(info.validate(), Ok(()));
        info.domain_role = DOMAIN_ROLE_DRIVER;
        assert!(info.validate().is_ok());
        info.domain_role = DOMAIN_ROLE_DRIVER + 1;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidRole));
    }

    #[test]
    fn arm_domain_requires_explicit_features_and_rejects_virtual_apic() {
        let mut info = DomainBootInfo::new(
            1, 0, HYPERVISOR_BACKEND_ARM_EL2, DOMAIN_ROLE_SYSTEM,
            2 * 1024 * 1024, 0x18_0000, 0x2_0000, 0x1f_0000,
            0x1_0000, 0x1000_0000, 0x4_0000, 0, 0,
        );
        assert_eq!(info.feature_flags, 0);
        assert_eq!(info.validate(), Err(DomainBootInfoError::MissingRequiredHypercall));
        info.feature_flags = DOMAIN_FEATURE_SHUTDOWN;
        assert_eq!(info.validate(), Ok(()));
        info.feature_flags |= DOMAIN_FEATURE_VIRTUAL_APIC;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidBackend));
        info.feature_flags = DOMAIN_FEATURE_SHUTDOWN;
        info.hypervisor_backend = 4;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidBackend));
    }

    #[test]
    fn arm_interrupt_interfaces_stay_inside_the_assigned_device_window() {
        let mut info = DomainBootInfo::new(
            1, 0, HYPERVISOR_BACKEND_ARM_EL2, DOMAIN_ROLE_SYSTEM,
            2 * 1024 * 1024, 0x18_0000, 0x2_0000, 0x1f_0000,
            0x1_0000, 0x1000_0000, 0x4_0000, 0, 0,
        );
        info.feature_flags = DOMAIN_FEATURE_SHUTDOWN
            | DOMAIN_FEATURE_EVENT_IRQ | DOMAIN_FEATURE_VIRTUAL_GIC;
        let valid = super::super::arm64_interrupts::Resources::gic_v2(
            info.device_window_start, 27, 64, 65, 1, 2,
        );
        info.arm64_interrupts = valid;
        assert_eq!(info.validate(), Ok(()));
        for base in [info.device_window_start - 4096,
            info.device_window_start + info.device_window_size - 4096, u64::MAX - 4095]
        {
            info.arm64_interrupts.cpu_interface_base = base;
            assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidInterruptResources));
        }
        info.arm64_interrupts = valid;
        info.feature_flags &= !DOMAIN_FEATURE_EVENT_IRQ;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidInterruptResources));
        info.feature_flags |= DOMAIN_FEATURE_EVENT_IRQ;
        info.hypervisor_backend = HYPERVISOR_BACKEND_INTEL_VMX;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidInterruptResources));
        info.hypervisor_backend = HYPERVISOR_BACKEND_ARM_EL2;
        info.feature_flags &= !DOMAIN_FEATURE_VIRTUAL_GIC;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidInterruptResources));
        info.feature_flags |= DOMAIN_FEATURE_VIRTUAL_GIC;
        info = info.with_framebuffer(valid.cpu_interface_base, 8192, 32, 32, 32, FRAMEBUFFER_FORMAT_RGB);
        info.feature_flags |= DOMAIN_FEATURE_FRAMEBUFFER;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidInterruptResources));
    }

    #[test]
    fn domain_entropy_seed_is_explicit_and_nonzero() {
        let mut info = DomainBootInfo::new(
            1,
            0,
            HYPERVISOR_BACKEND_AMD_SVM,
            DOMAIN_ROLE_SYSTEM,
            2 * 1024 * 1024,
            0x18_0000,
            0x2_0000,
            0x1f_0000,
            0x1_0000,
            0x1000_0000,
            0x4_0000,
            0,
            0,
        );
        assert_eq!(info.entropy_seed_valid, 0);
        info = info.with_entropy_seed([7; 32]);
        assert_eq!(info.validate(), Ok(()));
        info.entropy_seed = [0; 32];
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidStructSize));
    }

    #[test]
    fn system_domain_accepts_a_bounded_firmware_framebuffer() {
        let info = DomainBootInfo::new(
            1,
            0,
            HYPERVISOR_BACKEND_INTEL_VMX,
            DOMAIN_ROLE_SYSTEM,
            256 * 1024 * 1024,
            0x0800_0000,
            0x0100_0000,
            0x0fff_0000,
            0x1_0000,
            0x1000_0000,
            0x1000_0000,
            0,
            0,
        )
        .with_framebuffer(
            0x1000_0000,
            1920 * 1080 * 4,
            1920,
            1080,
            1920,
            FRAMEBUFFER_FORMAT_BGR,
        );
        assert_eq!(info.validate(), Ok(()));
    }

    #[test]
    fn hardware_domain_cannot_receive_the_firmware_framebuffer() {
        let info = DomainBootInfo::new(
            2,
            0,
            HYPERVISOR_BACKEND_INTEL_VMX,
            DOMAIN_ROLE_HARDWARE,
            128 * 1024 * 1024,
            0,
            0,
            0x07ff_0000,
            0x1_0000,
            0x1000_0000,
            0x1000_0000,
            0,
            0,
        )
        .with_framebuffer(
            0x1000_0000,
            1024 * 768 * 4,
            1024,
            768,
            1024,
            FRAMEBUFFER_FORMAT_BGR,
        );
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidMemorySize));
    }

    #[test]
    fn pci_device_info_layout_is_fixed() {
        assert_eq!(size_of::<PciDeviceInfo>(), 64);
        assert_eq!(core::mem::align_of::<PciDeviceInfo>(), 4);
    }

    #[test]
    fn pci_device_ownership_states_are_consistent() {
        let mut info = PciDeviceInfo {
            requester: 0x10,
            class: 1,
            subclass: 8,
            state: PCI_DEVICE_STATE_QUARANTINED,
            _reserved0: [0; 3],
            owner_domain: 0,
            flags: PCI_DEVICE_FLAG_CLAIMABLE,
            storage_disk_guid: [0; 16],
            storage_partition_type_guid: [0; 16],
            storage_partition_guid: [0; 16],
        };
        assert!(info.validate());
        info.state = PCI_DEVICE_STATE_CLAIMED_DISABLED;
        info.owner_domain = 2;
        info.flags = PCI_DEVICE_FLAG_EPHEMERAL;
        assert!(info.validate());
        info.owner_domain = 0;
        assert!(!info.validate());
        info.owner_domain = 2;
        info.state = PCI_DEVICE_STATE_ACTIVE;
        assert!(info.validate());
        info.flags = PCI_DEVICE_FLAG_READ_ONLY;
        assert!(info.validate());
        info.flags = PCI_DEVICE_FLAG_PARTITIONED;
        info.storage_disk_guid[0] = 1;
        info.storage_partition_type_guid[0] = 2;
        info.storage_partition_guid[0] = 3;
        assert!(info.validate());
        info.state = PCI_DEVICE_STATE_FIRMWARE_DEFERRED;
        info.owner_domain = 0;
        info.flags = PCI_DEVICE_FLAG_CLAIMABLE;
        info.storage_disk_guid = [0; 16];
        info.storage_partition_type_guid = [0; 16];
        info.storage_partition_guid = [0; 16];
        assert!(info.validate());
    }

    #[test]
    fn pci_device_resource_layout_is_fixed() {
        assert_eq!(size_of::<PciDeviceResource>(), 32);
        let resource = PciDeviceResource {
            requester: 0x10,
            bar_index: 0,
            kind: PCI_RESOURCE_KIND_MMIO,
            flags: PCI_RESOURCE_FLAG_READABLE | PCI_RESOURCE_FLAG_WRITABLE,
            guest_address: 0x1b_0000,
            length: 0x4000,
            _reserved0: 0,
        };
        assert!(resource.validate());
    }

    #[test]
    fn unknown_backend_is_rejected() {
        let mut info = DomainBootInfo::new(
            1,
            0,
            HYPERVISOR_BACKEND_INTEL_VMX,
            DOMAIN_ROLE_SYSTEM,
            4096,
            0,
            0,
            0,
            4096,
            0,
            0,
            0,
            0,
        );
        info.hypervisor_backend = 9;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidBackend));
    }

    #[test]
    fn unaligned_memory_size_is_rejected() {
        let info = DomainBootInfo::new(
            1,
            0,
            HYPERVISOR_BACKEND_INTEL_VMX,
            DOMAIN_ROLE_SYSTEM,
            4097,
            0,
            0,
            0,
            4096,
            0,
            0,
            0,
            0,
        );
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidMemorySize));
    }

    #[test]
    fn unknown_domain_role_is_rejected() {
        let mut info = DomainBootInfo::new(
            1,
            0,
            HYPERVISOR_BACKEND_INTEL_VMX,
            DOMAIN_ROLE_SYSTEM,
            4096,
            0,
            0,
            0,
            4096,
            0,
            0,
            0,
            0,
        );
        info.domain_role = 99;
        assert_eq!(info.validate(), Err(DomainBootInfoError::InvalidRole));
    }

    #[test]
    fn crash_info_layout_and_identity_are_fixed() {
        let info = DomainCrashInfo::new(3, 0x400, 0x4000_0000, 4, 1, DOMAIN_CRASH_STATUS_RESTARTED);
        assert_eq!(size_of::<DomainCrashInfo>(), 48);
        assert!(info.validate());
    }
}

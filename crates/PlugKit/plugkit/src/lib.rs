#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use core::any::type_name;

pub use plugkit_macros::driver;
pub use plugkit_sys::{
    DeviceBus, DeviceBytes, DeviceClass, DeviceId, DeviceName, DevicePath, DeviceProperty,
    DeviceSpec, DeviceString, DmaBuffer, DmaHandle, DomainChannel, DriverDescriptor, InterfaceHandle, Irq,
    IrqEvent, Mmio, MmioHandle, PciConfig, PciConfigHandle, PlugKitDevice, PlugKitError,
    PlugKitEvent, PlugKitResources, PlugKitResult, ProbeResult, device_exists, emit_event,
    log_error, log_info, log_warn, register_device, register_interface, take_events, take_logs,
    unregister_device, unregister_interface,
};

pub mod transfer;
pub mod virtio;

/// PlugKit v2 startup declaration. No transport or handle is embedded in it.
pub struct DomainDescriptor {
    pub protocol: &'static str,
    pub major: u32,
    pub provides: &'static [&'static str],
}

pub trait PlugKitDriver {
    const API_VERSION: u32 = 1;

    fn probe(device: &PlugKitDevice) -> ProbeResult;
    fn start(device: PlugKitDevice, resources: PlugKitResources) -> PlugKitResult<()>;
    fn stop(device: PlugKitDevice) -> PlugKitResult<()>;
}

pub fn driver_descriptor<T: PlugKitDriver>() -> &'static DriverDescriptor {
    let name = type_name::<T>();
    Box::leak(Box::new(DriverDescriptor {
        name,
        type_name: name,
        api_version: T::API_VERSION,
        probe: T::probe,
        start: T::start,
        stop: T::stop,
    }))
}

pub mod prelude {
    pub use crate::{
        DeviceBus, DeviceBytes, DeviceClass, DeviceId, DeviceName, DevicePath, DeviceProperty,
        DeviceSpec, DeviceString, DmaBuffer, DmaHandle, DomainChannel, InterfaceHandle, Irq, IrqEvent, Mmio,
        MmioHandle, PciConfig, PciConfigHandle, PlugKitDevice, PlugKitDriver, PlugKitError,
        PlugKitEvent, PlugKitResources, PlugKitResult, ProbeResult, device_exists, driver,
        driver_descriptor, emit_event, log_error, log_info, log_warn, register_device,
        register_interface, take_events, take_logs, unregister_device, unregister_interface,
    };
}

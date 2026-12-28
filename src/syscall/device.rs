use mnu_abi::status::Error;
use mnu_abi::{DeviceControlRequest, DeviceControlResponse, SUCCESS};

use crate::capability::Capability;
pub fn device_control(
    request_ptr: u64,
    response_ptr: u64,
    authority_ptr: u64,
    authority_len: u64,
) -> u64 {
    let mut name = [0u8; 128];
    if authority_len == 0 {
        return Error::InvalidArgument.into_raw();
    }
    if authority_len > name.len() as u64 {
        return Error::LimitExceeded.into_raw();
    }
    if authority_ptr == 0 || authority_ptr.checked_add(authority_len - 1).is_none() {
        return Error::InvalidAddress.into_raw();
    }
    let name = &mut name[..authority_len as usize];
    if let Err(error) = crate::syscall::copy_from_user_native(authority_ptr, name) {
        return error.into_raw();
    }
    let Ok(authority) = core::str::from_utf8(name) else {
        return Error::InvalidArgument.into_raw();
    };
    control_authorized(request_ptr, response_ptr, authority)
}

fn control_authorized(request_ptr: u64, response_ptr: u64, authority: &str) -> u64 {
    let Some(capability) = Capability::from_str(authority) else {
        return Error::AccessDenied.into_raw();
    };
    if !crate::syscall::security::caller_has_any_capability(&[capability]) {
        return Error::AccessDenied.into_raw();
    }
    let mut request_bytes = [0_u8; core::mem::size_of::<DeviceControlRequest>()];
    if let Err(error) = crate::syscall::copy_from_user_native(request_ptr, &mut request_bytes) {
        return error.into_raw();
    }
    let request = decode_request(&request_bytes);
    if request.reserved0 != 0 {
        return Error::InvalidArgument.into_raw();
    }
    let response = match crate::platform::device_control(
        authority,
        request.operation,
        request.device_id,
        request.arguments,
    ) {
        Ok(response) => DeviceControlResponse {
            status: response.status,
            device_id: response.device_id,
            values: response.values,
        },
        Err(_) => return Error::BackingFailure.into_raw(),
    };
    let bytes = encode_response(response);
    if let Err(error) = crate::syscall::copy_to_user_native(response_ptr, &bytes) {
        return error.into_raw();
    }
    SUCCESS
}

fn decode_request(bytes: &[u8; 40]) -> DeviceControlRequest {
    DeviceControlRequest {
        operation: u16::from_ne_bytes(bytes[0..2].try_into().unwrap()),
        reserved0: u16::from_ne_bytes(bytes[2..4].try_into().unwrap()),
        device_id: u32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
        arguments: core::array::from_fn(|index| {
            let start = 8 + index * 8;
            u64::from_ne_bytes(bytes[start..start + 8].try_into().unwrap())
        }),
    }
}

fn encode_response(response: DeviceControlResponse) -> [u8; 40] {
    let mut bytes = [0_u8; 40];
    bytes[0..4].copy_from_slice(&response.status.to_ne_bytes());
    bytes[4..8].copy_from_slice(&response.device_id.to_ne_bytes());
    for (index, value) in response.values.iter().enumerate() {
        let start = 8 + index * 8;
        bytes[start..start + 8].copy_from_slice(&value.to_ne_bytes());
    }
    bytes
}

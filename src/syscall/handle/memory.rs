//! RAM object Handle adapters.
use super::*;

/// Bound the time spent holding the process lock while amortizing the
/// readable-range check. Each page still needs its own resident usercopy.
/// Return the completed prefix even if backing allocation fails midway.
pub(super) fn try_write_pages(
    memory: &crate::mem::shared_memory::SharedMemory,
    offset: u64,
    address: u64,
    remaining: usize,
) -> Result<usize, (usize, mnu_abi::status::Error)> {
    use crate::mem::vm_object::PAGE_BYTES;
    const MAX_PAGES: usize = 16;

    let Some(table) = crate::syscall::current_user_page_table() else {
        return Ok(0);
    };
    let attempt = |bytes: usize| {
        crate::syscall::with_readable_root(table, address, bytes as u64, || {
            let mut copied = 0;
            while copied < bytes {
                // The syscall checked the file extent, and the readable
                // range check above covered the entire source interval.
                let delta = copied as u64;
                match memory.try_write_resident_page(offset + delta, table, address + delta) {
                    Ok(true) => copied += PAGE_BYTES,
                    Ok(false) => break,
                    Err(error) => return Ok(Err((copied, error))),
                }
            }
            Ok(Ok(copied))
        })
    };
    let bytes = (remaining / PAGE_BYTES).min(MAX_PAGES) * PAGE_BYTES;
    match attempt(bytes) {
        Ok(result) => result,
        // A later mapping can fail admission while this page is readable.
        Err(_) if bytes > PAGE_BYTES => attempt(PAGE_BYTES).unwrap_or(Ok(0)),
        Err(_) => Ok(0),
    }
}

/// Creates backing owned by the caller, not a view into another process.
/// Existing Handle duplication and IPC attachment paths enforce attenuation.
pub fn memory_object_create(length: u64, options: u64) -> u64 {
    use mnu_abi::status::Error;
    if options & !mnu_abi::MEMORY_OBJECT_RESIZABLE != 0 {
        return Error::InvalidArgument.into_raw();
    }
    let process_id = match crate::syscall::security::current_process_id() {
        Some(process) => process,
        None => return Error::NotReady.into_raw(),
    };
    let result = crate::task::with_process_mut(process_id, |process| {
        let maximum_pages = process.resource_limits().max_memory_object_pages as u64;
        let resizable = options & mnu_abi::MEMORY_OBJECT_RESIZABLE != 0;
        let backing = if resizable {
            crate::mem::shared_memory::SharedMemory::new_resizable(length, maximum_pages)
        } else {
            crate::mem::shared_memory::SharedMemory::new(length, maximum_pages)
        };
        let memory = Arc::try_new(backing?).map_err(|_| Error::ResourceUnavailable)?;
        let object = KernelObject::VmObject(
            Arc::try_new(crate::mem::vm_object::VmObject::shared_memory(memory))
                .map_err(|_| Error::ResourceUnavailable)?,
        );
        let mut rights = HandleRights::READ
            .union(HandleRights::WRITE)
            .union(HandleRights::MAP)
            .union(HandleRights::DUPLICATE)
            .union(HandleRights::TRANSFER);
        if resizable {
            rights = rights.union(HandleRights::CONTROL);
        }
        process
            .object_handles_mut()
            .insert(ObjectHandleEntry::new(object, rights))
            .map(|handle| handle.raw() as u64)
            .ok_or(Error::ResourceUnavailable)
    })
    .unwrap_or(Err(Error::NotReady));
    result.unwrap_or_else(Error::into_raw)
}

pub fn memory_object_length(raw: u64) -> u64 {
    use mnu_abi::status::Error;
    // A reader may inspect the extent without receiving mapping authority.
    // Retain the object and its rights together, before inspecting its backing.
    let (object, rights) = match object_with_rights_native(raw, HandleRights::empty()) {
        Ok(reference) => reference,
        Err(error) => return error.into_raw(),
    };
    if !rights.contains(HandleRights::READ) && !rights.contains(HandleRights::MAP) {
        return Error::AccessDenied.into_raw();
    }
    match object {
        KernelObject::VmObject(object) => object
            .memory_length()
            .unwrap_or_else(|| Error::InvalidArgument.into_raw()),
        _ => Error::InvalidArgument.into_raw(),
    }
}

pub fn memory_object_resize(raw: u64, length: u64) -> u64 {
    use mnu_abi::status::Error;
    // Resolve and retain the resource before acquiring the mapping lock. Never
    // use a foreign PID/FD or hold a caller-table guard across global resize.
    match object_native(raw, HandleRights::CONTROL) {
        Ok(KernelObject::VmObject(object)) => object
            .resize_memory(length)
            .err()
            .map(Error::into_raw)
            .unwrap_or(SUCCESS),
        Ok(_) => Error::InvalidArgument.into_raw(),
        Err(error) => error.into_raw(),
    }
}

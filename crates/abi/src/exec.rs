//! Process creation metadata shared by mnu and its user space.

/// Maximum input retained by the current owned-image snapshot mechanism.
/// This is a native resource bound, independent of image format, application
/// identity and userspace address-space policy. Allocation remains fallible.
pub const MAX_CAPTURED_IMAGE_BYTES: usize = 256 * 1024 * 1024;

/// Structured application identity fields supplied by the trusted launcher.
pub const APPLICATION_PACKAGE_ID_PREFIX: &str = "__MNU_EXEC_ID_PACKAGE=";
pub const APPLICATION_DEVELOPER_ID_PREFIX: &str = "__MNU_EXEC_ID_DEVELOPER=";
pub const APPLICATION_SUBJECT_KEY_ID_PREFIX: &str = "__MNU_EXEC_ID_SUBJECT_KEY=";
pub const APPLICATION_PROVENANCE_PREFIX: &str = "__MNU_EXEC_ID_PROVENANCE=";
/// SHA-256 of the exact executable bytes approved for an in-place exec.
pub const EXECUTABLE_DIGEST_PREFIX: &str = "__MNU_EXEC_FILE_SHA256=";
/// Purpose and execution class bound to a one-shot kernel authorization.
pub const EXEC_AUTHORIZATION_KIND_PREFIX: &str = "__MNU_EXEC_AUTH_KIND=";
pub const EXEC_AUTHORIZATION_CLASS_PREFIX: &str = "__MNU_EXEC_AUTH_CLASS=";
pub const EXEC_AUTHORIZATION_KIND_IMAGE_REPLACE: &str = "image-replace";
/// Install launcher-selected ordinary authority only with the new image.
/// Requires the exact measured target image revision, including initial 0.
/// Issuing this permit never grants authority to the running target or its parent.
pub const EXEC_AUTHORIZATION_KIND_IMAGE_INSTALL: &str = "image-install";
pub const EXEC_AUTHORIZATION_IMAGE_REVISION_PREFIX: &str = "__MNU_EXEC_IMAGE_REVISION=";
/// Keep the requester's application identity and current ordinary grants.
/// The broker supplies only kind, unprivileged class and exact image digest;
/// native authorities are cleared, as for every unprivileged replacement.
pub const EXEC_AUTHORIZATION_KIND_IMAGE_REPLACE_INHERIT: &str = "image-replace-inherit";
/// Create from an owned captured image within the current security domain.
/// The native layer captures the requester's measurement and ordinary grants;
/// no caller-supplied digest, identity override or native authority is accepted.
pub const EXEC_AUTHORIZATION_KIND_SPAWN_INHERIT: &str = "spawn-inherit";
/// Measured new image with grants bounded by the requester's authority.
pub const EXEC_AUTHORIZATION_KIND_SPAWN_IMAGE: &str = "spawn-image";
pub const EXEC_AUTHORIZATION_KIND_SPAWN: &str = "spawn";

/// Kernel privilege requested by a manifest-based exec syscall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum ExecutionClass {
    Privileged = 2,
    Unprivileged = 3,
}

impl ExecutionClass {
    /// Values 1 and 4 through 6 are accepted for compatibility with the old
    /// role-based wire format. Their product meaning is not interpreted.
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            1 | 2 => Some(Self::Privileged),
            3..=6 => Some(Self::Unprivileged),
            _ => None,
        }
    }

    pub const fn as_raw(self) -> u64 {
        self as u64
    }
}

#[cfg(test)]
mod tests {
    use super::ExecutionClass;

    #[test]
    fn execution_classes_accept_current_and_legacy_values() {
        assert_eq!(
            ExecutionClass::from_raw(1),
            Some(ExecutionClass::Privileged)
        );
        assert_eq!(
            ExecutionClass::from_raw(2),
            Some(ExecutionClass::Privileged)
        );
        for raw in 3..=6 {
            assert_eq!(
                ExecutionClass::from_raw(raw),
                Some(ExecutionClass::Unprivileged)
            );
        }
        assert_eq!(ExecutionClass::Privileged.as_raw(), 2);
        assert_eq!(ExecutionClass::Unprivileged.as_raw(), 3);
        assert_eq!(ExecutionClass::from_raw(0), None);
        assert_eq!(ExecutionClass::from_raw(7), None);
    }
}

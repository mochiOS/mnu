//! 実行許可のメタデータを公開前に一度だけ検証する。
use super::*;
use crate::task::process::{ApplicationProvenance, PendingExecKind};
use mnu_abi::status::Error;

pub(super) struct Explicit<'a> {
    pub package: &'a str,
    pub developer: &'a str,
    pub subject_key: [u8; 32],
    pub provenance: ApplicationProvenance,
    pub executable_digest: [u8; 32],
    pub authorization_kind: PendingExecKind,
    pub execution_class: ExecutionClass,
}

pub(super) enum Request<'a> {
    InheritSpawn,
    InheritReplace { digest: [u8; 32] },
    Explicit(Explicit<'a>),
}

#[derive(Default)]
struct Fields<'a> {
    package: Option<&'a str>,
    developer: Option<&'a str>,
    subject_key: Option<[u8; 32]>,
    provenance: Option<ApplicationProvenance>,
    executable_digest: Option<[u8; 32]>,
    authorization_kind: Option<PendingExecKind>,
    inherit_security: bool,
    execution_class: Option<ExecutionClass>,
    image_revision: Option<u64>,
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::InvalidArgument);
    }
    *slot = Some(value);
    Ok(())
}

fn parse_kind(value: &str) -> Result<(PendingExecKind, bool), Error> {
    use PendingExecKind::*;
    let kind = match value {
        EXEC_AUTHORIZATION_KIND_IMAGE_REPLACE => ImageReplace,
        EXEC_AUTHORIZATION_KIND_IMAGE_INSTALL => ImageInstall { image_revision: 0 },
        EXEC_AUTHORIZATION_KIND_IMAGE_REPLACE_INHERIT => return Ok((ImageReplace, true)),
        EXEC_AUTHORIZATION_KIND_SPAWN_INHERIT => return Ok((SpawnInherit, true)),
        EXEC_AUTHORIZATION_KIND_SPAWN_IMAGE => SpawnImage,
        EXEC_AUTHORIZATION_KIND_SPAWN => Spawn,
        _ => return Err(Error::InvalidArgument),
    };
    Ok((kind, false))
}

fn read_field<'a>(fields: &mut Fields<'a>, item: &'a str) -> Result<(), Error> {
    if let Some(value) = item.strip_prefix(APPLICATION_PACKAGE_ID_PREFIX) {
        return set_once(&mut fields.package, value);
    }
    if let Some(value) = item.strip_prefix(APPLICATION_DEVELOPER_ID_PREFIX) {
        return set_once(&mut fields.developer, value);
    }
    if let Some(value) = item.strip_prefix(APPLICATION_SUBJECT_KEY_ID_PREFIX) {
        let key = decode_subject_key_id(value).ok_or(Error::InvalidArgument)?;
        return set_once(&mut fields.subject_key, key);
    }
    if let Some(value) = item.strip_prefix(APPLICATION_PROVENANCE_PREFIX) {
        let provenance = match value {
            "built-in" => ApplicationProvenance::BuiltIn,
            "verified-package" => ApplicationProvenance::VerifiedPackage,
            "development" => ApplicationProvenance::Development,
            _ => return Err(Error::InvalidArgument),
        };
        return set_once(&mut fields.provenance, provenance);
    }

    if let Some(value) = item.strip_prefix(EXECUTABLE_DIGEST_PREFIX) {
        let digest = decode_subject_key_id(value).ok_or(Error::InvalidArgument)?;
        return set_once(&mut fields.executable_digest, digest);
    }
    if let Some(value) = item.strip_prefix(EXEC_AUTHORIZATION_KIND_PREFIX) {
        let (kind, inherit) = parse_kind(value)?;
        set_once(&mut fields.authorization_kind, kind)?;
        fields.inherit_security = inherit;
        return Ok(());
    }
    if let Some(value) = item.strip_prefix(EXEC_AUTHORIZATION_IMAGE_REVISION_PREFIX) {
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidArgument);
        }
        let revision = value.parse::<u64>().map_err(|_| Error::InvalidArgument)?;
        return set_once(&mut fields.image_revision, revision);
    }
    if let Some(value) = item.strip_prefix(EXEC_AUTHORIZATION_CLASS_PREFIX) {
        let class = match value {
            "privileged" => ExecutionClass::Privileged,
            "unprivileged" => ExecutionClass::Unprivileged,
            _ => return Err(Error::InvalidArgument),
        };
        return set_once(&mut fields.execution_class, class);
    }
    Err(Error::InvalidArgument)
}

pub(super) fn parse(identity_items: &[String], caps_total_len: u64) -> Result<Request<'_>, Error> {
    let mut fields = Fields::default();
    for item in identity_items {
        read_field(&mut fields, item)?;
    }

    let Fields {
        package,
        developer,
        subject_key,
        provenance,
        executable_digest,
        authorization_kind,
        inherit_security,
        execution_class,
        image_revision,
    } = fields;

    if inherit_security {
        let inherited_spawn = authorization_kind == Some(PendingExecKind::SpawnInherit);
        if identity_items.len() != if inherited_spawn { 2 } else { 3 }
            || caps_total_len != 0
            || execution_class != Some(ExecutionClass::Unprivileged)
        {
            return Err(Error::InvalidArgument);
        }
        if inherited_spawn == executable_digest.is_some() {
            return Err(Error::InvalidArgument);
        }
        return match executable_digest {
            Some(digest) => Ok(Request::InheritReplace { digest }),
            None => Ok(Request::InheritSpawn),
        };
    }
    let (
        Some(package),
        Some(developer),
        Some(subject_key),
        Some(provenance),
        Some(executable_digest),
        Some(authorization_kind),
        Some(execution_class),
    ) = (
        package,
        developer,
        subject_key,
        provenance,
        executable_digest,
        authorization_kind,
        execution_class,
    )
    else {
        return Err(Error::InvalidArgument);
    };
    if !valid_security_identity(package) || !valid_security_identity(developer) {
        return Err(Error::InvalidArgument);
    }
    let authorization_kind = match (authorization_kind, image_revision) {
        (PendingExecKind::ImageInstall { .. }, Some(image_revision))
            if execution_class == ExecutionClass::Unprivileged =>
        {
            PendingExecKind::ImageInstall { image_revision }
        }
        (PendingExecKind::ImageInstall { .. }, _) | (_, Some(_)) => {
            return Err(Error::InvalidArgument);
        }
        (kind, None) => kind,
    };
    Ok(Request::Explicit(Explicit {
        package,
        developer,
        subject_key,
        provenance,
        executable_digest,
        authorization_kind,
        execution_class,
    }))
}

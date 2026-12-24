//! 実行イメージの不変の出所とネイティブ権限の上限を記録する。
//! この記録を持つだけでは権限を得られない。

use super::process::{ApplicationIdentity, PendingExecKind, PendingExecSecurity};
use super::{PrivilegeLevel, Process};
use crate::capability::{CapabilitySet, KernelAuthoritySet};

#[derive(Clone)]
pub struct ImageOrigin {
    identity: ApplicationIdentity,
    digest: [u8; 32],
    capabilities: CapabilitySet,
    kernel_authorities: KernelAuthoritySet,
    privilege: PrivilegeLevel,
}

impl ImageOrigin {
    /// 計測値や識別情報が存在しない場合と、複製のためのメモリ確保に失敗した場合を区別する。
    /// 後者を未計測のイメージとして扱ってはならない。
    pub fn capture(process: &Process) -> Result<Option<Self>, mnu_abi::status::Error> {
        let Some(identity) = process.application_identity() else {
            return Ok(None);
        };
        let Some(digest) = process.image_digest() else {
            return Ok(None);
        };
        Ok(Some(Self {
            identity: identity.try_clone()?,
            digest,
            capabilities: process.capabilities().try_clone()?,
            kernel_authorities: process.kernel_authorities().try_clone()?,
            privilege: process.privilege(),
        }))
    }

    /// 変更可能な実行中のイメージを署名済みの新規実行ファイルとして扱い、権限を拡大させない。
    /// 元の計測値と識別情報を確認し、取得時点で実際に持っていた権限の範囲に制限する。
    pub fn permits(&self, authorization: &PendingExecSecurity) -> bool {
        matches!(
            authorization.kind,
            PendingExecKind::Spawn | PendingExecKind::SpawnInherit
        ) && authorization.identity == self.identity
            && authorization.executable_digest == self.digest
            && authorization.capabilities.is_subset_of(&self.capabilities)
            && authorization
                .kernel_authorities
                .is_subset_of(&self.kernel_authorities)
            && (authorization.execution_class == mnu_abi::exec::ExecutionClass::Unprivileged
                || self.privilege != PrivilegeLevel::User)
    }
}

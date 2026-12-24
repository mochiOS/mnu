use mnu_abi::process_image::StartupImage;

/// カーネル内部の起動機構。ユーザー側のラベルや実行識別子では
/// 初期起動権限を選択できず、スケジューリングや復帰の挙動も変更できない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ImageLaunch<'a> {
    Bootstrap(Option<StartupImage<'a>>),
    /// 起動許可と照合済みのカーネル所有バイト列のダイジェスト。
    Created(StartupImage<'a>, [u8; 32]),
}

impl<'a> ImageLaunch<'a> {
    pub(super) fn is_bootstrap(self) -> bool {
        matches!(self, Self::Bootstrap(_))
    }

    pub(super) fn startup(self) -> Option<StartupImage<'a>> {
        match self {
            Self::Bootstrap(startup) => startup,
            Self::Created(startup, _) => Some(startup),
        }
    }
}

/// イメージの権限をすべて明示し、暗黙の権限には依存しない。
pub(super) struct LaunchSecurity {
    pub capabilities: crate::capability::CapabilitySet,
    pub authorities: crate::capability::KernelAuthoritySet,
    pub privilege: crate::task::PrivilegeLevel,
    pub application_identity: Option<crate::task::process::ApplicationIdentity>,
}

/// イメージ構築に必要な引数とその組み合わせを一つの記述にまとめる。
pub(super) struct PreparedLaunch<'a> {
    pub data: &'a [u8],
    pub process_name: &'a str,
    pub exec_path: &'a str,
    pub security: LaunchSecurity,
    pub inherited_handles: &'a [super::InheritedHandleGrant],
    pub inherited_values: &'a [super::InheritedValueSpec],
    pub launch: ImageLaunch<'a>,
}

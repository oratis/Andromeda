//! The message catalog (T10 §4.9).
//!
//! Every human-readable line of the v2 commands is a [`Msg`] variant; each
//! language file renders all of them with an exhaustive `match`, so a message
//! missing from a language does not compile. JSON output, error codes, audit
//! event names, command and flag names are never localized.

mod en;

/// Display language of human-readable output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Lang {
    #[default]
    En,
}

/// A user's identity as the CLI can describe it. Rendered by each
/// language file, never by `Display`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Who {
    pub(crate) uid: Option<u32>,
    pub(crate) user: Option<String>,
}

/// How the calling user stands with the `andromeda-operators` group, as far
/// as the local account files tell (T10 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Membership {
    /// Not a member, or the group does not exist here.
    NotMember,
    /// Listed as a member, but this login session started before that:
    /// the process does not carry the group yet.
    NeedsRelogin,
    /// The process already carries the group: the daemon has not seen the
    /// change yet (it caches memberships for 60 s, T04 §4.4) or resolves
    /// accounts from another database.
    Active,
}

/// Every human-readable message of the v2 commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Msg {
    /// 401 `principal_unknown`, explained with the local identity (T10 §4.3).
    PrincipalUnknown { who: Who, membership: Membership },
    /// 403: the caller was identified as `tool`.
    NeedsOperatorTool { who: Who },
    /// 403: the caller was identified as `harness`.
    NeedsOperatorHarness { who: Who },
    /// 403 for an operator without a stated reason: the endpoint belongs to
    /// another principal (the harness, the host app).
    OperatorNotAllowed,
    /// 403 with `details.reason`: the daemon's own reason, explained when
    /// the CLI knows it (F04 §6.2.2 `agent_surface`).
    Refused {
        reason: String,
        evidence: Option<String>,
    },
    /// 403 for any other principal.
    NeedsOperatorOther { principal: String, who: Who },
    /// 403 `ring0_immutable`.
    Ring0Immutable,
    /// 503 `stopped`, with when and by whom when the daemon says.
    Stopped {
        since: Option<String>,
        by: Option<String>,
    },
    /// The daemon's own message, appended to an explanation.
    DaemonSaid { message: String },
    /// `andromeda whoami`.
    WhoamiLine {
        principal: String,
        uid: Option<u32>,
        listener: Option<String>,
    },
    /// `andromeda version`, CLI part.
    VersionCli {
        version: &'static str,
        commit: &'static str,
        target: &'static str,
    },
    /// `andromeda version`, daemon part.
    VersionDaemon { version: String },
    /// `andromeda version` when the daemon cannot be reached.
    VersionDaemonUnreachable,
    /// `andromeda version` when the daemon speaks another API version.
    VersionDaemonMismatch { found: Option<String> },
    /// `andromeda version` when the daemon refused (401/403).
    VersionDaemonRefused { status: u16 },
    /// `andromeda version` when the daemon answered something else.
    VersionDaemonFailed,
}

impl Msg {
    pub(crate) fn render(&self, lang: Lang) -> String {
        match lang {
            Lang::En => en::render(self),
        }
    }
}

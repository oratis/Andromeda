//! The message catalog (T10 §4.9).
//!
//! Every human-readable line of the v2 commands is a [`Msg`] variant; each
//! language file renders all of them with an exhaustive `match`, so a message
//! missing from a language does not compile. JSON output, error codes, audit
//! event names, command and flag names are never localized.

mod en;

use std::fmt;

/// Display language of human-readable output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Lang {
    #[default]
    En,
}

/// A user's identity as the CLI can describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Who {
    pub(crate) uid: Option<u32>,
    pub(crate) user: Option<String>,
}

impl fmt::Display for Who {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.uid, &self.user) {
            (Some(uid), Some(user)) => write!(formatter, "uid={uid}({user})"),
            (Some(uid), None) => write!(formatter, "uid={uid}"),
            (None, _) => formatter.write_str("an unknown uid"),
        }
    }
}

/// Every human-readable message of the v2 commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Msg {
    /// 401 `principal_unknown`, explained with the local identity (T10 §4.3).
    PrincipalUnknown { who: Who },
    /// 403: the caller was identified as `tool`.
    NeedsOperatorTool { who: Who },
    /// 403: the caller was identified as `harness`.
    NeedsOperatorHarness { who: Who },
    /// 403 for an operator: the endpoint belongs to the harness.
    OperatorNotAllowed,
    /// 403 for any other principal.
    NeedsOperatorOther { principal: String, who: Who },
    /// 403 `ring0_immutable`.
    Ring0Immutable,
    /// 503 `stopped`.
    Stopped,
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
    /// `andromeda version` when the daemon cannot be asked.
    VersionDaemonUnreachable,
}

impl Msg {
    pub(crate) fn render(&self, lang: Lang) -> String {
        match lang {
            Lang::En => en::render(self),
        }
    }
}

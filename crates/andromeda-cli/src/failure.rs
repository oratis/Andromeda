//! Failures and exit codes (T10 §4.3, §4.4).
//!
//! | code | meaning |
//! |---|---|
//! | 0 | success |
//! | 1 | runtime failure: I/O, unparsable response, version mismatch, 500 |
//! | 2 | usage error (clap); `gate pre`'s "block" is also 2 |
//! | 3 | `andromedad` unreachable |
//! | 4 | principal not allowed: 401, 403 `forbidden` |
//! | 5 | refused by policy or needs approval first |
//! | 6 | conflict (409) |
//! | 7 | not found (404) |
//! | 8 | a check failed (`doctor`, `audit verify`, `keys test`) |
//! | 9 | emergency stop, or budget exhausted (429) |

use serde_json::Value;

use crate::client::{Client, ClientError, Method};
use crate::messages::{Code, Membership, Msg, Step, Who};
use crate::output::{Output, sanitize, sanitize_line};

pub(crate) mod exit {
    pub(crate) const RUNTIME: u8 = 1;
    pub(crate) const USAGE: u8 = 2;
    pub(crate) const UNREACHABLE: u8 = 3;
    pub(crate) const PRINCIPAL: u8 = 4;
    pub(crate) const POLICY: u8 = 5;
    pub(crate) const CONFLICT: u8 = 6;
    pub(crate) const NOT_FOUND: u8 = 7;
    pub(crate) const CHECK_FAILED: u8 = 8;
    pub(crate) const STOPPED: u8 = 9;
}

/// A command's failure: what to print and how to exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliError {
    pub(crate) exit: u8,
    /// Wire error code when the daemon gave one.
    pub(crate) code: Option<String>,
    pub(crate) message: String,
    pub(crate) causes: Vec<String>,
}

/// So an explained failure can travel through `Box<dyn Error>` (the `task`
/// paths) and be recovered whole by downcasting.
impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl CliError {
    pub(crate) fn runtime(message: impl Into<String>) -> Self {
        Self {
            exit: exit::RUNTIME,
            code: None,
            message: message.into(),
            causes: Vec::new(),
        }
    }

    /// From any error, exit 1, with its `source()` chain.
    pub(crate) fn from_error(error: &(dyn std::error::Error + 'static)) -> Self {
        let mut causes = Vec::new();
        let mut source = error.source();
        while let Some(cause) = source {
            causes.push(cause.to_string());
            source = cause.source();
        }
        Self {
            exit: exit::RUNTIME,
            code: None,
            message: error.to_string(),
            causes,
        }
    }

    /// From a control-interface failure, with the documented exit code and
    /// an explanation from the catalog (T10 §4.9): for 401/403, who the
    /// caller was taken for; for any other daemon error, what its code
    /// means, with the daemon's own message appended.
    pub(crate) fn from_client(error: &ClientError, client: &Client, output: Output) -> Self {
        let exit = exit_code(error);
        let code = error.code().map(str::to_owned);
        let message = match explain(error, client) {
            Some(explanation) => {
                let daemon = daemon_message(error)
                    .map(|message| format!(" {}", output.render(&Msg::DaemonSaid { message })))
                    .unwrap_or_default();
                // The explanation can carry daemon text (a code, a reason).
                format!("{}{daemon}", sanitize(&output.render(&explanation)))
            }
            None => sanitize(&output.render(&local_message(error))),
        };
        Self {
            exit,
            code,
            message,
            causes: Vec::new(),
        }
    }
}

/// A failure that has no daemon error code, as the catalog says it.
pub(crate) fn local_message(error: &ClientError) -> Msg {
    match error {
        ClientError::SocketMissing { path } => Msg::SocketMissing {
            path: path.display().to_string(),
        },
        ClientError::NotListening { path } => Msg::NotListening {
            path: path.display().to_string(),
        },
        ClientError::Connect { target, source } => Msg::ConnectFailed {
            target: target.clone(),
            error: source.to_string(),
        },
        ClientError::Timeout { target, action } => Msg::TimedOut {
            target: target.clone(),
            step: Step::of(action),
        },
        ClientError::Transport {
            target,
            action,
            source,
        } => Msg::TransportFailed {
            target: target.clone(),
            step: Step::of(action),
            error: source.to_string(),
        },
        ClientError::Response(detail) => Msg::UnreadableResponse {
            detail: detail.clone(),
        },
        ClientError::Request(detail) => Msg::InvalidRequest {
            detail: detail.clone(),
        },
        ClientError::EmptyResponse { target } => Msg::ClosedWithoutAnswer {
            target: target.clone(),
        },
        ClientError::StreamInterrupted { target, reason } => Msg::StreamInterrupted {
            target: target.clone(),
            reason: reason.clone(),
        },
        ClientError::VersionMismatch { target, found } => Msg::ApiVersionMismatch {
            target: target.clone(),
            found: found.clone(),
        },
        ClientError::Http(failure) => Msg::HttpFailed {
            request: failure.request.clone(),
            status: failure.status,
            code: failure.code.clone(),
        },
    }
}

/// The exit code of a control-interface failure (T10 §4.4, 00 §4.4). A
/// connection closed without an answer counts as unreachable: the daemon
/// went away mid-request.
pub(crate) fn exit_code(error: &ClientError) -> u8 {
    if error.may_be_restart() {
        return exit::UNREACHABLE;
    }
    let Some(status) = error.status() else {
        return exit::RUNTIME;
    };
    let code = error.code();
    if code.is_some_and(|code| POLICY_CODES.contains(&code)) {
        return exit::POLICY;
    }
    match status {
        401 | 403 => exit::PRINCIPAL,
        404 => exit::NOT_FOUND,
        409 => exit::CONFLICT,
        429 => exit::STOPPED,
        503 if code == Some("stopped") => exit::STOPPED,
        _ => exit::RUNTIME,
    }
}

/// Codes that mean "refused by policy or needs approval first" (exit 5).
const POLICY_CODES: [&str; 6] = [
    "ring0_immutable",
    "exec_not_authorized",
    "approval_required",
    "posture_violation",
    "action_mismatch",
    "authorization_stale",
];

/// Whether a code means "refused by policy or needs approval first" (exit
/// 5), as for an HTTP failure carrying it.
pub(crate) fn is_policy_code(code: &str) -> bool {
    POLICY_CODES.contains(&code)
}

fn daemon_message(error: &ClientError) -> Option<String> {
    match error {
        ClientError::Http(failure) => failure.message.as_deref().map(sanitize),
        _ => None,
    }
}

/// Explains a daemon error. For 401 and 403 `forbidden`, says who the caller
/// was taken for and what to do (T10 §4.3): a 403 that states
/// `details.reason` is explained by that reason; otherwise `GET
/// /v2/whoami` tells who the daemon saw. A 401 is explained from the local
/// identity and group files. Every other code of 00 §4.4 has its own
/// message; an unknown code, or none, names the request and status. `None`
/// only for a failure with no HTTP status.
fn explain(error: &ClientError, client: &Client) -> Option<Msg> {
    let ClientError::Http(failure) = error else {
        return None;
    };
    let detail = |key: &str| {
        failure
            .details
            .as_ref()
            .and_then(|details| details.get(key))
            .and_then(Value::as_str)
            .map(sanitize_line)
    };
    let reason = detail("reason");
    let message = match (failure.status, failure.code.as_deref()) {
        (401, _) => {
            let who = local_who();
            let membership = who.uid.map_or(Membership::NotMember, |uid| {
                operator_membership(uid, who.user.as_deref())
            });
            Msg::PrincipalUnknown { who, membership }
        }
        (403, Some("ring0_immutable")) => Msg::Ring0Immutable,
        (503, Some("stopped")) => Msg::Stopped {
            since: detail("since"),
            by: detail("by"),
        },
        (503, Some("apply_unavailable")) => Msg::ApplyUnavailable {
            reason,
            part: detail("part"),
        },
        (403, Some("forbidden") | None) if reason.is_some() => Msg::Refused {
            reason: reason.unwrap_or_default(),
            evidence: detail("evidence"),
        },
        (403, Some("forbidden") | None) => {
            let Some(principal) =
                client
                    .send(Method::Get, "/v2/whoami", None)
                    .ok()
                    .and_then(|whoami| {
                        let principal = whoami.get("principal")?.as_str()?.to_owned();
                        Some((principal, whoami))
                    })
            else {
                return Some(local_message(error));
            };
            let (principal, whoami) = principal;
            let uid = whoami
                .get("uid")
                .and_then(serde_json::Value::as_u64)
                .and_then(|uid| u32::try_from(uid).ok());
            let who = Who {
                uid,
                user: uid.and_then(user_name),
            };
            match principal.as_str() {
                "tool" => Msg::NeedsOperatorTool { who },
                "harness" => Msg::NeedsOperatorHarness { who },
                "operator" => Msg::OperatorNotAllowed,
                other => Msg::NeedsOperatorOther {
                    principal: sanitize(other),
                    who,
                },
            }
        }
        // A plain nested match: `if let` guards need a newer Rust than the
        // declared rust-version (1.88).
        (_, Some(code)) => match Code::parse(code) {
            Some(code) => Msg::Code { code },
            None => local_message(error),
        },
        _ => local_message(error),
    };
    Some(message)
}

/// The calling process's identity, for a 401 the daemon cannot explain:
/// the effective UID, which is what the daemon reads from the socket.
pub(crate) fn local_who() -> Who {
    let uid = rustix::process::geteuid().as_raw();
    Who {
        uid: Some(uid),
        user: user_name(uid),
    }
}

/// Where `uid` stands with `andromeda-operators` according to the local
/// files and this process's groups. Only decorates a message.
pub(crate) fn operator_membership(uid: u32, user: Option<&str>) -> Membership {
    let Ok(groups) = std::fs::read_to_string("/etc/group") else {
        return Membership::NotMember;
    };
    let mut process: Vec<u32> = rustix::process::getgroups()
        .unwrap_or_default()
        .into_iter()
        .map(rustix::process::Gid::as_raw)
        .collect();
    process.push(rustix::process::getegid().as_raw());
    membership_in(&groups, primary_gid(uid), user, &process)
}

/// The decision of [`operator_membership`], on given file contents.
fn membership_in(
    groups: &str,
    primary: Option<u32>,
    user: Option<&str>,
    process: &[u32],
) -> Membership {
    let Some((gid, members)) = groups.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == "andromeda-operators").then_some(())?;
        let gid = fields.nth(1)?.parse::<u32>().ok()?;
        Some((gid, fields.next().unwrap_or_default().to_owned()))
    }) else {
        return Membership::NotMember;
    };
    if process.contains(&gid) {
        return Membership::Active;
    }
    let listed = user.is_some_and(|user| members.split(',').any(|member| member.trim() == user));
    if listed || primary == Some(gid) {
        Membership::NeedsRelogin
    } else {
        Membership::NotMember
    }
}

/// The primary group of `uid` in `/etc/passwd`.
fn primary_gid(uid: u32) -> Option<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let entry_uid = fields.nth(2)?.parse::<u32>().ok()?;
        (entry_uid == uid).then(|| fields.next()?.parse::<u32>().ok())?
    })
}

/// Best-effort user name from `/etc/passwd`. Directory services are not
/// consulted: this only decorates a message.
pub(crate) fn user_name(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let entry_uid = fields.nth(1)?.parse::<u32>().ok()?;
        (entry_uid == uid && !name.is_empty()).then(|| name.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde_json::{Value, json};

    use super::*;
    use crate::client::HttpFailure;
    use crate::client::testing::SocketServer;

    fn http(status: u16, code: Option<&str>) -> ClientError {
        ClientError::Http(Box::new(HttpFailure {
            target: "/run/andromeda/andromedad.sock".into(),
            request: "POST /v2/x".into(),
            status,
            code: code.map(str::to_owned),
            message: Some("from the daemon".into()),
            details: None,
        }))
    }

    /// 00 §4.4 → T10 §4.4, row by row.
    #[test]
    fn every_wire_error_maps_to_its_exit_code() {
        for (status, code, expected) in [
            (400, "bad_request", 1),
            (401, "principal_unknown", 4),
            (403, "forbidden", 4),
            (403, "host_managed", 4),
            (403, "ring0_immutable", 5),
            (403, "exec_not_authorized", 5),
            (404, "not_found", 7),
            (404, "generation_unknown", 7),
            (409, "already_exists", 6),
            (409, "revision_conflict", 6),
            (409, "generation_conflict", 6),
            (409, "approval_digest_mismatch", 6),
            (409, "nothing_to_roll_back", 6),
            (409, "drift_pending", 6),
            (409, "recovery_pending", 6),
            (422, "invalid_task", 1),
            (422, "invalid_change", 1),
            (422, "approval_required", 5),
            (422, "secret_missing", 1),
            (422, "provider_unknown", 1),
            (422, "posture_violation", 5),
            (422, "action_mismatch", 5),
            (422, "authorization_stale", 5),
            (422, "package_failed", 1),
            (429, "budget_exhausted", 9),
            (429, "limit_exceeded", 9),
            (503, "stopped", 9),
            (503, "sandbox_unavailable", 1),
            (503, "tool_home_unavailable", 1),
            (503, "apply_unavailable", 1),
            (503, "storage_unavailable", 1),
            (500, "internal_error", 1),
        ] {
            assert_eq!(
                exit_code(&http(status, Some(code))),
                expected,
                "{status} {code}"
            );
        }
        assert_eq!(exit_code(&http(403, None)), 4);
    }

    #[test]
    fn group_membership_is_read_from_the_group_file_and_the_process() {
        let groups = "root:x:0:\nandromeda-operators:x:990:alice, bob\nlisa:x:951:\n";
        assert_eq!(
            membership_in(groups, Some(1000), Some("carol"), &[1000]),
            Membership::NotMember
        );
        assert_eq!(
            membership_in(groups, Some(1000), Some("bob"), &[1000]),
            Membership::NeedsRelogin
        );
        assert_eq!(
            membership_in(groups, Some(990), None, &[1000]),
            Membership::NeedsRelogin,
            "a primary group counts"
        );
        assert_eq!(
            membership_in(groups, Some(1000), Some("alice"), &[1000, 990]),
            Membership::Active
        );
        assert_eq!(
            membership_in("wheel:x:10:alice\n", None, Some("alice"), &[10]),
            Membership::NotMember
        );
    }

    #[test]
    fn the_401_advice_fits_the_membership() {
        let render = |user: Option<&str>, membership| {
            Output::default().render(&Msg::PrincipalUnknown {
                who: Who {
                    uid: Some(1002),
                    user: user.map(str::to_owned),
                },
                membership,
            })
        };
        let text = render(Some("alice"), Membership::NotMember);
        assert!(
            text.contains("usermod -aG andromeda-operators alice"),
            "{text}"
        );
        let text = render(None, Membership::NotMember);
        assert!(
            !text.contains("usermod") && text.contains("uid=1002"),
            "usermod does not take a numeric uid: {text}"
        );
        let text = render(Some("alice"), Membership::NeedsRelogin);
        assert!(
            !text.contains("usermod") && text.contains("log in again"),
            "{text}"
        );
        let text = render(Some("alice"), Membership::Active);
        assert!(
            !text.contains("usermod") && text.contains("60 seconds"),
            "{text}"
        );
    }

    /// 00 §4.4 `apply_unavailable` (T08): explained by `details.reason`;
    /// exit 1 like the other 5xx; an unknown reason is shown escaped.
    #[test]
    fn apply_unavailable_is_explained_by_its_reason() {
        let unavailable = |reason: Option<&str>| {
            ClientError::Http(Box::new(HttpFailure {
                target: "/x".into(),
                request: "POST /v2/changes/c/apply".into(),
                status: 503,
                code: Some("apply_unavailable".into()),
                message: Some("cannot apply now".into()),
                details: reason.map(|reason| json!({"reason": reason})),
            }))
        };
        let client = Client::unix("/nonexistent/andromedad.sock");
        let explain =
            |reason| CliError::from_client(&unavailable(reason), &client, Output::default());
        let not_wired = explain(Some("not_wired"));
        assert_eq!(not_wired.exit, 1);
        assert!(
            not_wired.message.contains("cannot apply changes yet"),
            "{}",
            not_wired.message
        );
        assert!(
            !not_wired.message.contains("shortly"),
            "{}",
            not_wired.message
        );
        let not_ready = explain(Some("components_not_ready"));
        assert!(
            not_ready.message.contains("Apply it again shortly"),
            "{}",
            not_ready.message
        );
        let odd = explain(Some("odd\u{1b}[2J"));
        assert!(
            odd.message.contains("(reason: odd\\x1b[2J)"),
            "{}",
            odd.message
        );
        let none = explain(None);
        assert!(none.message.contains("stays approved"), "{}", none.message);
        // `details.part` is named when given, escaped like the reason.
        let with_part = ClientError::Http(Box::new(HttpFailure {
            target: "/x".into(),
            request: "POST /v2/changes/c/apply".into(),
            status: 503,
            code: Some("apply_unavailable".into()),
            message: Some("cannot apply now".into()),
            details: Some(json!({"reason": "not_wired", "part": "packages\u{7}"})),
        }));
        // `not_wired` with a part: only that part cannot apply yet, never
        // "this build cannot apply changes" (coordinator, 2026-12-13).
        let shown = CliError::from_client(&with_part, &client, Output::default());
        assert!(
            shown.message.contains(
                "This build cannot yet apply changes to packages\\x07; the change stays approved."
            ),
            "{}",
            shown.message
        );
        assert!(
            !shown.message.contains("cannot apply changes yet"),
            "{}",
            shown.message
        );
        // Another reason with a part: its own text, then the part.
        let not_ready_part = ClientError::Http(Box::new(HttpFailure {
            target: "/x".into(),
            request: "POST /v2/changes/c/apply".into(),
            status: 503,
            code: Some("apply_unavailable".into()),
            message: Some("cannot apply now".into()),
            details: Some(json!({"reason": "components_not_ready", "part": "packages"})),
        }));
        let shown = CliError::from_client(&not_ready_part, &client, Output::default());
        assert!(
            shown.message.contains("Apply it again shortly"),
            "{}",
            shown.message
        );
        assert!(
            shown
                .message
                .contains("The part that cannot take effect: packages."),
            "{}",
            shown.message
        );
        assert!(!none.message.contains("part"), "{}", none.message);
    }

    /// F04 §4.2 step 4, §6.2.2: the daemon's reason replaces the generic
    /// "belongs to the harness" explanation, and its evidence is shown.
    #[test]
    fn a_403_with_a_reason_is_explained_by_the_reason() {
        let refused = |reason: &str| {
            ClientError::Http(Box::new(HttpFailure {
                target: "/x".into(),
                request: "POST /v2/approvals/a/decide".into(),
                status: 403,
                code: Some("forbidden".into()),
                message: Some("refused".into()),
                details: Some(
                    json!({"reason": reason, "evidence": "controlling tty /dev/pts/3 owned by agent\u{1b}[2J"}),
                ),
            }))
        };
        let client = Client::unix("/nonexistent/andromedad.sock");
        let error = CliError::from_client(&refused("agent_surface"), &client, Output::default());
        assert_eq!(error.exit, 4);
        assert!(
            error.message.contains("agent's own desktop"),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("Evidence: controlling tty /dev/pts/3 owned by agent\\x1b[2J"),
            "{}",
            error.message
        );
        assert!(!error.message.contains("belongs to"), "{}", error.message);
        let error = CliError::from_client(&refused("host_only"), &client, Output::default());
        assert!(
            error.message.contains("reason: host_only"),
            "{}",
            error.message
        );
    }

    #[test]
    fn ring0_and_stop_are_explained() {
        let client = Client::unix("/nonexistent/andromedad.sock");
        let error = CliError::from_client(
            &http(403, Some("ring0_immutable")),
            &client,
            Output::default(),
        );
        assert_eq!(error.exit, 5);
        assert!(error.message.contains("trust kernel"), "{}", error.message);
        let stopped = ClientError::Http(Box::new(HttpFailure {
            target: "/x".into(),
            request: "POST /v2/exec".into(),
            status: 503,
            code: Some("stopped".into()),
            message: None,
            details: Some(json!({"since": "2026-12-03T15:04:05Z", "by": "operator"})),
        }));
        let error = CliError::from_client(&stopped, &client, Output::default());
        assert_eq!(error.exit, 9);
        assert_eq!(
            error.message,
            "The system is in emergency stop (since 2026-12-03T15:04:05Z, triggered by operator). Resume it with `andromeda resume`."
        );
    }

    #[test]
    fn transport_failures_map_to_unreachable_or_runtime() {
        assert_eq!(
            exit_code(&ClientError::SocketMissing { path: "/x".into() }),
            3
        );
        assert_eq!(
            exit_code(&ClientError::NotListening { path: "/x".into() }),
            3
        );
        assert_eq!(
            exit_code(&ClientError::VersionMismatch {
                target: "/x".into(),
                found: None
            }),
            1
        );
        assert_eq!(exit_code(&ClientError::Response("bad".into())), 1);
        assert_eq!(
            exit_code(&ClientError::EmptyResponse {
                target: "/x".into()
            }),
            3
        );
    }

    fn whoami_server(principal: &'static str, uid: u32) -> SocketServer {
        SocketServer::spawn(Router::new().route(
            "/v2/whoami",
            get(move || async move {
                (
                    StatusCode::OK,
                    [(
                        header::HeaderName::from_static("x-andromeda-api-version"),
                        "2",
                    )],
                    axum::Json(json!({"principal": principal, "uid": uid, "listener": "control"})),
                )
                    .into_response()
            }),
        ))
    }

    #[test]
    fn a_403_is_explained_by_who_the_daemon_took_the_caller_for() {
        for (principal, needle) in [
            ("tool", "identified as tool (uid=1000"),
            ("harness", "identified as harness (uid=951"),
            ("operator", "belongs to another principal"),
            ("viewer", "not available to the viewer principal"),
        ] {
            let uid = if principal == "harness" { 951 } else { 1000 };
            let server = whoami_server(principal, uid);
            let client = Client::unix(&server.path);
            let error =
                CliError::from_client(&http(403, Some("forbidden")), &client, Output::default());
            assert_eq!(error.exit, 4);
            assert!(
                error.message.contains(needle),
                "{principal}: {}",
                error.message
            );
            assert!(
                error.message.contains("andromedad said: from the daemon"),
                "{}",
                error.message
            );
        }
    }

    #[test]
    fn a_401_is_explained_with_the_local_identity() {
        let client = Client::unix("/nonexistent/andromedad.sock");
        let error = CliError::from_client(
            &http(401, Some("principal_unknown")),
            &client,
            Output::default(),
        );
        assert_eq!(error.exit, 4);
        let uid = rustix::process::geteuid().as_raw();
        assert!(
            error.message.contains(&format!("uid={uid}")),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("andromeda-operators"),
            "{}",
            error.message
        );
    }

    #[test]
    fn without_whoami_the_plain_error_is_kept() {
        let client = Client::unix("/nonexistent/andromedad.sock");
        let error =
            CliError::from_client(&http(403, Some("forbidden")), &client, Output::default());
        assert_eq!(error.exit, 4);
        assert!(
            error.message.contains("HTTP 403 forbidden"),
            "{}",
            error.message
        );
    }

    #[test]
    fn daemon_text_is_sanitized_before_it_reaches_the_terminal() {
        let hostile = ClientError::Http(Box::new(HttpFailure {
            target: "/x".into(),
            request: "GET /v2/x".into(),
            status: 409,
            code: Some("revision_conflict".into()),
            message: Some("conflict \x1b]52;c;cHduZWQ=\x07 \u{202e}".into()),
            details: None,
        }));
        let client = Client::unix("/nonexistent/andromedad.sock");
        let error = CliError::from_client(&hostile, &client, Output::default());
        assert!(!error.message.contains('\x1b') && !error.message.contains('\u{202e}'));
        assert!(error.message.contains("\\x1b") && error.message.contains("\\u{202e}"));
        assert_eq!(error.exit, 6);
    }

    #[test]
    fn user_names_come_from_the_passwd_file_when_present() {
        if std::path::Path::new("/etc/passwd").exists() {
            assert_eq!(user_name(0).as_deref(), Some("root"));
        }
        assert_eq!(user_name(u32::MAX - 7), None);
        let _: Value = json!(null);
    }
}

//! What a `once_per_session` confirmation covers (T02 §9 item 12, decided
//! by the coordinator on 2026-12-06; F04 §3.3's "the same kind of call").
//!
//! A confirmation is recorded per key `(origin, action kind, target)`:
//!
//! - **origin**: what made the need `once_per_session`: the chosen grant's
//!   own confirmation (`Grant(id)`), or a rule: a `[[confirm]]` rule
//!   (`Rule(id)`) or the `ask_mutating` mode (`Rule("mode_ask_mutating")`).
//!   When several apply, each is a key of its own and all are needed.
//! - **kind**: the action's wire kind (`execute`, `write_file`, …).
//! - **target**, per kind: the program as the trusted resolver resolves it
//!   (the name as written when it does not); the normalized path; the
//!   `(source, destination)` pair of a move; the lowercase host with the
//!   port as requested; `manager operation name` per package (an install
//!   does not cover a removal); `provider/model`.
//!
//! A call passes without asking only when every key of every action's
//! `once_per_session` need is in the session's confirmed set. A need of
//! `always` (the taint floor, a change, an `always` grant or rule) asks
//! whatever was confirmed.

use std::path::Path;

use andromeda_core::{Action, CapabilityId};
use serde::{Deserialize, Serialize};

use crate::rules::RuleSet;

/// The rule id of the `ask_mutating` mode's need.
pub const MODE_RULE: &str = "mode_ask_mutating";

/// What made a need `once_per_session`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmOrigin {
    /// The chosen grant's own `confirmation`.
    Grant(CapabilityId),
    /// A `[[confirm]]` rule, or [`MODE_RULE`].
    Rule(String),
}

/// One confirmed `(origin, kind, target)` (module docs).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmKey {
    pub origin: ConfirmOrigin,
    pub kind: String,
    pub target: String,
}

impl ConfirmKey {
    /// In a person's words, for the approval card (F04 §3.3): what will
    /// not be asked again, and why it was asked.
    #[must_use]
    pub fn describe(&self) -> String {
        let t = &self.target;
        let what = match self.kind.as_str() {
            "execute" => format!("program {t}"),
            "network_request" => format!("host {t}"),
            "model_call" => format!("model {t}"),
            "package_change" => format!("package {t}"),
            "move_file" => match serde_json::from_str::<[String; 2]>(t) {
                Ok([from, to]) => format!("move {from} → {to}"),
                Err(_) => format!("move {t}"),
            },
            kind => format!("{} {t}", kind.replace('_', " ")),
        };
        let why = match &self.origin {
            ConfirmOrigin::Grant(id) => {
                let id = id.to_string();
                format!("grant {}", id.get(..8).unwrap_or(&id))
            }
            ConfirmOrigin::Rule(r) => format!("rule {r}"),
        };
        format!("{what} ({why})")
    }
}

/// The action's wire kind.
pub(crate) fn kind(action: &Action) -> String {
    serde_json::to_value(action)
        .ok()
        .and_then(|v| v.get("kind").and_then(|k| k.as_str().map(str::to_owned)))
        .unwrap_or_else(|| "reason".into())
}

/// A host as a key's target: normalized, IPv6 in brackets when a port
/// follows, the port only as requested.
fn host_target(host: &str, port: Option<u16>) -> String {
    let host = crate::evaluate::normalize_host(host);
    match port {
        Some(p) if host.contains(':') => format!("[{host}]:{p}"),
        Some(p) => format!("{host}:{p}"),
        None => host,
    }
}

/// The action's targets: one, or one per package. `path` normalizes a
/// path (policy form); `program` resolves a program.
pub(crate) fn targets(
    action: &Action,
    path: &dyn Fn(&Path) -> String,
    program: &dyn Fn(&str) -> String,
) -> Vec<String> {
    match action {
        Action::Inspect { path: p }
        | Action::ReadFile { path: p }
        | Action::WriteFile { path: p }
        | Action::CreateDirectory { path: p }
        | Action::DeleteFile { path: p }
        | Action::ParseUntrustedContent { path: p } => vec![path(p)],
        Action::MoveFile {
            source,
            destination,
        } => vec![serde_json::to_string(&[path(source), path(destination)]).unwrap_or_default()],
        Action::Execute { program: p, .. } => vec![program(p)],
        Action::NetworkRequest { host, port } => vec![host_target(host, *port)],
        Action::ModelCall {
            provider, model, ..
        } => vec![format!("{provider}/{model}")],
        Action::SystemChange { key } => vec![key.clone()],
        Action::PackageChange {
            manager,
            operation,
            packages,
        } => packages
            .iter()
            .map(|name| format!("{} {} {name}", word(manager), word(operation)))
            .collect(),
        Action::HarnessChange { change, .. } => vec![change.to_string()],
        Action::ExternalCall { service, operation } => vec![format!("{service}/{operation}")],
        Action::Reason => vec![],
    }
}

/// A wire enum's string form.
fn word<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The rule keys a re-signed envelope keeps (T03 §4.9.3): the mode's, and
/// each `once_per_session` `[[confirm]]` rule whose compiled definition is
/// the same in the new generation. Grant keys move with `usage_carry`.
#[must_use]
pub fn kept_confirm_rules(old: &RuleSet, new: &RuleSet) -> Vec<String> {
    let mut kept = vec![MODE_RULE.to_owned()];
    // Only `once_per_session` rules have keys.
    for rule in old
        .compiled()
        .confirm
        .iter()
        .filter(|r| r.policy == andromeda_core::ConfirmationPolicy::OncePerSession)
    {
        if new
            .compiled()
            .confirm
            .iter()
            .any(|n| n.id == rule.id && n == rule)
        {
            kept.push(rule.id.clone());
        }
    }
    kept
}

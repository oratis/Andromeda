//! Decisions for the controlled egress proxy (T06 §4.9.3). `andromedad`
//! implements the executor's `EgressPolicy` with these functions, so the
//! executor does not depend on this crate.
//!
//! An allowed list is a list of strings in one form: `host` or `.suffix`
//! (any subdomain), with `:port` when only that port is allowed; an IPv6
//! literal with a port is written in brackets. [`egress_hosts`] produces the
//! snapshot stored with an authorized `allowlist` execution;
//! [`generation_egress_hosts`] the live list for `svc-*` credentials and
//! operator executions; [`harness_egress_hosts`] the generation's part of
//! the `harness-*` list; [`denied_address`] checks each address a granted
//! name resolves to.

use std::net::IpAddr;

use andromeda_core::{
    ConfirmationPolicy, Envelope, GrantSource, HostPattern, PostureKind, Resource, Usage,
};

use crate::evaluate::{EvalContext, deny_host_hit, normalize_host};
use crate::rules::{Compiled, RuleSet};
use crate::session_confirm::ConfirmOrigin;

/// The answer for one destination (the executor's `egress::Decision`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDecision {
    /// Allowed. `literal` is set when the matching entry names this exact
    /// IP address, which may then lie in a forbidden range on purpose.
    Allow { literal: Option<IpAddr> },
    /// Refused by `rule`: a `deny_host` id, `not_granted` or `invalid_host`.
    Deny { rule: String },
}

fn deny(rule: &str) -> EgressDecision {
    EgressDecision::Deny {
        rule: rule.to_owned(),
    }
}

/// One allowed-list entry in the module's string form.
fn entry(pattern: &HostPattern, port: Option<u16>) -> Option<String> {
    let wire = serde_json::to_value(pattern).ok()?;
    let host = wire
        .get("host")
        .or_else(|| wire.get("suffix"))?
        .as_str()?
        .to_owned();
    Some(match port {
        Some(port) if host.contains(':') => format!("[{host}]:{port}"),
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Parse an entry back: the pattern, the port if any, and the IP address
/// it names, if it is a literal.
fn parse_entry(text: &str) -> Option<(HostPattern, Option<u16>, Option<IpAddr>)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().ok()?),
            None if tail.is_empty() => None,
            None => return None,
        };
        (host, port)
    } else if text.matches(':').count() >= 2 {
        (text, None)
    } else {
        match text.rsplit_once(':') {
            Some((host, port)) => (host, Some(port.parse::<u16>().ok()?)),
            None => (text, None),
        }
    };
    let pattern = if host.starts_with('.') {
        HostPattern::suffix(host).ok()?
    } else {
        HostPattern::exact(host).ok()?
    };
    let literal = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    Some((pattern, port, literal))
}

/// The snapshot an authorized `allowlist` execution keeps for its whole
/// run (`AuthorizedExecute.egress_hosts`, T06 §4.9.3, T02 §4.11): the hosts
/// of the envelope's `Network` grants that a `NetworkRequest` in the same
/// context `ctx` (the one the execution was authorized in) could use
/// without asking. Nobody can confirm a proxied connection, so a grant is
/// left out unless `evaluate` would take it and let it pass unasked:
/// issued to `ctx.principal` for this session, live at `ctx.now`, within
/// its budget, with `never` confirmation or a `once_per_session` one
/// already confirmed, and, in a tainted session, from the generation (the
/// taint floor asks for anything else).
///
/// It is not the `harness-*` list, which takes no envelope grant in v0.2.0
/// (release item 56).
#[must_use]
pub fn egress_hosts(envelope: &Envelope, ctx: &EvalContext<'_>) -> Vec<String> {
    let mut hosts = Vec::new();
    if envelope.issued_to != ctx.principal {
        return hosts;
    }
    let unused = Usage::default();
    let tainted = ctx.taint.is_tainted();
    for grant in &envelope.grants {
        let usable = grant.issued_to == ctx.principal
            && grant.session.is_none_or(|s| s == envelope.session)
            && grant.issued_at <= ctx.now
            && grant.expires_at.is_none_or(|e| ctx.now < e)
            && grant.budget.as_ref().is_none_or(|b| {
                b.exhausted_by(ctx.grant_usage.get(&grant.id).unwrap_or(&unused))
                    .is_none()
            })
            && grant.confirmation != ConfirmationPolicy::Always
            && (!tainted || matches!(grant.source, GrantSource::Generation { .. }));
        let Resource::Network { host, port } = &grant.resource else {
            continue;
        };
        if !usable {
            continue;
        }
        if grant.confirmation == ConfirmationPolicy::OncePerSession {
            // Confirmed once: only the hosts a person confirmed under this
            // grant (T02 §9 item 12), never the whole grant.
            for key in ctx.confirmed.iter().filter(|k| {
                k.kind == "network_request" && k.origin == ConfirmOrigin::Grant(grant.id)
            }) {
                if !hosts.contains(&key.target) {
                    hosts.push(key.target.clone());
                }
            }
            continue;
        }
        if let Some(text) = entry(host, *port)
            && !hosts.contains(&text)
        {
            hosts.push(text);
        }
    }
    hosts
}

/// The current generation's `[[egress]]` entries that need no confirmation,
/// in the same form: nobody can confirm a proxied connection, so entries
/// with `once_per_session` or `always` are left out.
#[must_use]
pub fn generation_egress_hosts(rules: &RuleSet) -> Vec<String> {
    generation_hosts(rules.compiled())
}

fn generation_hosts(compiled: &Compiled) -> Vec<String> {
    let mut hosts = Vec::new();
    for rule in &compiled.egress {
        if rule.confirmation != ConfirmationPolicy::Never {
            continue;
        }
        for host in &rule.hosts {
            let pattern = if host.starts_with('.') {
                HostPattern::suffix(host)
            } else {
                HostPattern::exact(host)
            };
            let Ok(pattern) = pattern else { continue };
            let ports: Vec<Option<u16>> = rule.ports.as_ref().map_or_else(
                || vec![None],
                |ports| ports.iter().copied().map(Some).collect(),
            );
            for port in ports {
                if let Some(text) = entry(&pattern, port)
                    && !hosts.contains(&text)
                {
                    hosts.push(text);
                }
            }
        }
    }
    hosts
}

/// The generation's part of the `harness-*` credential's live list (T06
/// §4.9.3; decision on T02 §9 #14): what LISA's own proxied traffic may
/// reach without anyone being asked.
///
/// - `manifest`: the hosts the current generation's harness manifests
///   declare (T08 V9: provider upstreams, channels, tools'
///   `requires.network`, HTTP MCP servers). A person approved them with
///   the change that added them, so they are always in.
/// - The generation's `[[egress]]` entries ([`generation_egress_hosts`])
///   never on a personal posture, and on another posture only when no
///   template of it asks for `@egress`. A proxied connection belongs to no
///   session and nobody can confirm it; on a personal posture LISA's own
///   proxied traffic never reaches those hosts. On another posture an
///   `allowlist` execution does, through its envelope's snapshot; on a
///   personal posture, in v0.2.0, not even that: the factory template's
///   `[[egress]]` grants confirm once per session, and only a
///   `NetworkRequest`, now refused off this list, could confirm them.
///
/// The caller passes the posture in effect (degraded included) and the
/// hosts of the current, approved generation.
///
/// No envelope grant is added in v0.2.0 (release item 56, ADR 0014): LISA
/// has one credential for every session, so a host approved in one session
/// would be open to all of LISA's traffic. For the same reason `evaluate`
/// never offers an approval for LISA's own `NetworkRequest` to a host this
/// list (without the manifest part) does not hold.
#[must_use]
pub fn harness_egress_hosts(
    rules: &RuleSet,
    posture: PostureKind,
    manifest: &[HostPattern],
) -> Vec<String> {
    harness_hosts(rules.compiled(), posture, manifest)
}

fn harness_hosts(
    compiled: &Compiled,
    posture: PostureKind,
    manifest: &[HostPattern],
) -> Vec<String> {
    let mut hosts = Vec::new();
    for pattern in manifest {
        if let Some(text) = entry(pattern, None)
            && !hosts.contains(&text)
        {
            hosts.push(text);
        }
    }
    // Decided by the posture itself: on a personal posture nothing but the
    // manifest goes in, whatever the templates say, so a change that drops
    // `@egress` from them (or sets it to `never`, both counted as tightening)
    // cannot open the generation's hosts to LISA's own traffic.
    if posture == PostureKind::Personal {
        return hosts;
    }
    let asks = compiled.template.iter().any(|t| {
        t.posture == posture
            && t.grants.iter().any(|g| g == "@egress")
            && t.egress_confirmation
                .is_some_and(|c| c != ConfirmationPolicy::Never)
    });
    if !asks {
        for text in generation_hosts(compiled) {
            if !hosts.contains(&text) {
                hosts.push(text);
            }
        }
    }
    hosts
}

/// Why LISA's own proxied connection cannot reach a host: what would help,
/// for `no_grant`'s message (#492 review M1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LisaOff {
    /// A personal posture: LISA's own connections reach only the hosts the
    /// generation's harness manifests declare; `[[egress]]` never helps.
    Personal,
    /// The host is in the generation's `[[egress]]`, but the entry asks for
    /// a confirmation (`confirmation` is not `never`).
    EntryConfirms,
    /// The host is in the generation's `[[egress]]`, but a template of this
    /// posture asks for a confirmation of `@egress`.
    TemplateConfirms,
    /// Not in the generation's `[[egress]]`: an approved change can add it.
    NotListed,
}

/// [`lisa_reaches`]'s answer with why not: `None` when LISA's own
/// connection reaches `host` on `port`.
pub(crate) fn lisa_off(
    compiled: &Compiled,
    posture: PostureKind,
    host: &str,
    port: Option<u16>,
) -> Option<LisaOff> {
    if lisa_reaches(compiled, posture, host, port) {
        return None;
    }
    if posture == PostureKind::Personal {
        return Some(LisaOff::Personal);
    }
    let port = port.or_else(|| andromeda_core::default_port("https"));
    let in_entry = |rule: &crate::rules::schema::Egress| {
        rule.hosts.iter().any(|text| {
            let pattern = if text.starts_with('.') {
                HostPattern::suffix(text)
            } else {
                HostPattern::exact(text)
            };
            pattern.is_ok_and(|pattern| match &rule.ports {
                None => pattern.covers(None, host, port),
                Some(ports) => ports.iter().any(|p| pattern.covers(Some(*p), host, port)),
            })
        })
    };
    let entries: Vec<&crate::rules::schema::Egress> = compiled
        .egress
        .iter()
        .filter(|rule| in_entry(rule))
        .collect();
    if entries.is_empty() {
        Some(LisaOff::NotListed)
    } else if entries
        .iter()
        .all(|rule| rule.confirmation != ConfirmationPolicy::Never)
    {
        Some(LisaOff::EntryConfirms)
    } else {
        Some(LisaOff::TemplateConfirms)
    }
}

/// Whether LISA's own proxied connection to `host` on `port` is in the
/// generation's part of its `harness-*` list, without
/// the manifest hosts (T08 V9), which policy never sees: `evaluate` uses it
/// for a harness `NetworkRequest` (release item 56). A host only a manifest
/// declares is reported out, so policy may refuse what the proxy would let
/// through; putting the host in `[[egress]]` fixes that. `deny_host` is not
/// checked here: the caller has.
pub(crate) fn lisa_reaches(
    compiled: &Compiled,
    posture: PostureKind,
    host: &str,
    port: Option<u16>,
) -> bool {
    // The gate fills a URL's scheme port (`default_port`, as the proxy
    // does), so `None` comes only from a request that names none, sent past
    // the gate; LISA's fetches are https, so it is https's port. A
    // port-qualified list entry then matches as the proxy would match the
    // connection (#492 review).
    let port = port.or_else(|| andromeda_core::default_port("https"));
    harness_hosts(compiled, posture, &[]).iter().any(|text| {
        parse_entry(text)
            .is_some_and(|(pattern, entry_port, _)| pattern.covers(entry_port, host, port))
    })
}

/// Decide one proxied connection to `host:port` (the port is always
/// explicit at the proxy). `allowed = None` is a `full` execution: any host
/// that no `deny_host` rule names. Order: host validity, `deny_host` of
/// Ring 0 and Ring 1, then the allowed list.
#[must_use]
pub fn decide_egress(
    rules: &RuleSet,
    allowed: Option<&[String]>,
    host: &str,
    port: u16,
) -> EgressDecision {
    if HostPattern::exact(host).is_err() {
        return deny("invalid_host");
    }
    if let Some(rule) = deny_host_hit(rules.compiled(), host, Some(port)) {
        return deny(rule);
    }
    let Some(allowed) = allowed else {
        return EgressDecision::Allow { literal: None };
    };
    let requested_ip = normalize_host(host).parse::<IpAddr>().ok();
    for text in allowed {
        let Some((pattern, entry_port, literal)) = parse_entry(text) else {
            continue;
        };
        if pattern.covers(entry_port, host, Some(port)) {
            // As requested, not canonical: the proxy compares it with the
            // resolved address, and `::ffff:a.b.c.d` resolves to itself.
            return EgressDecision::Allow {
                literal: literal
                    .filter(|ip| Some(*ip) == requested_ip)
                    .and(host.parse::<IpAddr>().ok()),
            };
        }
    }
    deny("not_granted")
}

/// The `deny_host` rule (Ring 0 or Ring 1) that a resolved address hits on
/// `port`, if any. The proxy calls it for every address a host resolves to
/// before connecting, so a granted name (or any name under `full`) cannot
/// reach an address a rule denies (T06 §4.9.3).
#[must_use]
pub fn denied_address(rules: &RuleSet, addr: IpAddr, port: u16) -> Option<String> {
    deny_host_hit(rules.compiled(), &addr.to_string(), Some(port)).map(str::to_owned)
}

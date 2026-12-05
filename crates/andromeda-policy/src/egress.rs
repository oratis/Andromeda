//! Decisions for the controlled egress proxy (T06 §4.9.3). `andromedad`
//! implements the executor's `EgressPolicy` with these functions, so the
//! executor does not depend on this crate.
//!
//! An allowed list is a list of strings in one form: `host` or `.suffix`
//! (any subdomain), with `:port` when only that port is allowed; an IPv6
//! literal with a port is written in brackets. [`egress_hosts`] produces the
//! snapshot stored with an authorized `allowlist` execution;
//! [`generation_egress_hosts`] the live list for `svc-*` and `harness-*`
//! credentials and operator executions.

use std::net::IpAddr;

use andromeda_core::{ConfirmationPolicy, Envelope, HostPattern, Resource};
use chrono::{DateTime, Utc};

use crate::evaluate::{deny_host_hit, normalize_host};
use crate::rules::RuleSet;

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

/// The hosts of the envelope's `Network` grants live at `now`: the snapshot
/// an authorized `allowlist` execution keeps for its whole run
/// (`AuthorizedExecute.egress_hosts`, T06 §4.9.3, T02 §4.11).
#[must_use]
pub fn egress_hosts(envelope: &Envelope, now: DateTime<Utc>) -> Vec<String> {
    let mut hosts = Vec::new();
    for grant in &envelope.grants {
        let live = grant.issued_at <= now && grant.expires_at.is_none_or(|e| now < e);
        if let (true, Resource::Network { host, port }) = (live, &grant.resource)
            && let Some(text) = entry(host, *port)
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
    let mut hosts = Vec::new();
    for rule in &rules.compiled().egress {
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
            return EgressDecision::Allow {
                literal: literal.filter(|ip| Some(*ip) == requested_ip),
            };
        }
    }
    deny("not_granted")
}

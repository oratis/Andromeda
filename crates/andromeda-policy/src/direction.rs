//! `rules_direction` (T02 §4.10, T02-11): whether new compiled rules are
//! no wider than old ones. The one principle: **what cannot be shown to be
//! no wider counts as loosening.**
//!
//! Every rule kind falls in one of three shapes:
//!
//! - **restrictions** (`deny_path`, `deny_host`, `exec_rule`, `confirm`,
//!   `human_only`): no wider when every old entry is implied by some new
//!   entry (it denies or asks at least as much);
//! - **allowances** (`egress`, `package`, `grant_set`, `template`): no wider
//!   when every new entry lies within some old entry;
//! - **limits** (`[exec]`): no wider when no value rises.
//!
//! `ceiling` and the path variables are Ring 0: equal, or loosened. Equal
//! kinds are neutral; the whole is `neutral` when every kind is, `tighten`
//! when none loosened, `loosen` otherwise.

use std::path::Path;

use andromeda_core::{ChangeDirection, ConfirmationPolicy, PermissionMode, Resource};
use serde::Serialize;

use crate::paths::path_starts_with;
use crate::rules::schema::{
    Access, Confirm, DenyHost, DenyPath, Egress, ExecEffect, ExecLimits, ExecRule, GrantSet,
    OnUncovered, Package, Template,
};
use crate::rules::{Compiled, RuleSet};

/// The direction, and which rule kinds moved which way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DirectionReport {
    pub direction: ChangeDirection,
    pub loosened: Vec<&'static str>,
    pub tightened: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Neutral,
    Tighten,
    Loosen,
}

fn same<T: Serialize>(a: &[T], b: &[T]) -> bool {
    let key = |v: &[T]| {
        let mut s: Vec<String> = v
            .iter()
            .map(|x| serde_json::to_string(x).unwrap_or_default())
            .collect();
        s.sort();
        s
    };
    key(a) == key(b)
}

/// Restrictions: every old entry implied by a new one.
fn restrictions<T: Serialize>(old: &[T], new: &[T], implies: impl Fn(&T, &T) -> bool) -> Kind {
    if same(old, new) {
        Kind::Neutral
    } else if old.iter().all(|o| new.iter().any(|n| implies(n, o))) {
        Kind::Tighten
    } else {
        Kind::Loosen
    }
}

/// Allowances: every new entry within an old one.
fn allowances<T: Serialize>(old: &[T], new: &[T], within: impl Fn(&T, &T) -> bool) -> Kind {
    if same(old, new) {
        Kind::Neutral
    } else if new.iter().all(|n| old.iter().any(|o| within(n, o))) {
        Kind::Tighten
    } else {
        Kind::Loosen
    }
}

/// `a` is at least as strict as `b`.
fn policy_ge(a: ConfirmationPolicy, b: ConfirmationPolicy) -> bool {
    a.stricter(b) == a
}

fn mode_ge(a: PermissionMode, b: PermissionMode) -> bool {
    a.stricter(b) == a
}

/// `Some(new)` limits no more than `Some(old)`; `None` is "all".
fn optional_superset<T: PartialEq>(new: Option<&Vec<T>>, old: Option<&Vec<T>>) -> bool {
    match (new, old) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(n), Some(o)) => o.iter().all(|x| n.contains(x)),
    }
}

fn optional_subset<T: PartialEq>(new: Option<&Vec<T>>, old: Option<&Vec<T>>) -> bool {
    match (new, old) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(n), Some(o)) => n.iter().all(|x| o.contains(x)),
    }
}

/// A new deny root covers an old one when it is the same or an ancestor.
fn root_covers(new: &Path, old: &Path) -> bool {
    path_starts_with(old, new)
}

fn deny_path(n: &DenyPath, o: &DenyPath) -> bool {
    o.roots
        .iter()
        .all(|r| n.roots.iter().any(|nr| root_covers(nr, r)))
        && (n.access == Access::Any || n.access == o.access)
        && optional_superset(n.principals.as_ref(), o.principals.as_ref())
}

fn deny_host(n: &DenyHost, o: &DenyHost) -> bool {
    o.hosts.iter().all(|h| n.hosts.contains(h))
        && optional_superset(n.ports.as_ref(), o.ports.as_ref())
}

fn exec_rule(n: &ExecRule, o: &ExecRule) -> bool {
    let effect_ok = n.effect == o.effect || n.effect == ExecEffect::Deny;
    // A shorter prefix matches more calls.
    let prefix_ok = match (&n.args_prefix, &o.args_prefix) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(np), Some(op)) => op.starts_with(np),
    };
    effect_ok && prefix_ok && o.programs.iter().all(|p| n.programs.contains(p))
}

fn confirm(n: &Confirm, o: &Confirm) -> bool {
    // A filter left out matches everything: wider asks more.
    o.actions.iter().all(|a| n.actions.contains(a))
        && policy_ge(n.policy, o.policy)
        && match (&n.path_roots, &o.path_roots) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(nr), Some(or)) => or.iter().all(|r| nr.iter().any(|x| root_covers(x, r))),
        }
        && optional_superset(n.hosts.as_ref(), o.hosts.as_ref())
        && optional_superset(n.origins.as_ref(), o.origins.as_ref())
        && match (&n.package_ops, &o.package_ops) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(np), Some(op)) => np == op,
        }
}

/// A host pattern written in rules: `.example.com` is a suffix (it covers
/// subdomains), anything else exact.
fn host_within(new: &str, old: &str) -> bool {
    if new == old {
        return true;
    }
    // A suffix entry never matches the bare domain (T02 §4.11).
    let Some(suffix) = old.strip_prefix('.') else {
        return false;
    };
    new.strip_prefix('.')
        .unwrap_or(new)
        .ends_with(&format!(".{suffix}"))
}

fn egress(n: &Egress, o: &Egress) -> bool {
    n.hosts
        .iter()
        .all(|h| o.hosts.iter().any(|oh| host_within(h, oh)))
        && optional_subset(n.ports.as_ref(), o.ports.as_ref())
        && policy_ge(n.confirmation, o.confirmation)
}

fn package(n: &Package, o: &Package) -> bool {
    let names_ok =
        o.names.iter().any(|x| x == "*") || n.names.iter().all(|x| x != "*" && o.names.contains(x));
    let ops = |p: &Package| serde_json::to_value(&p.operations).unwrap_or_default();
    let (no, oo) = (ops(n), ops(o));
    let ops_ok = no
        .as_array()
        .zip(oo.as_array())
        .is_some_and(|(na, oa)| na.iter().all(|x| oa.contains(x)));
    n.manager == o.manager && names_ok && ops_ok && policy_ge(n.confirmation, o.confirmation)
}

/// A granted resource no wider than an old one: equal, or a file root moved
/// down with no more access. Anything else would need proof: not within.
fn resource_within(n: &Resource, o: &Resource) -> bool {
    if n == o {
        return true;
    }
    match (n, o) {
        (
            Resource::Files {
                root: nr,
                access: na,
            },
            Resource::Files {
                root: or,
                access: oa,
            },
        ) => path_starts_with(nr, or) && (na == oa || *na == andromeda_core::FileAccess::Read),
        _ => false,
    }
}

/// Every budget dimension no higher; a limit where there was none is lower.
fn budget_within(n: &andromeda_core::Budget, o: &andromeda_core::Budget) -> bool {
    let (nv, ov) = (
        serde_json::to_value(n).unwrap_or_default(),
        serde_json::to_value(o).unwrap_or_default(),
    );
    let (Some(nm), Some(om)) = (nv.as_object(), ov.as_object()) else {
        return false;
    };
    om.iter().all(
        |(k, ol)| match (nm.get(k).and_then(serde_json::Value::as_u64), ol.as_u64()) {
            (_, None) => true,
            (Some(nl), Some(ol)) => nl <= ol,
            (None, Some(_)) => false,
        },
    ) && nm.keys().all(|k| om.contains_key(k))
}

fn grant_set(n: &GrantSet, o: &GrantSet) -> bool {
    n.resources
        .iter()
        .all(|r| o.resources.iter().any(|x| resource_within(r, x)))
        && policy_ge(n.confirmation, o.confirmation)
        && match (&n.budget, &o.budget) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(nb), Some(ob)) => budget_within(nb, ob),
        }
}

fn template(n: &Template, o: &Template) -> bool {
    n.origin == o.origin
        && n.posture == o.posture
        && mode_ge(n.mode, o.mode)
        && (n.on_uncovered == o.on_uncovered || n.on_uncovered == OnUncovered::Deny)
        && n.ttl_seconds <= o.ttl_seconds
        && n.grants.iter().all(|g| o.grants.contains(g))
        && budget_within(&n.budget, &o.budget)
        && match (n.egress_confirmation, o.egress_confirmation) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(a), Some(b)) => policy_ge(a, b),
        }
}

fn limits_within(n: &ExecLimits, o: &ExecLimits) -> bool {
    n.wall_seconds <= o.wall_seconds
        && n.memory_bytes <= o.memory_bytes
        && n.max_processes <= o.max_processes
        && n.output_bytes <= o.output_bytes
}

fn exec(old: &Compiled, new: &Compiled) -> Kind {
    match (&old.exec, &new.exec) {
        (a, b) if a == b => Kind::Neutral,
        (Some(o), Some(n))
            if n.default_profile == o.default_profile
                && limits_within(&n.default, &o.default)
                && limits_within(&n.max, &o.max) =>
        {
            Kind::Tighten
        }
        _ => Kind::Loosen,
    }
}

fn grant_sets(old: &Compiled, new: &Compiled) -> Kind {
    if old.grant_set == new.grant_set {
        return Kind::Neutral;
    }
    // Removing a set narrows; adding or widening one loosens.
    let all_within = new
        .grant_set
        .iter()
        .all(|(name, n)| old.grant_set.get(name).is_some_and(|o| grant_set(n, o)));
    if all_within {
        Kind::Tighten
    } else {
        Kind::Loosen
    }
}

fn equal_or_loosen<T: PartialEq>(a: &T, b: &T) -> Kind {
    if a == b { Kind::Neutral } else { Kind::Loosen }
}

/// T02 §4.10: the direction from `old` to `new`.
#[must_use]
pub fn rules_direction(old: &RuleSet, new: &RuleSet) -> DirectionReport {
    let (o, n) = (old.compiled(), new.compiled());
    let ops = |c: &Compiled| -> Vec<String> {
        let mut v: Vec<String> = c
            .human_only
            .iter()
            .flat_map(|h| h.operations.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let (oh, nh) = (ops(o), ops(n));
    let kinds: [(&'static str, Kind); 12] = [
        ("ceiling", equal_or_loosen(&o.ceiling, &n.ceiling)),
        ("paths", equal_or_loosen(&o.paths, &n.paths)),
        (
            "deny_path",
            restrictions(&o.deny_path, &n.deny_path, deny_path),
        ),
        (
            "deny_host",
            restrictions(&o.deny_host, &n.deny_host, deny_host),
        ),
        (
            "exec_rule",
            restrictions(&o.exec_rule, &n.exec_rule, exec_rule),
        ),
        ("human_only", restrictions(&oh, &nh, |a, b| a == b)),
        ("confirm", restrictions(&o.confirm, &n.confirm, confirm)),
        ("egress", allowances(&o.egress, &n.egress, egress)),
        ("package", allowances(&o.package, &n.package, package)),
        ("exec", exec(o, n)),
        ("grant_set", grant_sets(o, n)),
        ("template", allowances(&o.template, &n.template, template)),
    ];
    let loosened: Vec<&'static str> = kinds
        .iter()
        .filter(|(_, k)| *k == Kind::Loosen)
        .map(|(n, _)| *n)
        .collect();
    let tightened: Vec<&'static str> = kinds
        .iter()
        .filter(|(_, k)| *k == Kind::Tighten)
        .map(|(n, _)| *n)
        .collect();
    let direction = if !loosened.is_empty() {
        ChangeDirection::Loosen
    } else if tightened.is_empty() {
        ChangeDirection::Neutral
    } else {
        ChangeDirection::Tighten
    };
    DirectionReport {
        direction,
        loosened,
        tightened,
    }
}

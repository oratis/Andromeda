//! Pure compiler for immutable Ring 0 and generation rules.
mod compile;
mod policy_paths;
pub mod schema;
pub use policy_paths::PathVars;
use schema::{
    Ceiling, Confirm, DenyHost, DenyPath, Egress, Exec, ExecRule, GrantSet, HumanOnly, Package,
    Template,
};

use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Copy)]
pub struct RuleSource<'a> {
    pub name: &'a str,
    pub text: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleErrorKind {
    Invalid,
    Ring0Immutable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub kind: RuleErrorKind,
    pub source: String,
    pub table: String,
    pub entry: Option<String>,
    pub message: String,
}
impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}]", self.source, self.table)?;
        if let Some(entry) = &self.entry {
            write!(f, " {entry}")?;
        }
        write!(f, ": {}", self.message)
    }
}
impl std::error::Error for RuleError {}
impl RuleSource<'_> {
    fn error(self, table: &str, entry: Option<&str>, message: impl Into<String>) -> RuleError {
        RuleError {
            kind: RuleErrorKind::Invalid,
            source: self.name.to_owned(),
            table: table.to_owned(),
            entry: entry.map(str::to_owned),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Compiled {
    pub ceiling: Ceiling,
    pub deny_path: Vec<DenyPath>,
    pub deny_host: Vec<DenyHost>,
    pub exec_rule: Vec<ExecRule>,
    pub human_only: Vec<HumanOnly>,
    pub confirm: Vec<Confirm>,
    pub egress: Vec<Egress>,
    pub package: Vec<Package>,
    pub exec: Option<Exec>,
    pub grant_set: BTreeMap<String, GrantSet>,
    pub template: Vec<Template>,
    pub paths: PathVars,
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    compiled: Compiled,
    digest: String,
}
impl RuleSet {
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
    #[must_use]
    pub fn compiled(&self) -> &Compiled {
        &self.compiled
    }

    /// The v1 policy for `/v1/tasks` (T02 §4.6): the v1 defaults plus every
    /// deny root and deny host of these rules. v1 knows no access modes,
    /// principals or ports, so each entry denies at least as much there:
    /// a write-only deny root also denies reads, a host denied on some ports
    /// is denied on all, and a `.suffix` denies the domain itself as well.
    /// An IPv6 literal is listed bare and in brackets, the form a v1 target
    /// with a port uses.
    #[must_use]
    pub fn to_v1_policy_set(&self) -> crate::v1::PolicySet {
        let mut set = crate::v1::PolicySet::default();
        let add = |list: &mut Vec<String>, value: String| {
            if !list.contains(&value) {
                list.push(value);
            }
        };
        for rule in &self.compiled.deny_path {
            for root in &rule.roots {
                add(
                    &mut set.denied_path_roots,
                    root.to_string_lossy().into_owned(),
                );
            }
        }
        for rule in &self.compiled.deny_host {
            for host in &rule.hosts {
                let host = host.trim_start_matches('.').to_ascii_lowercase();
                if host.contains(':') && !host.starts_with('[') {
                    add(&mut set.denied_network_hosts, format!("[{host}]"));
                }
                add(&mut set.denied_network_hosts, host);
            }
        }
        set
    }
}

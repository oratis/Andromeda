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
}

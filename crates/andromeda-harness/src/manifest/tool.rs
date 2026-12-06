//! `harness/tools/<name>/tool.toml` (T08 §4.3, 02 §4.3). The manifest decides
//! what a tool is granted; the tool asks for nothing at run time.

use andromeda_core::{HostPattern, ItemName, SecretName, TaintKind};
use serde::Deserialize;

use super::{ManifestError, parse, relative_inside, schema_one};

/// The only variable a tool may use in a file root.
pub const WORKSPACE_VAR: &str = "${workspace}";

/// Names T09's static MCP tools use; harness tools may not shadow them (T09 §4.6).
pub const RESERVED_PREFIX: &str = "andromeda_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    Command,
    McpStdio,
    McpHttp,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(rename = "type")]
    pub kind: EntryType,
    #[serde(default)]
    pub argv: Vec<String>,
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub schema: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Read,
    Write,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileNeed {
    pub root: String,
    pub access: Access,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Requires {
    pub files: Vec<FileNeed>,
    /// Host names; a leading dot means "any subdomain of".
    pub network: Vec<String>,
    /// Checked while parsing, so a manifest that skipped `validate` still
    /// cannot hold a bad name.
    pub secrets: Vec<SecretName>,
    /// Sandbox profile (T06); `None` takes `[exec] default_profile` (T02 §4.7).
    pub profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolLimits {
    pub wall_seconds: u32,
    pub memory_bytes: u64,
    pub output_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selftest {
    pub argv: Vec<String>,
    pub timeout_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolManifest {
    pub schema: u32,
    pub name: ItemName,
    pub description: String,
    #[serde(default = "yes")]
    pub expose_to_harness: bool,
    pub taint_output: Option<TaintKind>,
    pub entry: Entry,
    pub input: Option<Input>,
    #[serde(default)]
    pub requires: Requires,
    pub limits: ToolLimits,
    pub selftest: Option<Selftest>,
}

fn yes() -> bool {
    true
}

fn valid_profile(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The host of an `https://` URL: no user information, an optional
/// numeric port, and a host name or IPv4 address that
/// [`HostPattern::exact`] accepts. A bracketed IPv6 literal is refused
/// (fail closed).
fn https_host(url: &str) -> Option<HostPattern> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') || authority.contains('\0') {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port))
            if !host.contains(':') && !port.is_empty() && port.parse::<u16>().is_ok() =>
        {
            host
        }
        Some(_) => return None,
        None => authority,
    };
    if host.is_empty() {
        return None;
    }
    HostPattern::exact(host).ok()
}

fn host_pattern(host: &str) -> Option<HostPattern> {
    if host.starts_with('.') {
        HostPattern::suffix(host).ok()
    } else {
        HostPattern::exact(host).ok()
    }
}

/// Everything about a tool T08's classification (T08 §4.7, T01 §4.12) and
/// the change diff (T08-6) need, normalized. T08-6 compares the facts of the
/// old and new manifest; these describe one manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolFacts {
    /// Runs or reaches code: a local program (command, MCP stdio), a
    /// remote MCP server, or a self-test. Every tool entry counts, so any
    /// change to a tool is at least an executable-content change.
    pub executable: bool,
    /// Every host the tool reaches, including the `mcp_http` server.
    pub adds_egress: Vec<HostPattern>,
    pub adds_secret_refs: Vec<SecretName>,
    /// Files inside the tool directory the manifest points at.
    pub referenced_files: Vec<String>,
    pub files: Vec<FileNeed>,
    pub profile: Option<String>,
    pub limits: ToolLimits,
    pub taint_output: Option<TaintKind>,
    pub selftest: Option<Selftest>,
}

impl ToolManifest {
    /// Parse and validate the manifest in directory `dir_name`.
    ///
    /// # Errors
    /// Syntax, unknown keys, or a violated rule.
    pub fn parse(dir_name: &str, text: &str) -> Result<Self, ManifestError> {
        let file = format!("tools/{dir_name}/tool.toml");
        let manifest: Self = parse(&file, text)?;
        manifest.validate(dir_name)?;
        Ok(manifest)
    }

    /// # Errors
    /// The first violated rule.
    #[allow(clippy::too_many_lines)] // one check per T08 §4.3 rule
    pub fn validate(&self, dir_name: &str) -> Result<(), ManifestError> {
        let file = format!("tools/{dir_name}/tool.toml");
        let err = |m: String| ManifestError::new(&file, m);
        schema_one(&file, self.schema)?;
        if self.name.as_str() != dir_name {
            return Err(ManifestError::reference(
                &file,
                format!(
                    "name \"{}\" must equal its directory \"{dir_name}\"",
                    self.name
                ),
            ));
        }
        if self.name.as_str().starts_with(RESERVED_PREFIX) {
            return Err(err(format!(
                "name \"{}\" uses the reserved prefix \"{RESERVED_PREFIX}\" (T09's tools)",
                self.name
            )));
        }
        if self.description.is_empty() || self.description.chars().count() > 500 {
            return Err(err("description must have 1 to 500 characters".into()));
        }
        match self.entry.kind {
            EntryType::Command | EntryType::McpStdio => {
                let Some(program) = self.entry.argv.first() else {
                    return Err(err("entry.argv must name the program".into()));
                };
                if !relative_inside(program) {
                    return Err(err(format!(
                        "entry.argv[0] \"{program}\" must be a path inside the tool directory"
                    )));
                }
                if self.entry.url.is_some() {
                    return Err(err("entry.url is only for type = \"mcp_http\"".into()));
                }
            }
            EntryType::McpHttp => {
                let Some(url) = &self.entry.url else {
                    return Err(err("entry.url is required for type = \"mcp_http\"".into()));
                };
                if https_host(url).is_none() {
                    return Err(err(format!(
                        "entry.url \"{url}\" must use https with a host name and no user information"
                    )));
                }
                if !self.entry.argv.is_empty() {
                    return Err(err("entry.argv is not used with type = \"mcp_http\"".into()));
                }
            }
        }
        if self
            .entry
            .argv
            .iter()
            .chain(self.selftest.iter().flat_map(|s| &s.argv))
            .any(|a| a.contains('\0'))
        {
            return Err(err("arguments cannot contain NUL".into()));
        }
        if let Some(input) = &self.input
            && !relative_inside(&input.schema)
        {
            return Err(err(format!(
                "input.schema \"{}\" must be a path inside the tool directory",
                input.schema
            )));
        }
        for need in &self.requires.files {
            let root = &need.root;
            let ok = !root.contains('\0')
                && match root.strip_prefix(WORKSPACE_VAR) {
                    Some("") => true,
                    // `${workspace}` is the only variable, and only at the start.
                    Some(tail) => {
                        tail.starts_with('/') && !tail.contains("${") && relative_inside(&tail[1..])
                    }
                    None => {
                        !root.contains("${")
                            && std::path::Path::new(root).is_absolute()
                            && !root.split('/').any(|c| c == ".." || c == ".")
                    }
                };
            if !ok {
                return Err(err(format!(
                    "requires.files root \"{root}\" must be absolute or start with {WORKSPACE_VAR}, without \"..\" or other variables"
                )));
            }
        }
        if let Some(host) = self
            .requires
            .network
            .iter()
            .find(|h| host_pattern(h).is_none())
        {
            return Err(err(format!(
                "requires.network \"{host}\" is not a host name"
            )));
        }
        if let Some(profile) = &self.requires.profile
            && !valid_profile(profile)
        {
            return Err(err(format!(
                "requires.profile \"{profile}\" is not a profile name"
            )));
        }
        if self.limits.wall_seconds == 0
            || self.limits.memory_bytes == 0
            || self.limits.output_bytes == 0
        {
            return Err(err("limits must all be greater than 0".into()));
        }
        if let Some(selftest) = &self.selftest {
            let program_ok = selftest.argv.first().is_some_and(|p| relative_inside(p));
            if !program_ok || selftest.timeout_seconds == 0 {
                return Err(err(
                    "selftest needs a program inside the tool directory and a positive timeout"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// Classification facts of this manifest (T08 §4.7, T01 §4.12). Hosts
    /// that do not parse (a manifest that skipped `validate`) are left out
    /// of `adds_egress` but still make the tool executable.
    #[must_use]
    pub fn facts(&self) -> ToolFacts {
        let mut referenced: Vec<String> = Vec::new();
        if matches!(self.entry.kind, EntryType::Command | EntryType::McpStdio)
            && let Some(program) = self.entry.argv.first()
        {
            referenced.push(program.clone());
        }
        if let Some(input) = &self.input {
            referenced.push(input.schema.clone());
        }
        if let Some(program) = self.selftest.as_ref().and_then(|s| s.argv.first()) {
            referenced.push(program.clone());
        }
        referenced.sort();
        referenced.dedup();
        let mut egress: Vec<HostPattern> = self
            .requires
            .network
            .iter()
            .filter_map(|h| host_pattern(h))
            .collect();
        if let Some(server) = self.entry.url.as_deref().and_then(https_host) {
            egress.push(server);
        }
        ToolFacts {
            executable: true,
            adds_egress: egress,
            adds_secret_refs: self.requires.secrets.clone(),
            referenced_files: referenced,
            files: self.requires.files.clone(),
            profile: self.requires.profile.clone(),
            limits: self.limits.clone(),
            taint_output: self.taint_output,
            selftest: self.selftest.clone(),
        }
    }
}

//! `harness/tools/<name>/tool.toml` (T08 §4.3, 02 §4.3). The manifest decides
//! what a tool is granted; the tool asks for nothing at run time.

use andromeda_core::{HostPattern, ItemName, SecretName, TaintKind};
use serde::Deserialize;

use super::{ManifestError, parse, relative_inside, schema_one};

/// The only variable a tool may use in a file root.
pub const WORKSPACE_VAR: &str = "${workspace}";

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
    pub secrets: Vec<String>,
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
    pub name: String,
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

/// What a tool adds, as T08's classification table needs it (T01 §4.12).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolFacts {
    pub executable: bool,
    pub adds_egress: Vec<String>,
    pub adds_secret_refs: Vec<SecretName>,
    /// Files inside the tool directory the manifest points at.
    pub referenced_files: Vec<String>,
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
        if self.name.parse::<ItemName>().is_err() || self.name != dir_name {
            return Err(err(format!(
                "name \"{}\" must be a valid tool name equal to its directory \"{dir_name}\"",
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
                if !url.starts_with("https://") {
                    return Err(err(format!("entry.url \"{url}\" must use https")));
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
            let rest = need.root.strip_prefix(WORKSPACE_VAR);
            let ok = match rest {
                Some("") => true,
                Some(tail) => tail.starts_with('/') && relative_inside(&tail[1..]),
                None => {
                    !need.root.contains("${")
                        && std::path::Path::new(&need.root).is_absolute()
                        && !need.root.split('/').any(|c| c == ".." || c == ".")
                }
            };
            if !ok {
                return Err(err(format!(
                    "requires.files root \"{}\" must be absolute or start with {WORKSPACE_VAR}, without \"..\"",
                    need.root
                )));
            }
        }
        for host in &self.requires.network {
            let pattern = if host.starts_with('.') {
                HostPattern::suffix(host)
            } else {
                HostPattern::exact(host)
            };
            if pattern.is_err() {
                return Err(err(format!(
                    "requires.network \"{host}\" is not a host name"
                )));
            }
        }
        if let Some(secret) = self
            .requires
            .secrets
            .iter()
            .find(|s| s.parse::<SecretName>().is_err())
        {
            return Err(err(format!(
                "requires.secrets \"{secret}\" is not a secret name"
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

    /// Classification facts of this manifest (T08 §4.7, T01 §4.12).
    ///
    /// # Panics
    /// Never on a manifest that passed [`ToolManifest::validate`].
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
        ToolFacts {
            executable: matches!(self.entry.kind, EntryType::Command | EntryType::McpStdio),
            adds_egress: self.requires.network.clone(),
            adds_secret_refs: self
                .requires
                .secrets
                .iter()
                .map(|s| s.parse().expect("validated secret name"))
                .collect(),
            referenced_files: referenced,
        }
    }
}

//! `GET /v2/harness` (T08 §4.11): the capabilities in effect, grouped by
//! harness component (02 §4.2).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use andromeda_core::{GenerationId, HarnessKind, Ring};
use serde::Serialize;

use super::materialize::{Layout, ViewError};
use crate::manifest::packages::PackagesToml;
use crate::manifest::tool::ToolManifest;
use crate::store::{Domain, Entry, GenerationStore, Manifest, Meta, Source, StoreError};

/// The components in the order §4.11 lists them.
const COMPONENTS: [&str; 11] = [
    "tools",
    "skills",
    "models",
    "policy",
    "schedules",
    "services",
    "channels",
    "ui",
    "packages",
    "hooks",
    "params",
];

/// How far back the history of an item is followed.
const MAX_CHAIN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HarnessView {
    pub generation: GenerationId,
    pub components: Vec<Component>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Component {
    pub component: &'static str,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    pub kind: HarnessKind,
    pub name: String,
    pub domain: Domain,
    pub path: String,
    pub ring: Ring,
    /// The oldest generation, back from the current one, with this item's
    /// content unchanged.
    pub since_generation: GenerationId,
    /// `factory` when the item comes from the factory layer alone;
    /// otherwise how `since_generation` came about (`change`, `rollback`,
    /// `drift`, `factory_update`).
    pub source: &'static str,
    pub summary: String,
    /// LISA's `mcp.json`, or a plugin: the MCP servers it configures, by
    /// name only (no command, argument, environment or URL, which may carry
    /// secrets), sorted; empty for a plugin without a `.mcp.json`. Absent
    /// for every other item, and where the configuration does not parse
    /// (`summary` says why), so that absent never reads as "none".
    /// Third-party servers run as LISA's own children in v0.2.0 (T11-15,
    /// `mcp wrap`, is v0.2.x), so `doctor` lists them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<Vec<String>>,
}

/// The view of the current generation. The Andromeda domain is read from
/// the materialized tree behind the `harness` link. The LISA domain is read
/// from the current generation's overlay, plus the factory plugin as
/// `plugins/andromeda`; T11 aligns those paths into `$LISA_HOME`.
///
/// # Errors
/// There is no current generation, or the store or the view cannot be read.
pub fn harness_view(store: &GenerationStore, layout: &Layout) -> Result<HarnessView, ViewError> {
    let current = store
        .pointers()?
        .current
        .ok_or_else(|| ViewError::Invalid("there is no current generation".into()))?;
    let mut view = Builder {
        history: History::load(store, current)?,
        groups: COMPONENTS.iter().map(|c| (*c, Vec::new())).collect(),
    };
    view.andromeda(&layout.link)?;
    view.lisa(store, layout);
    let mut groups = view.groups;
    Ok(HarnessView {
        generation: current,
        components: COMPONENTS
            .iter()
            .map(|c| Component {
                component: c,
                items: groups.remove(c).unwrap_or_default(),
            })
            .collect(),
    })
}

/// One item before its history is looked up.
struct Found {
    component: &'static str,
    kind: HarnessKind,
    domain: Domain,
    path: String,
    name: String,
    summary: String,
    ring: Ring,
    mcp_servers: Option<Vec<String>>,
}

struct Builder {
    history: History,
    groups: BTreeMap<&'static str, Vec<Item>>,
}

impl Builder {
    fn add(&mut self, found: Found) {
        let (since_generation, source) = self.history.since(found.domain, &found.path);
        self.groups.entry(found.component).or_default().push(Item {
            kind: found.kind,
            name: found.name,
            domain: found.domain,
            path: found.path,
            ring: found.ring,
            since_generation,
            source,
            summary: found.summary,
            mcp_servers: found.mcp_servers,
        });
    }

    fn andromeda_item(
        &mut self,
        component: &'static str,
        kind: HarnessKind,
        ring: Ring,
        path: String,
        name: String,
        summary: String,
    ) {
        self.add(Found {
            component,
            kind,
            domain: Domain::Andromeda,
            path,
            name,
            summary,
            ring,
            mcp_servers: None,
        });
    }

    /// The Andromeda domain, from the effective tree.
    fn andromeda(&mut self, tree: &Path) -> Result<(), ViewError> {
        for name in list(&tree.join("tools"))? {
            let manifest = tree.join("tools").join(&name).join("tool.toml");
            let Ok(text) = fs::read_to_string(&manifest) else {
                continue;
            };
            let summary = ToolManifest::parse(&name, &text)
                .map_or_else(|e| format!("unreadable: {e}"), |m| m.description);
            self.andromeda_item(
                "tools",
                HarnessKind::Tool,
                Ring::Ring2,
                format!("tools/{name}"),
                name,
                summary,
            );
        }
        for (file, kind) in [
            ("providers.toml", HarnessKind::ModelProvider),
            ("routes.toml", HarnessKind::ModelRoute),
        ] {
            if tree.join("models").join(file).is_file() {
                let stem = file.trim_end_matches(".toml").to_owned();
                self.andromeda_item(
                    "models",
                    kind,
                    Ring::Ring1,
                    format!("models/{file}"),
                    stem,
                    String::new(),
                );
            }
        }
        for (dir, kind, ring) in [
            ("policy", HarnessKind::PolicyRule, Ring::Ring1),
            ("schedules", HarnessKind::Schedule, Ring::Ring2),
            ("services", HarnessKind::Service, Ring::Ring2),
        ] {
            for file in list(&tree.join(dir))? {
                if let Some(stem) = file.strip_suffix(".toml") {
                    self.andromeda_item(
                        dir,
                        kind,
                        ring,
                        format!("{dir}/{file}"),
                        stem.to_owned(),
                        String::new(),
                    );
                }
            }
        }
        for name in list(&tree.join("ui"))? {
            self.andromeda_item(
                "ui",
                HarnessKind::UiPanel,
                Ring::Ring2,
                format!("ui/{name}"),
                name,
                String::new(),
            );
        }
        if let Ok(text) = fs::read_to_string(tree.join("packages.toml")) {
            match PackagesToml::parse(&text) {
                Ok(packages) => {
                    for declared in packages.entries() {
                        let name =
                            format!("{}:{}", wire_name(&declared.manager), declared.entry.name);
                        let summary = declared.entry.version.clone().unwrap_or_default();
                        self.andromeda_item(
                            "packages",
                            HarnessKind::Package,
                            Ring::Ring2,
                            "packages.toml".into(),
                            name,
                            summary,
                        );
                    }
                }
                Err(e) => self.andromeda_item(
                    "packages",
                    HarnessKind::Package,
                    Ring::Ring2,
                    "packages.toml".into(),
                    "packages.toml".into(),
                    format!("unreadable: {e}"),
                ),
            }
        }
        if tree.join("harness.toml").is_file() {
            self.andromeda_item(
                "params",
                HarnessKind::HarnessParam,
                Ring::Ring1,
                "harness.toml".into(),
                "harness".into(),
                String::new(),
            );
        }
        Ok(())
    }

    /// The LISA domain, from the overlay; the factory plugin is Ring 0.
    /// `mcp.json` and a plugin's `.mcp.json` give their servers' names; a
    /// plugin without one, none.
    fn lisa(&mut self, store: &GenerationStore, layout: &Layout) {
        if layout.factory_lisa.is_dir() {
            self.add(Found {
                component: "hooks",
                kind: HarnessKind::Hook,
                domain: Domain::Lisa,
                path: "plugins/andromeda".into(),
                name: "andromeda".into(),
                summary: "the policy gate (Ring 0)".into(),
                ring: Ring::Ring0,
                mcp_servers: None,
            });
        }
        let objects: BTreeMap<String, Entry> = self
            .history
            .current()
            .entries
            .iter()
            .filter(|e| e.domain == Domain::Lisa && e.is_put())
            .map(|e| (e.path.clone(), e.clone()))
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        let puts: Vec<String> = self
            .history
            .current()
            .entries
            .iter()
            .filter(|e| e.domain == Domain::Lisa && e.is_put())
            .map(|e| e.path.clone())
            .collect();
        for path in puts {
            let Some((component, kind, item, name)) = lisa_item(&path) else {
                continue;
            };
            if seen.insert(item.clone()) {
                let config = if item == "mcp.json" {
                    Some((item.clone(), false))
                } else if kind == HarnessKind::Hook {
                    Some((format!("{item}/.mcp.json"), true))
                } else {
                    None
                };
                let (mcp_servers, summary) = match config {
                    Some((file, plugin)) if objects.contains_key(&file) => {
                        match server_names(store, &objects[&file], plugin) {
                            Ok(names) => (Some(names), String::new()),
                            Err(e) => (None, format!("{file}: {e}")),
                        }
                    }
                    Some((_, true)) => (Some(Vec::new()), String::new()),
                    _ => (None, String::new()),
                };
                self.add(Found {
                    component,
                    kind,
                    domain: Domain::Lisa,
                    path: item,
                    name,
                    summary,
                    ring: Ring::Ring2,
                    mcp_servers,
                });
            }
        }
    }
}

/// The server names of an MCP configuration in the store: `mcpServers`
/// of `mcp.json`, or a plugin's `.mcp.json` (which may be the table
/// itself), sorted.
fn server_names(
    store: &GenerationStore,
    entry: &Entry,
    plugin: bool,
) -> Result<Vec<String>, String> {
    let crate::store::EntryOp::Put { sha256, .. } = &entry.op else {
        return Err("not a file".into());
    };
    let bytes = store.objects().get(sha256).map_err(|e| e.to_string())?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("not JSON: {e}"))?;
    let servers = crate::change::mcp_servers(&value, plugin)?;
    Ok(servers.keys().cloned().collect())
}

/// The component, kind, item path and name of a tracked LISA path.
fn lisa_item(path: &str) -> Option<(&'static str, HarnessKind, String, String)> {
    let mut parts = path.splitn(3, '/');
    let first = parts.next()?;
    let second = parts.next();
    Some(match (first, second) {
        ("skills", Some(slug)) => (
            "skills",
            HarnessKind::Skill,
            format!("skills/{slug}"),
            slug.to_owned(),
        ),
        ("plugins", Some(name)) if name != "andromeda" => (
            "hooks",
            HarnessKind::Hook,
            format!("plugins/{name}"),
            name.to_owned(),
        ),
        ("channels.json", None) => (
            "channels",
            HarnessKind::Channel,
            path.to_owned(),
            "channels".into(),
        ),
        ("heartbeat.json", None) => (
            "schedules",
            HarnessKind::Schedule,
            path.to_owned(),
            "heartbeat".into(),
        ),
        ("mcp.json", None) => (
            "tools",
            HarnessKind::LisaConfig,
            path.to_owned(),
            "mcp".into(),
        ),
        _ => return None,
    })
}

/// A core enum's wire name (`apt`, `npm`, …).
fn wire_name(value: &impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// File and directory names in `dir`, sorted; none when it is absent.
fn list(dir: &Path) -> Result<Vec<String>, ViewError> {
    let entries = match fs::read_dir(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other.map_err(|source| ViewError::Io {
            path: dir.to_owned(),
            source,
        })?,
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    Ok(names)
}

/// The current generation and its ancestors, newest first.
struct History {
    chain: Vec<(Meta, Manifest)>,
}

impl History {
    fn load(store: &GenerationStore, current: GenerationId) -> Result<Self, ViewError> {
        let mut chain = Vec::new();
        let mut next = Some(current);
        while let Some(generation) = next {
            if chain.len() >= MAX_CHAIN {
                break;
            }
            // Cleanup (T08-15) removes old generations: the history then
            // starts at the oldest one still there (#215 review).
            let meta = match store.meta(generation) {
                Err(StoreError::NotFound(_)) if !chain.is_empty() => break,
                other => other?,
            };
            next = meta.parent;
            chain.push((meta, store.manifest(generation)?));
        }
        Ok(Self { chain })
    }

    fn current(&self) -> &Manifest {
        &self.chain[0].1
    }

    /// Since when the item at `path` (a file, or a directory and all below
    /// it) has had its current content, and where that came from.
    fn since(&self, domain: Domain, path: &str) -> (GenerationId, &'static str) {
        let below = format!("{path}/");
        let signature = |m: &Manifest| -> Vec<Entry> {
            m.entries
                .iter()
                .filter(|e| e.domain == domain && (e.path == path || e.path.starts_with(&below)))
                .cloned()
                .collect()
        };
        let now = signature(self.current());
        let factory = &self.current().factory_digest;
        let mut since = 0;
        for (i, (_, manifest)) in self.chain.iter().enumerate() {
            let same = signature(manifest) == now
                && (!now.is_empty() || &manifest.factory_digest == factory);
            if !same {
                break;
            }
            since = i;
        }
        let meta = &self.chain[since].0;
        let source = if now.is_empty() {
            "factory"
        } else {
            match meta.source {
                Source::Factory {} => "factory",
                Source::Change { .. } => "change",
                Source::Rollback { .. } => "rollback",
                Source::Drift {} => "drift",
                Source::FactoryUpdate {} => "factory_update",
            }
        };
        (meta.generation, source)
    }
}

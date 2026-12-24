//! V5–V12 (T08 §4.7, T08-6): deterministic checks of a proposal's
//! effective new content against its base generation, run in order.
//!
//! - V5–V7 reject: a manifest that does not parse (`manifest_invalid`), a
//!   reference that does not hold (`reference_invalid`), an embedded
//!   secret (`embedded_secret`). The first error ends validation and the
//!   proposal is left as it was.
//! - V8–V12 never reject: they fill `executable`, `adds_egress`,
//!   `adds_secret_refs`, `packages` and `direction`. The proposal is then
//!   sealed again, so the digest binds the refined classification.
//!
//! Every check reads the tree apply would produce (`tree.rs`), never the
//! proposer's description of it. What other modules own is behind the
//! seams of [`Validators`]: andromedad wires them (T08-7).

mod direction;
mod egress;
mod manifests;
mod secret;
mod tree;

use std::collections::{BTreeMap, BTreeSet};

use andromeda_core::action::MAX_ARGV_BYTES;
use andromeda_core::{
    ChangeClassification, ChangeDirection, GenerationId, HostPattern, PackageManager, Ring,
    SecretName,
};
use serde::Serialize;
use serde_json::Value;

pub use direction::harness_direction;
pub(crate) use egress::mcp_servers;
pub use egress::{ChannelUrls, host_text, url_host};
pub use manifests::AfterOrder;

use super::propose::{ChangeError, Operation, Proposal};
use super::table::classify_path;
use crate::manifest::harness::UNUSED_SETTING;
use crate::manifest::{ManifestError, parse};
use crate::store::{Domain, GenerationStore};
use crate::view::Layout;
use crate::{HarnessToml, PackagesToml, ToolManifest};
use egress::{ModelsOwned, tree_hosts};
use tree::Tree;

/// Most packages one `packages.toml` declares.
pub const MAX_PACKAGES: usize = 1024;
/// Most tools, services and schedules one generation has. A change that
/// would pass a limit is refused only when it adds to the count.
pub const MAX_TOOLS: usize = 256;
pub const MAX_SERVICES: usize = 64;
pub const MAX_SCHEDULES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
}

/// One finding (T08 §4.5 `validation.findings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// Stable: `manifest_invalid`, `reference_invalid`, `embedded_secret`
    /// for errors; `secret_missing`, `cost_budget_without_pricing`,
    /// `unused_setting` or a T05 code for warnings.
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<Domain>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
}

/// `validation` of a change (T08 §4.5). `ok` is false exactly when a
/// finding is an error; the change is then rejected (§4.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Validation {
    pub ok: bool,
    pub findings: Vec<Finding>,
}

impl Validation {
    /// The error that rejects the change.
    #[must_use]
    pub fn rejection(&self) -> Option<&Finding> {
        self.findings.iter().find(|f| f.severity == Severity::Error)
    }
}

/// A file handed to a seam: its path in the Andromeda domain and its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextFile<'a> {
    pub path: &'a str,
    pub text: &'a str,
}

/// T05's secret store (V7, V10).
pub trait SecretValues {
    /// The names of stored secrets whose value appears in `haystack`
    /// (`SecretStore::scan`: literally, in base64 or in hex).
    fn scan(&self, haystack: &[u8]) -> Vec<SecretName>;
    /// Whether a secret of this name is stored. A reference to one that is
    /// not only warns (`secret_missing`, T08 §4.3).
    fn contains(&self, name: &SecretName) -> bool;
}

/// A generation's model files; `None` where it has no such file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModelsText<'a> {
    pub providers: Option<&'a str>,
    pub routes: Option<&'a str>,
}

/// V5's warning code when a change leaves the generation without the
/// default (`chat`) route its base has (release item 46). T02's
/// `ChangeFacts.removes_default_route` is set from a finding with this code,
/// so the change asks a person (coordinator, 2026-12-14): match on this
/// constant, never a copy of the string.
pub const REMOVES_DEFAULT_ROUTE: &str = "removes_default_route";

/// V5's warning code when a change leaves the generation without a default
/// route and the base's model files do not compile, so whether it removes
/// one cannot be told. T02 asks about it as if it did (ADR 0007): match on
/// this constant too.
pub const DEFAULT_ROUTE_UNKNOWN: &str = "default_route_unknown";

/// What a compiled model configuration declares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelFacts {
    /// The enabled providers' upstream hosts (T05 `upstream_hosts`).
    pub hosts: Vec<HostPattern>,
    /// The secrets the providers name.
    pub secrets: Vec<SecretName>,
    /// T05's warnings, `(code, message)`.
    pub warnings: Vec<(String, String)>,
    /// The routes name a default (`chat`) model. A change whose base has
    /// one and whose result has none is warned of (`removes_default_route`,
    /// release item 46): `model.route` does not apply without one, so the
    /// verification would not notice.
    pub default_route: bool,
}

/// T05's model registry (`models/providers.toml`, `models/routes.toml`).
pub trait ModelRegistry {
    /// V5, V9, V10: compile the files with the built-in registry (T05
    /// `compile_models`). `Err` is T05's first error, refused as
    /// `manifest_invalid`.
    ///
    /// # Errors
    /// The files do not compile.
    fn compile(&self, files: ModelsText<'_>) -> Result<ModelFacts, String>;

    /// V12 (T05 `models_direction`, T05-14). Until that is wired, any
    /// difference loosens (T02 §4.10: what cannot be shown no wider).
    fn direction(&self, old: ModelsText<'_>, new: ModelsText<'_>) -> ChangeDirection {
        if old == new {
            ChangeDirection::Neutral
        } else {
            ChangeDirection::Loosen
        }
    }
}

/// T02's rules (`policy/*.toml`, the generation layer).
pub trait PolicyRules {
    /// V5: the layer, every file in path order, compiles with the built-in
    /// rules (T02 `RuleSet::compile`). `Err` is refused as
    /// `manifest_invalid`.
    ///
    /// # Errors
    /// The layer does not compile.
    fn check(&self, layer: &[TextFile<'_>]) -> Result<(), String>;

    /// V12 (T02 `rules_direction`, T02-11). Until that is wired, any
    /// difference loosens.
    fn direction(&self, old: &[TextFile<'_>], new: &[TextFile<'_>]) -> ChangeDirection {
        if old == new {
            ChangeDirection::Neutral
        } else {
            ChangeDirection::Loosen
        }
    }
}

/// When a package manager's part of a change is applied here (T06 §4.4.3;
/// T08 §4.7 V11, coordinator, 2026-12-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageAvailability {
    /// With the change.
    Now,
    /// Accepted, applied at the next start: apt while the root package
    /// channel is off or unavailable (`andromeda-init` in a container, the
    /// one-shot unit on a VM, installs `[[apt]]` then). The approval must
    /// say so; V11 adds a `package_next_start` warning.
    NextStart(String),
    /// Refused (`manager_unavailable`): the running image has no such
    /// manager, or there is no channel for it at all.
    Unavailable(String),
}

/// Which package managers this deployment can run, and when (V11).
pub trait PackageManagers {
    /// Whether `manager`'s packages can be removed (and, unless
    /// [`PackageManagers::install_availability`] says otherwise, installed).
    fn availability(&self, manager: PackageManager) -> PackageAvailability;

    /// Whether `manager`'s packages can be installed: an install may need
    /// what a removal does not (the network). [`Self::availability`] unless
    /// a deployment says otherwise.
    fn install_availability(&self, manager: PackageManager) -> PackageAvailability {
        self.availability(manager)
    }
}

/// `apt`, `npm`, … as `packages.toml` spells them.
fn manager_name(manager: PackageManager) -> String {
    serde_json::to_value(manager)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// A Linux image. apt runs now when T06's `privileged_executor()` holds
/// (the root channel available, and mode `on`, or `auto` in a disposable
/// posture), otherwise at the next start. npm, pip and cargo run on the
/// `package-install` profile (T06 §4.2) when their program is in the
/// running image: the v0.2 `cli` image ships npm only, so pip and cargo
/// need their package (`python3-pip`, `cargo`) added through apt first.
/// Their installs also need T06-11's egress proxy (the allowlist network):
/// without it they are refused at proposal (coordinator 2026-12-13, #380
/// review), not after approval; their removals run offline. `pkg` and
/// `other` have no channel here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePackageManagers {
    /// T06's `privileged_executor()`, not the helper's `available` alone,
    /// and the egress proxy running (the root channel's index update and
    /// downloads go through it).
    pub apt_channel: bool,
    /// The managers whose program the running image has
    /// ([`ImagePackageManagers::probe`]).
    pub programs: Vec<PackageManager>,
    /// T06-11's egress proxy runs (the executor's `ExecConfig.egress`).
    pub egress_proxy: bool,
}

impl ImagePackageManagers {
    /// The programs `npm`, `pip3` (or `pip`) and `cargo` found in `dirs`
    /// (the `package-install` profile's `PATH`).
    #[must_use]
    pub fn probe(apt_channel: bool, egress_proxy: bool, dirs: &[&std::path::Path]) -> Self {
        let has = |names: &[&str]| {
            dirs.iter()
                .any(|d| names.iter().any(|n| d.join(n).is_file()))
        };
        let programs = [
            (PackageManager::Npm, &["npm"][..]),
            (PackageManager::Pip, &["pip3", "pip"][..]),
            (PackageManager::Cargo, &["cargo"][..]),
        ]
        .into_iter()
        .filter(|(_, names)| has(names))
        .map(|(m, _)| m)
        .collect();
        Self {
            apt_channel,
            programs,
            egress_proxy,
        }
    }
}

impl PackageManagers for ImagePackageManagers {
    fn availability(&self, manager: PackageManager) -> PackageAvailability {
        match manager {
            PackageManager::Apt if self.apt_channel => PackageAvailability::Now,
            // What the next start does (#380 review): `andromeda-init`
            // installs `[[apt]]`; it removes nothing, and what it installs
            // is not counted as Andromeda's, so a later removal leaves it.
            PackageManager::Apt => PackageAvailability::NextStart(
                "the root package channel is off or unavailable here, so apt packages are \
                 installed at the next start; one taken off the list stays installed (an \
                 operator removes it)"
                    .into(),
            ),
            PackageManager::Npm | PackageManager::Pip | PackageManager::Cargo
                if self.programs.contains(&manager) =>
            {
                PackageAvailability::Now
            }
            PackageManager::Npm | PackageManager::Pip | PackageManager::Cargo => {
                PackageAvailability::Unavailable(format!(
                    "the running image has no {0} (add its package through apt first)",
                    manager_name(manager)
                ))
            }
            PackageManager::Pkg | PackageManager::Other => PackageAvailability::Unavailable(
                format!("there is no package channel for {}", manager_name(manager)),
            ),
        }
    }

    fn install_availability(&self, manager: PackageManager) -> PackageAvailability {
        match self.availability(manager) {
            PackageAvailability::Now
                if !self.egress_proxy
                    && matches!(
                        manager,
                        PackageManager::Npm | PackageManager::Pip | PackageManager::Cargo
                    ) =>
            {
                PackageAvailability::Unavailable(format!(
                    "{} installs need the egress proxy, which is not running here",
                    manager_name(manager)
                ))
            }
            other => other,
        }
    }
}

/// Most apt names one run takes (T06's `MAX_APT_PACKAGES`).
const MAX_APT_NAMES: usize = 256;

/// Debian policy for package names (§5.6.1), as T06's
/// `debian_package_name`: at least two characters of `[a-z0-9+.-]`,
/// starting with a letter or digit.
fn debian_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 2
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(b))
}

/// T06's profile table: whether a harness tool may name a sandbox profile
/// in `requires.profile` (not `service-lisa` or `package-install`, for
/// example).
pub trait ToolProfiles {
    fn usable(&self, profile: &str) -> bool;
}

impl<F: Fn(&str) -> bool> ToolProfiles for F {
    fn usable(&self, profile: &str) -> bool {
        self(profile)
    }
}

/// T04's service manifests (V5, V6): every `services/*.toml` of the new
/// generation, in path order. [`AfterOrder`] until #197 lands.
pub trait ServiceManifests {
    /// # Errors
    /// The first manifest that does not parse or does not hold together,
    /// with its code.
    fn check(&self, services: &[TextFile<'_>]) -> Result<(), ManifestError>;
}

/// T11's channel table (V9): the hosts a LISA channel reaches.
/// [`ChannelUrls`] until T11 publishes it.
pub trait ChannelHosts {
    /// # Errors
    /// The hosts cannot be told; the change is refused (`manifest_invalid`).
    fn hosts(&self, name: &str, config: &Value) -> Result<Vec<HostPattern>, String>;
}

/// What V5–V12 need from other modules. andromedad builds one per
/// validation.
pub struct Validators<'a> {
    pub secrets: &'a dyn SecretValues,
    pub models: &'a dyn ModelRegistry,
    pub policy: &'a dyn PolicyRules,
    pub tool_profiles: &'a dyn ToolProfiles,
    pub services: &'a dyn ServiceManifests,
    pub channels: &'a dyn ChannelHosts,
    /// Which package managers can run here (V11).
    pub package_managers: &'a dyn PackageManagers,
    /// Whether T05's price table is on (`harness.toml`'s cost budgets warn
    /// otherwise, F05 §3.2).
    pub pricing_enabled: bool,
}

/// Run V5–V12 on `proposal` against its base generation. On success the
/// classification is refined and the proposal sealed again; on an error
/// finding the proposal is unchanged and the returned validation is not
/// `ok`.
///
/// # Errors
/// The store, an object or a factory file cannot be read (`internal`), or
/// the refined classification is not self-consistent.
pub fn validate(
    store: &GenerationStore,
    layout: &Layout,
    proposal: &mut Proposal,
    validators: &Validators<'_>,
) -> Result<Validation, ChangeError> {
    let base = store.manifest(proposal.base_generation)?;
    let old = Tree::of(store, layout, &base)?;
    let new = Tree::after(store, layout, &base, &proposal.operations)?;
    let (changed, removed) = new.changes(&old);
    // What the proposer named and whatever else the tree changes (a delete
    // can bring a factory file back): every check looks at both.
    let mut examined: BTreeSet<(Domain, String)> = changed.into_iter().collect();
    for op in &proposal.operations {
        if let Operation::Put { domain, path, .. } = op {
            examined.insert((*domain, path.clone()));
        }
    }
    let mut check = Check {
        proposal: &*proposal,
        old: &old,
        new: &new,
        examined: examined.into_iter().collect(),
        removed,
        v: validators,
        warnings: Vec::new(),
        panels: std::cell::RefCell::default(),
    };
    let outcome = check.run();
    let mut findings = check.warnings;
    match outcome {
        Ok(classification) => {
            proposal.classification = classification;
            proposal.seal();
            Ok(Validation { ok: true, findings })
        }
        Err(Stop::Finding(finding)) => {
            findings.push(finding);
            Ok(Validation {
                ok: false,
                findings,
            })
        }
        Err(Stop::Internal(err)) => Err(err),
    }
}

/// The hosts generation `generation` declares: provider upstreams,
/// channels, tools' `requires.network` and `mcp_http` servers, and HTTP MCP
/// servers in LISA's `mcp.json` and plugins (T08 §4.7 V9). Sorted, without
/// repeats. This is the `manifest` list of T02's `harness_egress_hosts`
/// for the current generation; V9 puts the hosts a change adds to it into
/// `adds_egress`.
///
/// # Errors
/// The generation, an object or a factory file cannot be read.
pub fn generation_hosts(
    store: &GenerationStore,
    layout: &Layout,
    generation: GenerationId,
    models: &dyn ModelRegistry,
    channels: &dyn ChannelHosts,
) -> Result<Vec<HostPattern>, ChangeError> {
    let manifest = store.manifest(generation)?;
    tree_hosts(&Tree::of(store, layout, &manifest)?, models, channels)
}

enum Stop {
    Finding(Finding),
    Internal(ChangeError),
}

impl From<ChangeError> for Stop {
    fn from(err: ChangeError) -> Self {
        Self::Internal(err)
    }
}

impl From<crate::store::StoreError> for Stop {
    fn from(err: crate::store::StoreError) -> Self {
        Self::Internal(err.into())
    }
}

fn error(code: &str, domain: Domain, path: &str, message: impl Into<String>) -> Stop {
    Stop::Finding(Finding {
        severity: Severity::Error,
        code: code.to_owned(),
        domain: Some(domain),
        path: Some(path.to_owned()),
        message: message.into(),
    })
}

fn invalid(domain: Domain, path: &str, message: impl Into<String>) -> Stop {
    error("manifest_invalid", domain, path, message)
}

fn reference(domain: Domain, path: &str, message: impl Into<String>) -> Stop {
    error("reference_invalid", domain, path, message)
}

/// A manifest error as a finding: its own code and file.
fn manifest(err: &ManifestError) -> Stop {
    error(err.code(), Domain::Andromeda, &err.file, err.to_string())
}

/// `tools/<name>/…` → `name`.
fn tool_dir(domain: Domain, path: &str) -> Option<&str> {
    match (domain, path.split('/').collect::<Vec<_>>().as_slice()) {
        (Domain::Andromeda, ["tools", name, _, ..]) => Some(name),
        _ => None,
    }
}

/// `<name>.toml`, as the table names manifests: exactly, lower case.
fn toml_file(name: &str) -> bool {
    name.strip_suffix(".toml")
        .is_some_and(|stem| !stem.is_empty())
}

/// `<dir>/<name>.toml`, directly in `dir`.
fn manifest_in(dir: &str, path: &str) -> bool {
    path.strip_prefix(dir)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|f| !f.contains('/') && toml_file(f))
}

fn is_policy(path: &str) -> bool {
    manifest_in("policy", path)
}

fn is_service(path: &str) -> bool {
    manifest_in("services", path)
}

fn is_schedule(path: &str) -> bool {
    manifest_in("schedules", path)
}

/// How many tools, services or schedules a tree has.
fn components(tree: &Tree<'_>, prefix: &'static str) -> usize {
    let paths = tree.under(Domain::Andromeda, prefix);
    match prefix {
        "tools/" => paths
            .filter_map(|p| tool_dir(Domain::Andromeda, p))
            .collect::<BTreeSet<_>>()
            .len(),
        "services/" => paths.filter(|p| is_service(p)).count(),
        _ => paths.filter(|p| is_schedule(p)).count(),
    }
}

/// A tool directory's relative path written as the tree names it: `.`
/// and empty segments dropped (the manifest rules already refuse `..`).
fn inside(dir: &str, rel: &str) -> String {
    let rel: Vec<&str> = rel
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    format!("tools/{dir}/{}", rel.join("/"))
}

/// The file starts as a script: `#!`, also after a UTF-8 byte order mark.
fn shebang(bytes: &[u8]) -> bool {
    bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(bytes)
        .starts_with(b"#!")
}

/// A UI manifest that launches code: a table with `type` `command` or
/// `html` anywhere, or with `argv` or `command` (T13 §4.8: `command`
/// actions and `html` panels).
fn ui_code(table: &toml::Table) -> bool {
    let mut stack = vec![table];
    while let Some(table) = stack.pop() {
        if table.contains_key("argv")
            || table.contains_key("command")
            || table
                .get("type")
                .and_then(toml::Value::as_str)
                .is_some_and(|t| t == "command" || t == "html")
        {
            return true;
        }
        for value in table.values() {
            match value {
                toml::Value::Table(t) => stack.push(t),
                toml::Value::Array(items) => {
                    stack.extend(items.iter().filter_map(toml::Value::as_table));
                }
                _ => {}
            }
        }
    }
    false
}

struct Check<'p, 't, 'v> {
    proposal: &'p Proposal,
    old: &'t Tree<'t>,
    new: &'t Tree<'t>,
    /// Paths the change puts, and every other path whose file is new or
    /// differs in the new tree, in order.
    examined: Vec<(Domain, String)>,
    /// Paths the base has and the new tree does not.
    removed: Vec<(Domain, String)>,
    v: &'v Validators<'v>,
    warnings: Vec<Finding>,
    /// Whether each `ui/panels/<panel>/panel.toml` of the new tree makes
    /// the panel code (V8), parsed once per panel.
    panels: std::cell::RefCell<BTreeMap<String, bool>>,
}

impl Check<'_, '_, '_> {
    fn run(&mut self) -> Result<ChangeClassification, Stop> {
        self.v5()?;
        self.v6()?;
        self.v7()?;
        let mut classification = self.proposal.classification.clone();
        classification.executable = self.v8()?;
        classification.adds_egress = self.v9()?;
        classification.adds_secret_refs = self.v10()?;
        classification.packages = self.v11()?;
        classification.direction = self.v12()?;
        // A Ring 1 change that also brings executable content, egress,
        // secret references or packages is never shown as tightening or
        // neutral: a policy that lets a tightening through unasked would
        // let its Ring 2 part through too (#248 review, coordinator,
        // 2026-12-06; T02 row 6 is fixed on its side as well).
        if classification.ring == Ring::Ring1
            && (classification.executable
                || !classification.adds_egress.is_empty()
                || !classification.adds_secret_refs.is_empty()
                || !classification.packages.is_empty())
        {
            classification.direction = ChangeDirection::Loosen;
        }
        classification
            .validate()
            .map_err(|e| Stop::Internal(ChangeError::Invalid(e.to_string())))?;
        Ok(classification)
    }

    fn warn(&mut self, code: &str, path: Option<&str>, message: impl Into<String>) {
        self.warnings.push(Finding {
            severity: Severity::Warning,
            code: code.to_owned(),
            domain: path.map(|_| Domain::Andromeda),
            path: path.map(str::to_owned),
            message: message.into(),
        });
    }

    /// Whether the change names, changes or removes a matching path.
    fn touched(&self, domain: Domain, pred: impl Fn(&str) -> bool) -> bool {
        self.proposal
            .operations
            .iter()
            .any(|op| op.domain() == domain && pred(op.path()))
            || self
                .examined
                .iter()
                .chain(&self.removed)
                .any(|(d, p)| *d == domain && pred(p))
    }

    /// The new content at `path`, which must be UTF-8 (V5).
    fn text(&self, domain: Domain, path: &str) -> Result<Option<String>, Stop> {
        match self.new.read(domain, path)? {
            None => Ok(None),
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| invalid(domain, path, format!("{path} is not UTF-8 text"))),
        }
    }

    fn json(&self, path: &str) -> Result<Value, Stop> {
        let text = self.text(Domain::Lisa, path)?.unwrap_or_default();
        serde_json::from_str(&text).map_err(|e| invalid(Domain::Lisa, path, format!("{path}: {e}")))
    }

    /// Every policy file of `tree`, in path order.
    fn layer(tree: &Tree<'_>) -> Result<Vec<(String, String)>, Stop> {
        let paths: Vec<String> = tree
            .under(Domain::Andromeda, "policy/")
            .filter(|p| is_policy(p))
            .map(str::to_owned)
            .collect();
        let mut out = Vec::new();
        for path in paths {
            let bytes = tree.read(Domain::Andromeda, &path)?.unwrap_or_default();
            out.push((path, String::from_utf8_lossy(&bytes).into_owned()));
        }
        Ok(out)
    }

    fn files(layer: &[(String, String)]) -> Vec<TextFile<'_>> {
        layer
            .iter()
            .map(|(path, text)| TextFile { path, text })
            .collect()
    }

    /// V5: every examined manifest parses by its category; the model,
    /// policy and service layers are checked whole when any of their files
    /// changes.
    fn v5(&mut self) -> Result<(), Stop> {
        for (domain, path) in self.examined.clone() {
            match domain {
                Domain::Andromeda => self.v5_andromeda(&path)?,
                Domain::Lisa => self.v5_lisa(&path)?,
            }
        }
        self.v5_layers()
    }

    fn v5_andromeda(&mut self, path: &str) -> Result<(), Stop> {
        const D: Domain = Domain::Andromeda;
        let segments: Vec<&str> = path.split('/').collect();
        match segments.as_slice() {
            ["harness.toml"] => {
                let text = self.text(D, path)?.unwrap_or_default();
                let (new, warnings) =
                    HarnessToml::parse(&text, self.v.pricing_enabled).map_err(|e| manifest(&e))?;
                for w in warnings {
                    self.warn(w.code(), Some(path), format!("{path}: {}", w.code()));
                }
                // A base that does not parse says nothing: every key set to
                // other than its default counts as changed.
                let base = self.old.read(D, path)?;
                let base = base
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|t| HarnessToml::parse(&t, true).ok())
                    .map_or_else(|| HarnessToml::parse("schema = 1\n", true), Ok)
                    .map_err(|e| manifest(&e))?;
                let unused = HarnessToml::unused_changes(&base.0, &new);
                if !unused.is_empty() {
                    self.warn(
                        UNUSED_SETTING,
                        Some(path),
                        format!(
                            "{path}: nothing in this version reads {}: the change will be \
                             recorded as applied and have no effect",
                            unused.join(", ")
                        ),
                    );
                }
            }
            ["packages.toml"] => {
                let text = self.text(D, path)?.unwrap_or_default();
                let packages = PackagesToml::parse(&text).map_err(|e| manifest(&e))?;
                let count = packages.entries().count();
                if count > MAX_PACKAGES {
                    return Err(invalid(
                        D,
                        path,
                        format!("{count} packages, more than {MAX_PACKAGES}"),
                    ));
                }
            }
            ["tools", name, "tool.toml"] => {
                let text = self.text(D, path)?.unwrap_or_default();
                let tool = ToolManifest::parse(name, &text).map_err(|e| manifest(&e))?;
                for (what, argv) in [
                    ("entry.argv", Some(&tool.entry.argv)),
                    ("selftest.argv", tool.selftest.as_ref().map(|s| &s.argv)),
                ] {
                    let bytes: usize = argv.map_or(0, |a| a.iter().map(|w| w.len() + 1).sum());
                    if bytes > MAX_ARGV_BYTES {
                        return Err(invalid(
                            D,
                            path,
                            format!("{what} is over {MAX_ARGV_BYTES} bytes"),
                        ));
                    }
                }
            }
            ["schedules", _] if is_schedule(path) => {
                let text = self.text(D, path)?.unwrap_or_default();
                manifests::schedule(path, &text).map_err(|e| manifest(&e))?;
            }
            ["ui", .., last] if toml_file(last) => {
                // The rest of T13 §4.8 is T08-16's.
                let text = self.text(D, path)?.unwrap_or_default();
                parse::<toml::Table>(path, &text).map_err(|e| manifest(&e))?;
            }
            _ => {}
        }
        Ok(())
    }

    fn v5_lisa(&self, path: &str) -> Result<(), Stop> {
        const D: Domain = Domain::Lisa;
        let bad = |m: String| invalid(D, path, format!("{path}: {m}"));
        let segments: Vec<&str> = path.split('/').collect();
        match segments.as_slice() {
            ["mcp.json"] | ["plugins", _, ".mcp.json"] => {
                let value = self.json(path)?;
                let servers = mcp_servers(&value, path != "mcp.json").map_err(bad)?;
                egress::mcp_hosts(servers).map_err(bad)?;
                Self::no_reserved_expansion(path, &value)?;
            }
            ["channels.json"] => {
                let value = self.json(path)?;
                for (name, config) in egress::channels(&value).map_err(bad)? {
                    self.v.channels.hosts(name, config).map_err(bad)?;
                }
                Self::no_reserved_expansion(path, &value)?;
            }
            ["heartbeat.json"] => {
                let value = self.json(path)?;
                if !value
                    .as_object()
                    .and_then(|o| o.get("tasks"))
                    .is_some_and(Value::is_array)
                {
                    return Err(bad("must be an object with a tasks array".into()));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn v5_layers(&mut self) -> Result<(), Stop> {
        use Domain::Andromeda;
        if self.touched(Andromeda, |p| p.starts_with("models/")) {
            for path in ["models/providers.toml", "models/routes.toml"] {
                self.text(Andromeda, path)?;
            }
            let files = ModelsOwned::of(self.new)?;
            let facts = self
                .v
                .models
                .compile(files.text())
                .map_err(|m| invalid(Andromeda, "models", m))?;
            for (code, message) in facts.warnings {
                self.warn(&code, Some("models"), message);
            }
            // Release item 46: a generation without a default route skips
            // `model.route`, so removing the base's is said here, where the
            // approver sees it, and T02 asks about it (`removes_default_route`).
            // A base that does not compile cannot tell: said too
            // (`default_route_unknown`), and T02 asks as if it did (ADR 0007:
            // what cannot be told is never taken as "no").
            if !facts.default_route {
                let base = ModelsOwned::of(self.old)?;
                match self.v.models.compile(base.text()) {
                    Ok(base) if base.default_route => self.warn(
                        REMOVES_DEFAULT_ROUTE,
                        Some("models/routes.toml"),
                        "the change removes the default (chat) model route the current \
                         generation has: model.route will not apply to the new generation, \
                         and LISA will have no default model until a route is set again",
                    ),
                    Ok(_) => {}
                    Err(error) => self.warn(
                        DEFAULT_ROUTE_UNKNOWN,
                        Some("models/routes.toml"),
                        format!(
                            "the new generation has no default (chat) model route, and the \
                             current generation's model files do not compile ({error}), so \
                             whether the change removes one cannot be told: it is asked about \
                             as if it did"
                        ),
                    ),
                }
            }
        }
        if self.touched(Andromeda, is_policy) {
            let layer = Self::layer(self.new)?;
            for (path, _) in &layer {
                self.text(Andromeda, path)?;
            }
            self.v
                .policy
                .check(&Self::files(&layer))
                .map_err(|m| invalid(Andromeda, "policy", m))?;
        }
        if self.touched(Andromeda, is_service) {
            let mut services = Vec::new();
            let paths: Vec<String> = self
                .new
                .under(Andromeda, "services/")
                .filter(|p| is_service(p))
                .map(str::to_owned)
                .collect();
            for path in paths {
                let text = self.text(Andromeda, &path)?.unwrap_or_default();
                services.push((path, text));
            }
            self.v
                .services
                .check(&Self::files(&services))
                .map_err(|e| manifest(&e))?;
        }
        Ok(())
    }

    fn no_reserved_expansion(path: &str, value: &Value) -> Result<(), Stop> {
        match manifests::reserved_expansion(value) {
            Some(name) => Err(invalid(
                Domain::Lisa,
                path,
                format!("{path} expands ${{{name}}}, which LISA's configuration may not name"),
            )),
            None => Ok(()),
        }
    }

    /// V6: every tool directory the change touches has its manifest, the
    /// files the manifest names and a profile tools may use; the change
    /// does not take a component count past its limit.
    fn v6(&mut self) -> Result<(), Stop> {
        use Domain::Andromeda;
        let dirs: BTreeSet<String> = self
            .proposal
            .operations
            .iter()
            .map(|op| (op.domain(), op.path()))
            .chain(
                self.examined
                    .iter()
                    .chain(&self.removed)
                    .map(|(d, p)| (*d, p.as_str())),
            )
            .filter_map(|(domain, path)| tool_dir(domain, path))
            .map(str::to_owned)
            .collect();
        for dir in &dirs {
            let prefix = format!("tools/{dir}/");
            if self.new.under(Andromeda, &prefix).next().is_none() {
                continue;
            }
            let path = format!("{prefix}tool.toml");
            let Some(text) = self.text(Andromeda, &path)? else {
                return Err(reference(
                    Andromeda,
                    &path,
                    format!("tools/{dir} has files but no tool.toml"),
                ));
            };
            let tool = ToolManifest::parse(dir, &text).map_err(|e| manifest(&e))?;
            if let Some(profile) = &tool.requires.profile
                && !self.v.tool_profiles.usable(profile)
            {
                return Err(reference(
                    Andromeda,
                    &path,
                    format!("requires.profile {profile:?} is not a profile a harness tool may use"),
                ));
            }
            for file in tool.facts().referenced_files {
                if !self.new.contains(Andromeda, &inside(dir, &file)) {
                    return Err(reference(
                        Andromeda,
                        &path,
                        format!("{path} names {file:?}, which is not in tools/{dir}"),
                    ));
                }
            }
        }
        for (prefix, max) in [
            ("tools/", MAX_TOOLS),
            ("services/", MAX_SERVICES),
            ("schedules/", MAX_SCHEDULES),
        ] {
            let (old, new) = (components(self.old, prefix), components(self.new, prefix));
            if new > max && new > old {
                return Err(invalid(
                    Andromeda,
                    prefix.trim_end_matches('/'),
                    format!("{new} entries under {prefix}, more than {max}"),
                ));
            }
        }
        Ok(())
    }

    /// V7: no content the change puts, and not its title or rationale,
    /// holds a private key, a known key shape, or a stored secret's value.
    fn v7(&self) -> Result<(), Stop> {
        for (what, text) in [
            ("the title", &self.proposal.title),
            ("the rationale", &self.proposal.rationale),
        ] {
            self.no_secret(Domain::Andromeda, "", what, text.as_bytes())?;
        }
        for (domain, path) in &self.examined {
            self.no_secret(*domain, path, path, path.as_bytes())?;
            let bytes = self.new.read(*domain, path)?.unwrap_or_default();
            self.no_secret(*domain, path, path, &bytes)?;
        }
        Ok(())
    }

    fn no_secret(&self, domain: Domain, path: &str, what: &str, bytes: &[u8]) -> Result<(), Stop> {
        let stop = |message: String| {
            let mut stop = error("embedded_secret", domain, path, message);
            if let Stop::Finding(f) = &mut stop
                && path.is_empty()
            {
                f.domain = None;
                f.path = None;
            }
            stop
        };
        if let Some(found) = secret::embedded(bytes) {
            return Err(stop(format!("{what} holds what looks like {found}")));
        }
        let names = self.v.secrets.scan(bytes);
        if !names.is_empty() {
            let names: Vec<&str> = names.iter().map(SecretName::as_str).collect();
            return Err(stop(format!(
                "{what} holds the value of the stored secret {}",
                names.join(", ")
            )));
        }
        Ok(())
    }

    /// V8: the change brings executable content. Recomputed here from
    /// what T08-5 looked at (the path, mode 0755, `#!`) and the UI
    /// manifests' content, over every examined file. A path the table
    /// does not map counts as executable.
    fn v8(&self) -> Result<bool, Stop> {
        for (domain, path) in &self.examined {
            let by_path = classify_path(*domain, path)
                .ok()
                .is_none_or(|class| class.executable);
            let mode = self.new.mode(*domain, path).unwrap_or(0o755);
            if by_path || mode & 0o111 != 0 {
                return Ok(true);
            }
            let bytes = self.new.read(*domain, path)?.unwrap_or_default();
            if shebang(&bytes) || self.ui_executable(*domain, path, &bytes)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// T13 §4.8: a menu item or launcher with a `command` action, an
    /// `html` panel, a resource of a panel that is (or cannot be shown not
    /// to be) `html`, and any other file under `ui/`.
    fn ui_executable(&self, domain: Domain, path: &str, bytes: &[u8]) -> Result<bool, Stop> {
        if domain != Domain::Andromeda || !path.starts_with("ui/") {
            return Ok(false);
        }
        let code = |bytes: &[u8]| {
            std::str::from_utf8(bytes)
                .ok()
                .and_then(|t| t.parse::<toml::Table>().ok())
                .is_none_or(|t| ui_code(&t))
        };
        if path.rsplit('/').next().is_some_and(toml_file) {
            return Ok(code(bytes));
        }
        let segments: Vec<&str> = path.split('/').collect();
        if let ["ui", "panels", panel, _, ..] = segments.as_slice() {
            if let Some(known) = self.panels.borrow().get(*panel) {
                return Ok(*known);
            }
            let manifest = format!("ui/panels/{panel}/panel.toml");
            let is_code = match self.new.read(domain, &manifest)? {
                Some(panel) => code(&panel),
                None => true,
            };
            self.panels
                .borrow_mut()
                .insert((*panel).to_owned(), is_code);
            return Ok(is_code);
        }
        Ok(true)
    }

    /// V9: the hosts the new generation declares that the base does not
    /// already cover.
    fn v9(&self) -> Result<Vec<String>, Stop> {
        let old = tree_hosts(self.old, self.v.models, self.v.channels)?;
        let new = tree_hosts(self.new, self.v.models, self.v.channels)?;
        Ok(egress::added(&old, &new))
    }

    /// Every secret a tree's tools and providers name.
    fn secret_refs(&self, tree: &Tree<'_>) -> Result<BTreeSet<SecretName>, Stop> {
        let mut refs = BTreeSet::new();
        for (name, text) in egress::tools(tree)? {
            if let Ok(tool) = ToolManifest::parse(&name, &text) {
                refs.extend(tool.requires.secrets);
            }
        }
        let files = ModelsOwned::of(tree)?;
        if (files.providers.is_some() || files.routes.is_some())
            && let Ok(facts) = self.v.models.compile(files.text())
        {
            refs.extend(facts.secrets);
        }
        Ok(refs)
    }

    /// V10: the secrets the new generation names that the base does not;
    /// each one not stored yet is a `secret_missing` warning.
    fn v10(&mut self) -> Result<Vec<SecretName>, Stop> {
        let old = self.secret_refs(self.old)?;
        let added: Vec<SecretName> = self
            .secret_refs(self.new)?
            .into_iter()
            .filter(|s| !old.contains(s))
            .collect();
        for name in &added {
            if !self.v.secrets.contains(name) {
                self.warn(
                    "secret_missing",
                    None,
                    format!("the referenced secret {name} is not stored yet"),
                );
            }
        }
        Ok(added)
    }

    /// V11: the packages `packages.toml`'s difference installs or removes,
    /// installs first, each name once. Refused: a manager the image does
    /// not have (`manager_unavailable`), and what the apt channel could
    /// not run after approval (`manifest_invalid`: a version pin, a name
    /// Debian refuses, more than 256 names to install or to remove). apt
    /// while the root channel cannot run here is accepted and applied at
    /// the next start (a `package_next_start` warning).
    fn v11(&mut self) -> Result<Vec<String>, Stop> {
        if !self.touched(Domain::Andromeda, |p| p == "packages.toml") {
            return Ok(Vec::new());
        }
        let parse = |tree: &Tree<'_>| -> Result<PackagesToml, Stop> {
            Ok(tree
                .read(Domain::Andromeda, "packages.toml")?
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|t| PackagesToml::parse(&t).ok())
                .unwrap_or_default())
        };
        let diff = PackagesToml::diff(&parse(self.old)?, &parse(self.new)?);
        let invalid = |message: String| {
            error(
                "manifest_invalid",
                Domain::Andromeda,
                "packages.toml",
                message,
            )
        };
        for (what, entries) in [("install", &diff.install), ("remove", &diff.remove)] {
            let apt: Vec<_> = entries
                .iter()
                .filter(|(m, _)| *m == PackageManager::Apt)
                .collect();
            if apt.len() > MAX_APT_NAMES {
                return Err(invalid(format!(
                    "apt: {} packages to {what}; one run takes at most {MAX_APT_NAMES}",
                    apt.len()
                )));
            }
            for (_, entry) in apt {
                if !debian_name(&entry.name) {
                    return Err(invalid(format!(
                        "apt: {:?} is not a Debian package name",
                        entry.name
                    )));
                }
                if entry.version.is_some() {
                    return Err(invalid(format!(
                        "apt: {}: the root package channel installs by name only; remove \
                         the version",
                        entry.name
                    )));
                }
            }
        }
        let (mut deferred, mut why_deferred) = (Vec::new(), None);
        let installs = diff.install.iter().map(|e| (e, true));
        for ((manager, entry), install) in installs.chain(diff.remove.iter().map(|e| (e, false))) {
            let managers = &self.v.package_managers;
            let availability = if install {
                managers.install_availability(*manager)
            } else {
                managers.availability(*manager)
            };
            match availability {
                PackageAvailability::Now => {}
                PackageAvailability::NextStart(why) => {
                    deferred.push(format!("{}: {}", manager_name(*manager), entry.name));
                    why_deferred.get_or_insert(why);
                }
                PackageAvailability::Unavailable(why) => {
                    return Err(error(
                        "manager_unavailable",
                        Domain::Andromeda,
                        "packages.toml",
                        format!("{}: {}: {why}", manager_name(*manager), entry.name),
                    ));
                }
            }
        }
        if let Some(why) = why_deferred {
            self.warn(
                "package_next_start",
                Some("packages.toml"),
                format!("applies at the next start: {}; {why}", deferred.join(", ")),
            );
        }
        let mut names: Vec<String> = Vec::new();
        for (_, entry) in diff.install.iter().chain(&diff.remove) {
            if !names.contains(&entry.name) {
                names.push(entry.name.clone());
            }
        }
        Ok(names)
    }

    /// V12: the Ring 1 direction, combined over `harness.toml` (this
    /// module), the policy layer (T02) and the model files (T05).
    fn v12(&self) -> Result<ChangeDirection, Stop> {
        use Domain::Andromeda;
        let mut direction = ChangeDirection::Neutral;
        if self.touched(Andromeda, |p| p == "harness.toml") {
            let read = |tree: &Tree<'_>| -> Result<Option<HarnessToml>, Stop> {
                let text = tree.read(Andromeda, "harness.toml")?.map_or_else(
                    || "schema = 1\n".to_owned(),
                    |b| String::from_utf8_lossy(&b).into_owned(),
                );
                Ok(HarnessToml::parse(&text, true).ok().map(|(h, _)| h))
            };
            direction = ChangeDirection::combine(
                direction,
                match (read(self.old)?, read(self.new)?) {
                    (Some(old), Some(new)) => harness_direction(&old, &new),
                    // What cannot be compared cannot be shown no wider.
                    _ => ChangeDirection::Loosen,
                },
            );
        }
        if self.touched(Andromeda, is_policy) {
            let (old, new) = (Self::layer(self.old)?, Self::layer(self.new)?);
            direction = ChangeDirection::combine(
                direction,
                self.v
                    .policy
                    .direction(&Self::files(&old), &Self::files(&new)),
            );
        }
        if self.touched(Andromeda, |p| p.starts_with("models/")) {
            let (old, new) = (ModelsOwned::of(self.old)?, ModelsOwned::of(self.new)?);
            direction = ChangeDirection::combine(
                direction,
                self.v.models.direction(old.text(), new.text()),
            );
        }
        Ok(direction)
    }
}

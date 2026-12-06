use super::schema::{
    Access, Ceiling, Confirm, DenyHost, DenyPath, Egress, ExecEffect, ExecRule, File, GrantSet,
    Origin, Package, RawGrantSet, Template,
};
use super::{Compiled, PathVars, RuleError, RuleErrorKind, RuleSet, RuleSource};
use crate::paths::path_starts_with;
use andromeda_core::{
    ConfirmationPolicy, HostPattern, PackageManager, PostureKind, Principal, Resource, Ring,
    encoding,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const HARNESS_KINDS: &[&str] = &[
    "tool",
    "skill",
    "agent",
    "hook",
    "memory",
    "schedule",
    "channel",
    "ui_panel",
    "service",
    "package",
    "model_provider",
    "model_route",
    "policy_rule",
    "harness_param",
    "lisa_config",
];
const DERIVED: &[&str] = &["@egress", "@models", "@packages"];

fn normalized_hosts(hosts: &mut [String], suffixes: bool) -> Result<(), String> {
    if hosts.is_empty() {
        return Err("empty host list".into());
    }
    for h in hosts {
        let pattern = if suffixes && h.starts_with('.') {
            HostPattern::suffix(h)
        } else {
            HostPattern::exact(h)
        }
        .map_err(|e| e.to_string())?;
        let value = serde_json::to_value(pattern).map_err(|e| e.to_string())?;
        value
            .get("host")
            .or_else(|| value.get("suffix"))
            .and_then(serde_json::Value::as_str)
            .ok_or("invalid host pattern")?
            .clone_into(h);
    }
    Ok(())
}
fn check_ports(ports: Option<&Vec<u16>>) -> Result<(), String> {
    if ports.is_some_and(Vec::is_empty) {
        return Err("empty port list".into());
    }
    Ok(())
}
fn paths(vars: &PathVars, paths: &mut [PathBuf]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("empty path list".into());
    }
    for path in paths {
        *path = vars.expand(path)?;
    }
    Ok(())
}
fn program(vars: &PathVars, p: &mut String) -> Result<(), String> {
    if p.is_empty() || p.contains('\0') {
        return Err("invalid program name".into());
    }
    if p.contains('/') || p.contains("${") {
        vars.expand(Path::new(&*p))?
            .to_str()
            .ok_or("invalid path")?
            .clone_into(p);
    }
    Ok(())
}
fn validate_deny_path(r: &mut DenyPath, vars: &PathVars) -> Result<(), String> {
    if r.principals.as_ref().is_some_and(|ps| {
        ps.is_empty()
            || ps.iter().any(|p| {
                !matches!(
                    p,
                    Principal::Harness | Principal::Tool | Principal::Operator
                )
            })
    }) {
        return Err("invalid deny_path principals".into());
    }
    if r.roots.is_empty() {
        return Err("empty deny root list".into());
    }
    for root in &mut r.roots {
        *root = vars.deny_root(root)?;
    }
    Ok(())
}

fn validate_exec_rule(r: &mut ExecRule, vars: &PathVars, builtin: bool) -> Result<(), String> {
    if builtin && r.effect != ExecEffect::Deny {
        return Err("Ring 0 exec rules must deny".into());
    }
    if r.programs.is_empty() {
        return Err("empty program list".into());
    }
    for p in &mut r.programs {
        program(vars, p)?;
    }
    if r.args_prefix
        .as_ref()
        .is_some_and(|args| args.iter().any(|a| a.contains('\0')))
    {
        return Err("NUL in argument prefix".into());
    }
    Ok(())
}
fn valid_profile(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn cap_ring(ring: Ring, ceiling: Ring) -> Result<Ring, String> {
    if ring == Ring::Ring0 || ceiling == Ring::Ring0 {
        return Err("Ring 0 is immutable".into());
    }
    Ok(if ceiling == Ring::Ring2 {
        Ring::Ring2
    } else {
        ring
    })
}

fn valid_generation_resource(resource: &Resource) -> Result<(), String> {
    if matches!(
        resource,
        Resource::Package {
            manager: PackageManager::Other,
            ..
        }
    ) {
        return Err("the other package manager requires an operator grant".into());
    }
    if let Resource::ExternalService { service, .. } = resource
        && service.contains("${")
        && service != "${channel}"
    {
        return Err("unknown service variable".into());
    }
    Ok(())
}
fn check_resource(
    table: toml::Table,
    vars: &PathVars,
    ceiling: &Ceiling,
) -> Result<Resource, String> {
    let mut v = serde_json::to_value(table).map_err(|e| e.to_string())?;
    let kind = v["type"].as_str().ok_or("missing resource type")?;
    let path = |item: &mut serde_json::Value| -> Result<(), String> {
        let p = item.as_str().ok_or("expected a path string")?;
        *item = serde_json::to_value(vars.expand(Path::new(p))?).map_err(|e| e.to_string())?;
        Ok(())
    };
    match kind {
        "files" => path(&mut v["root"])?,
        "exec" => {
            for elem in v["cwd_roots"].as_array_mut().ok_or("expected cwd_roots")? {
                path(elem)?;
            }
            if let Some(list) = v["programs"]
                .get_mut("list")
                .and_then(serde_json::Value::as_array_mut)
            {
                for elem in list {
                    let mut p = elem.as_str().ok_or("expected executable name")?.to_string();
                    program(vars, &mut p)?;
                    *elem = p.into();
                }
            }
        }
        "harness" if v["kinds"] == serde_json::json!(["*"]) => {
            v["kinds"] = serde_json::json!(HARNESS_KINDS);
        }
        _ => {}
    }
    let mut resource: Resource = serde_json::from_value(v).map_err(|e| e.to_string())?;
    if let Resource::Harness { max_ring, .. } = &mut resource {
        *max_ring = cap_ring(*max_ring, ceiling.harness_max_ring)?;
    }
    valid_generation_resource(&resource)?;
    Ok(resource)
}

struct Compiler {
    policy: Compiled,
    ids: BTreeSet<String>,
    builtin_ids: BTreeSet<String>,
    templates: Vec<(String, Template)>,
}
impl Compiler {
    fn merge(&mut self, src: RuleSource<'_>, file: File, builtin: bool) -> Result<(), RuleError> {
        let vars = &self.policy.paths;
        macro_rules! entries {
            ($field:ident,$ty:ty,$check:expr) => {
                for mut row in file.$field.unwrap_or_default() {
                    let name = stringify!($field);
                    if !builtin && self.builtin_ids.contains(&row.id) {
                        let mut error = src.error(
                            name,
                            Some(&row.id),
                            "generation rule collides with a Ring 0 rule",
                        );
                        error.kind = RuleErrorKind::Ring0Immutable;
                        return Err(error);
                    }
                    if row.id.is_empty() || !self.ids.insert(row.id.clone()) {
                        return Err(src.error(name, Some(&row.id), "empty or duplicate rule ID"));
                    }
                    let check: &dyn Fn(&mut $ty) -> Result<(), String> = &$check;
                    check(&mut row).map_err(|m| src.error(name, Some(&row.id), m))?;
                    self.policy.$field.push(row);
                }
            };
        }
        entries!(deny_path, DenyPath, |rule| validate_deny_path(rule, vars));
        entries!(deny_host, DenyHost, |r| {
            normalized_hosts(&mut r.hosts, false)?;
            check_ports(r.ports.as_ref())
        });
        entries!(exec_rule, ExecRule, |r| validate_exec_rule(
            r, vars, builtin
        ));
        entries!(confirm, Confirm, |r| {
            if r.policy == ConfirmationPolicy::Never || r.actions.is_empty() {
                return Err("confirmation must require approval for at least one action".into());
            }
            if r.origins.as_ref().is_some_and(Vec::is_empty) {
                return Err("empty confirmation origin list".into());
            }
            // A model call never asks (§4.11): such a rule would deny every
            // model call without asking anyone (§9 item 9).
            if r.actions.contains(&super::schema::ActionKind::ModelCall) {
                return Err(
                    "a model call cannot ask: no confirmation rule applies to model_call".into(),
                );
            }
            if let Some(roots) = &mut r.path_roots {
                paths(vars, roots)?;
            }
            if let Some(hosts) = &mut r.hosts {
                normalized_hosts(hosts, true)?;
            }
            Ok(())
        });
        entries!(egress, Egress, |r| {
            normalized_hosts(&mut r.hosts, true)?;
            check_ports(r.ports.as_ref())
        });
        entries!(package, Package, |r| {
            let resource = serde_json::json!({"type":"package","manager":r.manager,"operations":r.operations,"names":r.names});
            let resource =
                serde_json::from_value::<Resource>(resource).map_err(|e| e.to_string())?;
            valid_generation_resource(&resource)
        });
        for rule in file.human_only.unwrap_or_default() {
            if rule.operations.is_empty() || rule.operations.iter().any(String::is_empty) {
                return Err(src.error("human_only", None, "expected nonempty operations"));
            }
            self.policy.human_only.push(rule);
        }
        if let Some(mut exec) = file.exec {
            if self.policy.exec.is_some() || !valid_profile(&exec.default_profile) {
                return Err(src.error(
                    "exec",
                    None,
                    "duplicate exec table or invalid profile name",
                ));
            }
            exec.max.clamp_to(&self.policy.ceiling.exec);
            exec.default.clamp_to(&exec.max);
            self.policy.exec = Some(exec);
        }
        self.add_grant_sets(src, file.grant_set.unwrap_or_default())?;
        self.templates.extend(
            file.template
                .unwrap_or_default()
                .into_iter()
                .map(|t| (src.name.to_owned(), t)),
        );
        Ok(())
    }
    fn add_grant_sets(
        &mut self,
        src: RuleSource<'_>,
        sets: BTreeMap<String, RawGrantSet>,
    ) -> Result<(), RuleError> {
        for (name, set) in sets {
            if name.is_empty() || name.starts_with('@') || self.policy.grant_set.contains_key(&name)
            {
                return Err(src.error("grant_set", Some(&name), "reserved or duplicate name"));
            }
            let resources = set
                .resources
                .into_iter()
                .map(|v| check_resource(v, &self.policy.paths, &self.policy.ceiling))
                .collect::<Result<Vec<Resource>, _>>()
                .map_err(|e| src.error("grant_set", Some(&name), e))?;
            // A model call never asks (§4.11): a model grant that needs
            // confirmation would deny every model call (§9 item 9).
            if set.confirmation != ConfirmationPolicy::Never
                && resources
                    .iter()
                    .any(|r| matches!(r, Resource::Model { .. }))
            {
                return Err(src.error(
                    "grant_set",
                    Some(&name),
                    "a model grant cannot ask: its confirmation must be never",
                ));
            }
            self.policy.grant_set.insert(
                name,
                GrantSet {
                    resources,
                    confirmation: set.confirmation,
                    budget: set.budget,
                },
            );
        }
        Ok(())
    }
    fn finish(&mut self) -> Result<(), RuleError> {
        for (name, mut t) in self.templates.drain(..) {
            let source = RuleSource {
                name: &name,
                text: "",
            };
            let key = format!("{:?}/{:?}", t.origin, t.posture);
            let fail = |m: &str| source.error("template", Some(&key), m);
            if t.origin == Origin::Subagent
                || self
                    .policy
                    .template
                    .iter()
                    .any(|v| v.origin == t.origin && v.posture == t.posture)
            {
                return Err(fail("subagent or duplicate template"));
            }
            t.ttl_seconds = t.ttl_seconds.min(self.policy.ceiling.envelope_ttl_seconds);
            let max = &self.policy.ceiling.loosest_mode;
            t.mode = t.mode.stricter(match t.posture {
                PostureKind::Disposable => max.disposable,
                PostureKind::Personal => max.personal,
            });
            for key in &t.grants {
                if DERIVED.contains(&key.as_str()) {
                    continue;
                }
                let set = self
                    .policy
                    .grant_set
                    .get(key)
                    .ok_or_else(|| fail(&format!("unknown grant set: {key}")))?;
                for resource in &set.resources {
                    if let Resource::ExternalService { service, .. } = resource
                        && service.contains("${")
                        && (service != "${channel}" || t.origin != Origin::Channel)
                    {
                        return Err(fail("unexpected service variable"));
                    }
                    let roots: Vec<&Path> = match resource {
                        Resource::Files { root, .. } => vec![root],
                        Resource::Exec {
                            cwd_roots,
                            programs,
                            ..
                        } => {
                            let mut roots: Vec<_> =
                                cwd_roots.iter().map(PathBuf::as_path).collect();
                            if let andromeda_core::ProgramSelector::List(ps) = programs {
                                roots.extend(ps.iter().map(Path::new).filter(|p| p.is_absolute()));
                            }
                            roots
                        }
                        _ => vec![],
                    };
                    if roots.iter().any(|p| {
                        self.policy
                            .deny_path
                            .iter()
                            .filter(|r| r.access == Access::Any)
                            .any(|r| r.roots.iter().any(|deny| path_starts_with(p, deny)))
                    }) {
                        return Err(fail("granted resource is inside an all-access deny root"));
                    }
                }
            }
            self.policy.template.push(t);
        }
        Ok(())
    }
}

impl RuleSet {
    /// Compile both layers, applying every generation file in lexical filename order.
    ///
    /// # Errors
    /// Returns the source and failed rule. The caller's previous rules remain usable.
    pub fn compile(
        builtin: RuleSource<'_>,
        generation: &[RuleSource<'_>],
        vars: &PathVars,
    ) -> Result<Self, RuleError> {
        let file = builtin.parse(true)?;
        let ceiling = file
            .ceiling
            .clone()
            .ok_or_else(|| builtin.error("ceiling", None, "missing Ring 0 ceiling"))?;
        if ceiling.harness_max_ring == Ring::Ring0 {
            return Err(builtin.error("ceiling", None, "Ring 0 is immutable"));
        }
        let paths = vars
            .checked()
            .map_err(|e| builtin.error("paths", None, e))?;
        let mut compiler = Compiler {
            policy: Compiled {
                ceiling,
                deny_path: vec![],
                deny_host: vec![],
                exec_rule: vec![],
                human_only: vec![],
                confirm: vec![],
                egress: vec![],
                package: vec![],
                exec: None,
                grant_set: BTreeMap::new(),
                template: vec![],
                paths,
            },
            ids: BTreeSet::new(),
            builtin_ids: BTreeSet::new(),
            templates: vec![],
        };
        compiler.merge(builtin, file, true)?;
        compiler.builtin_ids = compiler.ids.clone();
        let mut inputs = generation.to_vec();
        inputs.sort_by_key(|s| s.name);
        if let Some(pair) = inputs.windows(2).find(|w| w[0].name == w[1].name) {
            return Err(pair[0].error("document", None, "duplicate generation filename"));
        }
        for source in inputs {
            compiler.merge(source, source.parse(false)?, false)?;
        }
        compiler.finish()?;
        let canonical = serde_json::to_value(&compiler.policy)
            .map_err(|e| builtin.error("digest", None, e.to_string()))?;
        let digest = encoding::hex::encode(&Sha256::digest(encoding::canonical_json::to_string(
            &canonical,
        )));
        Ok(Self {
            compiled: compiler.policy,
            digest,
        })
    }
}

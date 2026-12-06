//! T03-1: the v0.1 task API under `kernel/tasks/` (T03 §4.6).
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use andromeda_core::{
    ActionId, ActionPlan, ActionSpec, Capability, CapabilityId, CapabilityResource, FileAccess,
    Intent, IsolationLevel, RecoverySemantics, RiskLevel, TaskId,
};
use andromeda_policy::{DecisionEffect, PathVars, PolicyEngine, RuleSet, RuleSource};
use andromeda_runtime::{
    CapabilityAdmission, CreateTaskRequest, EvaluationRequest, FileTaskStore, TaskService,
};
use chrono::Utc;

fn inspection(path: &str) -> CreateTaskRequest {
    let task_id = TaskId::new();
    let capability = Capability {
        id: CapabilityId::new(),
        resource: CapabilityResource::Files {
            root: PathBuf::from(path),
            access: FileAccess::Read,
        },
        issued_to: task_id.to_string(),
        issued_at: Utc::now(),
        expires_at: None,
        single_use: false,
        signature: None,
    };
    CreateTaskRequest {
        plan: ActionPlan {
            schema_version: ActionPlan::CURRENT_SCHEMA_VERSION,
            task_id,
            intent: Intent::new("Inspect", "test"),
            actions: vec![ActionSpec {
                id: ActionId::new(),
                name: "Inspect".into(),
                kind: andromeda_core::ActionKind::Inspect,
                target: path.into(),
                arguments: BTreeMap::new(),
                depends_on: Vec::new(),
                required_capabilities: vec![capability.id],
                risk: RiskLevel::L1Sandboxed,
                recovery: RecoverySemantics::None,
            }],
        },
        capabilities: vec![capability],
        actor: "operator/test".into(),
    }
}

fn service(root: &Path) -> TaskService {
    TaskService::new(
        FileTaskStore::open(root).unwrap(),
        PolicyEngine::default(),
        CapabilityAdmission::unsigned_for_development(),
    )
}

fn linux_rules() -> RuleSet {
    let defaults = [
        (
            "10-egress",
            include_str!("../../andromeda-policy/builtin/defaults/10-egress.toml"),
        ),
        (
            "20-packages",
            include_str!("../../andromeda-policy/builtin/defaults/20-packages.toml"),
        ),
        (
            "30-exec",
            include_str!("../../andromeda-policy/builtin/defaults/30-exec.toml"),
        ),
        (
            "40-templates",
            include_str!("../../andromeda-policy/builtin/defaults/40-templates.toml"),
        ),
        (
            "50-confirm",
            include_str!("../../andromeda-policy/builtin/defaults/50-confirm.toml"),
        ),
    ];
    let sources: Vec<RuleSource<'_>> = defaults
        .iter()
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../../andromeda-policy/builtin/builtin.toml"),
        },
        &sources,
        &PathVars {
            andromeda_home: "/vol".into(),
            workspace: "/workspace".into(),
            lisa_home: "/vol/lisa".into(),
            aliases: vec![],
        },
    )
    .unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

/// T04 refuses to start when a file under `kernel/` is wider than 0600; the
/// store sets its modes itself instead of relying on the umask (tests run
/// with 022).
#[test]
fn the_store_creates_private_files_whatever_the_umask() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("kernel/tasks");
    let service = service(&root);
    let created = service.create(inspection("/workspace")).unwrap();
    service
        .evaluate(created.plan.task_id, &EvaluationRequest::default())
        .unwrap();
    assert_eq!(mode(&root), 0o700);
    let files: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(files.len() >= 3, "{files:?}");
    for file in files {
        assert_eq!(mode(&file), 0o600, "{}", file.display());
    }
}

/// `/v1/tasks` gets the compiled deny rules (T02 §4.6): what the v1 defaults
/// allow, the kernel's own state, is denied once the rules are applied.
#[test]
fn the_v1_service_applies_the_compiled_deny_rules() {
    let dir = tempfile::tempdir().unwrap();
    let plain = service(dir.path());
    let ruled = plain.with_rules(&linux_rules());
    let request = EvaluationRequest {
        isolation: Some(IsolationLevel::Sandbox),
        ..EvaluationRequest::default()
    };
    for (service, expected) in [
        (&plain, DecisionEffect::Allow),
        (&ruled, DecisionEffect::Deny),
    ] {
        let created = service.create(inspection("/vol/kernel/secrets")).unwrap();
        let report = service.evaluate(created.plan.task_id, &request).unwrap();
        assert!(
            report.decisions.values().all(|d| d.effect == expected),
            "{:?}",
            report.decisions
        );
    }
    // Both share the one store.
    assert_eq!(plain.list().unwrap().len(), 2);
}

/// T03 §4.6: no execution path takes a v1 task as its authority, so the
/// executor must not even depend on the runtime that holds `TaskService`.
#[test]
fn the_executor_does_not_depend_on_the_task_service() {
    let manifest = include_str!("../../andromeda-executor/Cargo.toml");
    let deps: toml_lite::Deps = toml_lite::dependencies(manifest);
    assert!(!deps.contains("andromeda-runtime"), "{deps:?}");
}

/// Just enough of a Cargo manifest reader for the dependency guard.
mod toml_lite {
    #[derive(Debug)]
    pub struct Deps(Vec<String>);

    impl Deps {
        pub fn contains(&self, name: &str) -> bool {
            self.0.iter().any(|d| d == name)
        }
    }

    pub fn dependencies(manifest: &str) -> Deps {
        let mut in_deps = false;
        let mut names = Vec::new();
        for line in manifest.lines().map(str::trim) {
            if line.starts_with('[') {
                in_deps = line.contains("dependencies");
                continue;
            }
            if in_deps
                && let Some((name, _)) = line.split_once('=')
                && !line.starts_with('#')
            {
                names.push(name.trim().split('.').next().unwrap_or_default().to_owned());
            }
        }
        Deps(names)
    }
}

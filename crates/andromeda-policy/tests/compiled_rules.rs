use andromeda_core::{ConfirmationPolicy, PermissionMode, PostureKind, Resource, Ring};
use andromeda_policy::rules::schema::{Access, ExecEffect, Origin};
use andromeda_policy::{PathVars, RuleSet, RuleSource};
use std::path::{Path, PathBuf};

const BUILTIN: RuleSource<'static> = RuleSource {
    name: "builtin",
    text: include_str!("../builtin/builtin.toml"),
};
const FACTORY: [RuleSource<'static>; 5] = [
    RuleSource {
        name: "10-egress",
        text: include_str!("../builtin/defaults/10-egress.toml"),
    },
    RuleSource {
        name: "20-packages",
        text: include_str!("../builtin/defaults/20-packages.toml"),
    },
    RuleSource {
        name: "30-exec",
        text: include_str!("../builtin/defaults/30-exec.toml"),
    },
    RuleSource {
        name: "40-templates",
        text: include_str!("../builtin/defaults/40-templates.toml"),
    },
    RuleSource {
        name: "50-confirm",
        text: include_str!("../builtin/defaults/50-confirm.toml"),
    },
];
fn vars() -> PathVars {
    PathVars {
        andromeda_home: "/var/lib/andromeda".into(),
        workspace: "/workspace".into(),
        lisa_home: "/var/lib/lisa".into(),
        aliases: vec![("/var/lib/andromeda/workspace".into(), "/workspace".into())],
    }
}
fn extra(text: &str) -> Result<RuleSet, andromeda_policy::RuleError> {
    let other = RuleSource {
        name: "90-custom",
        text,
    };
    let mut files = FACTORY.to_vec();
    files.push(other);
    RuleSet::compile(BUILTIN, &files, &vars())
}

#[test]
fn factory_compiles_with_the_full_default_tables() {
    let rules = RuleSet::compile(BUILTIN, &FACTORY, &vars()).unwrap();
    let r = rules.compiled();
    assert_eq!(r.template.len(), 8);
    assert_eq!(r.grant_set.len(), 8);
    assert_eq!(r.ceiling.max_grants, 256);
    assert_eq!(r.ceiling.harness_max_ring, Ring::Ring1);
    assert!(
        r.deny_path
            .iter()
            .any(|r| r.id == "deploy_config" && r.access == Access::Any)
    );
    assert!(
        r.deny_path
            .iter()
            .any(|r| r.id == "system_write" && r.access == Access::Write)
    );
    assert!(r.exec_rule.iter().any(|r| r.id == "git_push"
        && r.effect == ExecEffect::Ask
        && r.args_prefix.as_deref() == Some(&["push".to_string()])));
    assert!(
        r.human_only
            .iter()
            .any(|r| r.operations == ["purchase", "credential"])
    );
    assert!(
        r.confirm
            .iter()
            .any(|r| r.id == "external_side_effects" && r.policy == ConfirmationPolicy::Always)
    );
    let hosts = r.egress.iter().find(|r| r.id == "source_hosting").unwrap();
    assert_eq!(
        hosts.hosts,
        [
            "github.com",
            "api.github.com",
            "codeload.github.com",
            "raw.githubusercontent.com"
        ]
    );
    assert_eq!(hosts.ports.as_deref(), Some(&[443][..]));
    let grant = &r.grant_set["harness_all"].resources[0];
    assert!(matches!(grant,Resource::Harness{kinds,..} if kinds.len()==15));
    assert!(
        matches!(&r.grant_set["system_read"].resources[..],[Resource::Files{root,..}] if root==Path::new("/"))
    );
    assert!(
        r.template
            .iter()
            .filter(|t| t.origin == Origin::Channel && t.posture == PostureKind::Personal)
            .all(|t| t.mode == PermissionMode::ReadOnly && t.budget.wall_seconds == Some(0))
    );
    let mut reversed = FACTORY;
    reversed.reverse();
    assert_eq!(
        rules.digest(),
        RuleSet::compile(BUILTIN, &reversed, &vars())
            .unwrap()
            .digest()
    );
    assert_eq!(
        rules.digest(),
        "46d559c4561ee1eb0053c5e1d2fe64f4dd876c155acae7cf74bce8280ba052c6"
    );
}

#[test]
fn schema_layer_collisions_and_malformed_records_fail_atomically() {
    for (text, table) in [
        ("schema=0", "schema"),
        ("schema=1\nextra=[]", "extra"),
        ("schema=1\nhuman_only=[]", "human_only"),
        (
            "schema=1\n[[deny_host]]\nid='cloud_metadata'\nhosts=['example.org']",
            "deny_host",
        ),
        ("schema=1\n[[egress]]\nid='bad'\nhosts=['.com']", "egress"),
        ("schema=1\n[[egress]]\nid='bad'\nhosts=['127.1']", "egress"),
        (
            "schema=1\n[[confirm]]\nid='bad'\nactions=['write_file']\npolicy='never'",
            "confirm",
        ),
        (
            "schema=1\n[[exec_rule]]\nid='bad'\neffect='allow'\nprograms=['git']",
            "exec_rule",
        ),
        (
            "schema=1\n[[deny_path]]\nid='bad'\nroots=['${missing}/a']\naccess='any'",
            "deny_path",
        ),
        (
            "schema=1\n[[deny_path]]\nid='bad'\nroots=['local']\naccess='any'",
            "deny_path",
        ),
        (
            "schema=1\n[[deny_path]]\nid='bad'\nroots=['/work']\naccess='write'\nprincipal=['tool']",
            "deny_path",
        ),
        (
            "schema=1\n[[package]]\nid='bad'\nmanager='other'\nnames=['git']\noperations=['install']",
            "package",
        ),
        (
            "schema=1\n[grant_set.bad]\nresources=[{type='package',manager='other',names=['x'],operations=['install']}]",
            "grant_set",
        ),
    ] {
        let failure = extra(text).unwrap_err();
        assert_eq!(failure.source, "90-custom");
        assert_eq!(failure.table, table, "{failure}");
    }
    let bad = BUILTIN
        .text
        .replace("effect = \"deny\"", "effect = \"ask\"");
    assert!(
        RuleSet::compile(
            RuleSource {
                name: "builtin",
                text: &bad
            },
            &FACTORY,
            &vars()
        )
        .is_err()
    );
    assert!(
        RuleSet::compile(
            RuleSource {
                name: "builtin",
                text: &format!("egress=[]\n{}", BUILTIN.text)
            },
            &FACTORY,
            &vars()
        )
        .is_err()
    );
    let duplicate = FACTORY[3];
    let mut input = FACTORY.to_vec();
    input.push(duplicate);
    assert!(RuleSet::compile(BUILTIN, &input, &vars()).is_err());
}

#[test]
fn exact_and_suffix_egress_and_package_wildcard_compile() {
    let r=extra("schema=1\n[[egress]]\nid='site'\nhosts=['.EXAMPLE.org.','WWW.Example.org.']\n[[package]]\nid='all'\nmanager='apt'\nnames=['*']\noperations=['install']").unwrap();
    assert_eq!(
        r.compiled().egress.last().unwrap().hosts,
        [".example.org", "www.example.org"]
    );
    assert_eq!(
        r.compiled().package.last().unwrap().confirmation,
        ConfirmationPolicy::Always
    );
}

#[test]
fn denied_roots_apply_after_variables_and_aliases_are_normalized() {
    let mut paths = vars();
    paths
        .aliases
        .push(("/volume/kernel".into(), "/var/lib/andromeda/kernel".into()));
    let compile = |custom: &str| {
        let replaced = FACTORY[3]
            .text
            .replace("root=\"${workspace}\", access=\"read_write\"", custom);
        let mut files = FACTORY;
        files[3].text = &replaced;
        RuleSet::compile(BUILTIN, &files, &paths)
    };
    for root in [
        "/volume/kernel/./secret",
        "/workspace/../var/lib/andromeda/kernel/a",
        "${andromeda_home}/kernel",
    ] {
        let d = compile(&format!("root=\"{root}\", access=\"read_write\"")).unwrap_err();
        assert_eq!(d.table, "template");
    }
    let rules = compile("root=\"/volume/kernelish\", access=\"read_write\"").unwrap();
    assert_eq!(
        rules
            .compiled()
            .paths
            .policy_path(Path::new("/var/lib/andromeda/workspace/a/../b"))
            .unwrap(),
        PathBuf::from("/workspace/b")
    );
}

#[test]
fn ceilings_clamp_templates_and_limits_and_missing_references_fail() {
    let builtin = BUILTIN
        .text
        .replace("86400", "20")
        .replace("14400", "100")
        .replace("disposable = \"auto\"", "disposable = \"read_only\"")
        .replace(
            "harness_max_ring     = \"ring1\"",
            "harness_max_ring     = \"ring2\"",
        );
    let r = RuleSet::compile(
        RuleSource {
            name: "caps",
            text: &builtin,
        },
        &FACTORY,
        &vars(),
    )
    .unwrap();
    let values = r.compiled();
    assert_eq!(values.exec.as_ref().unwrap().max.wall_seconds, 100);
    assert_eq!(values.exec.as_ref().unwrap().default.wall_seconds, 100);
    for t in &values.template {
        assert_eq!(t.ttl_seconds, 20);
        if t.posture == PostureKind::Disposable {
            assert_eq!(t.mode, PermissionMode::ReadOnly);
        }
    }
    assert!(matches!(
        &values.grant_set["harness_all"].resources[0],
        Resource::Harness {
            max_ring: Ring::Ring2,
            ..
        }
    ));
    let text = FACTORY[3].text.replace("\"@models\"", "\"missing\"");
    let mut files = FACTORY;
    files[3].text = &text;
    assert!(
        RuleSet::compile(BUILTIN, &files, &vars())
            .unwrap_err()
            .message
            .contains("missing")
    );
    let text = FACTORY[3]
        .text
        .replace("origin = \"task\"", "origin = \"interactive\"");
    files[3].text = &text;
    assert!(RuleSet::compile(BUILTIN, &files, &vars()).is_err());
}

#[test]
fn linux_protected_roots_match_the_install_layout() {
    let layout =
        andromeda_core::paths::Paths::for_layout(&andromeda_core::paths::InstallLayout::LinuxFhs)
            .unwrap();
    let rules = RuleSet::compile(BUILTIN, &FACTORY, &vars()).unwrap();
    for (name, expected, access) in [
        ("deploy_config", layout.config_dir(), Access::Any),
        ("kernel_install", layout.lib_dir(), Access::Write),
        ("runtime_dir", layout.runtime_dir(), Access::Any),
    ] {
        let rule = rules
            .compiled()
            .deny_path
            .iter()
            .find(|r| r.id == name)
            .unwrap();
        assert_eq!(rule.roots.as_slice(), &[expected.to_path_buf()]);
        assert_eq!(rule.access, access);
    }
}

#[test]
fn generation_cannot_redeclare_ring_zero_even_with_an_empty_or_malformed_table() {
    use andromeda_policy::RuleErrorKind;
    for text in [
        "schema=1\n[ceiling]",
        "schema=1\nhuman_only=123",
        "schema=1\n[[exec_rule]]\nid='cloud_metadata'\neffect='ask'\nprograms=['git']",
    ] {
        assert_eq!(extra(text).unwrap_err().kind, RuleErrorKind::Ring0Immutable);
    }
    let reordered=BUILTIN.text.replace("exec                 = { wall_seconds = 14400, memory_bytes = 17179869184, max_processes = 4096, output_bytes = 67108864 }", "exec = [14400,17179869184,4096,67108864]");
    assert!(
        RuleSet::compile(
            RuleSource {
                name: "builtin",
                text: &reordered
            },
            &FACTORY,
            &vars()
        )
        .is_err()
    );
}

#[test]
fn alias_topology_preserves_protected_subtrees_at_every_boundary() {
    fn compile(
        access: &str,
        scope: &str,
        aliases: &[(&str, &str)],
        root: &str,
    ) -> Result<RuleSet, andromeda_policy::RuleError> {
        let mut paths = vars();
        paths.aliases.extend(
            aliases
                .iter()
                .map(|(a, b)| (PathBuf::from(a), PathBuf::from(b))),
        );
        let text = format!(
            "schema=1\n[[deny_path]]\nid='guarded'\nroots=['{root}']\naccess='{access}'\n{scope}"
        );
        let mut files = FACTORY.to_vec();
        files.push(RuleSource {
            name: "90-protected",
            text: &text,
        });
        RuleSet::compile(BUILTIN, &files, &paths)
    }
    for (access, scope) in [
        ("any", ""),
        ("write", ""),
        ("any", "principals=['tool']"),
        ("write", "principals=['harness']"),
    ] {
        let invalid: &[(&[(&str, &str)], &str)] = &[
            (&[("/protected/part", "/outside")], "/protected"),
            (
                &[("/mirror", "/protected"), ("/mirror/part", "/outside")],
                "/protected",
            ),
            (
                &[("/mirror", "/canonical"), ("/mirror/part", "/outside")],
                "/mirror/part",
            ),
        ];
        let multiple = [("/outer", "/middle"), ("/middle/inner", "/protected")];
        let rules = compile(access, scope, &multiple, "/protected").unwrap();
        let policy_paths = &rules.compiled().paths;
        assert_eq!(
            policy_paths
                .policy_path(Path::new("/outer/inner/sample"))
                .unwrap(),
            Path::new("/protected/sample")
        );
        let mut overridden = multiple.to_vec();
        overridden.push(("/outer/inner/part", "/outside"));
        assert!(compile(access, scope, &overridden, "/protected").is_err());
        for (aliases, root) in invalid {
            assert_eq!(
                compile(access, scope, aliases, root)
                    .unwrap_err()
                    .entry
                    .as_deref(),
                Some("guarded")
            );
        }
        for aliases in [
            vec![("/mirror", "/protected")],
            vec![("/protected/from", "/protected/to")],
            vec![
                ("/mirror", "/protected"),
                ("/mirror/part", "/protected/sibling"),
            ],
        ] {
            assert!(compile(access, scope, &aliases, "/protected").is_ok());
        }
    }
}

#[test]
fn named_grant_sets_and_confirmation_filters_require_the_declared_shapes() {
    for text in [
        "schema=1\n[grant_set]\nexample=[[]]",
        "schema=1\n[[confirm]]\nid='empty'\nactions=['write_file']\npolicy='always'\norigins=[]",
    ] {
        assert!(extra(text).is_err());
    }
    assert!(extra("schema=1\n[grant_set.example]\nresources=[]").is_ok());
    for (profile, valid) in [
        ("minimal-2", true),
        ("2minimal", false),
        ("a/b", false),
        ("a_b", false),
    ] {
        let text = FACTORY[2].text.replace(
            "default_profile = \"workspace\"",
            &format!("default_profile = \"{profile}\""),
        );
        let mut files = FACTORY;
        files[2].text = &text;
        assert_eq!(RuleSet::compile(BUILTIN, &files, &vars()).is_ok(), valid);
    }
}

/// T02-14: `/v1/tasks` keeps its own defaults and inherits every deny root
/// and deny host of the compiled rules (T02 §4.6, §6 compatibility row).
#[test]
fn the_v1_policy_set_adds_every_deny_rule_to_the_v1_defaults() {
    let rules = RuleSet::compile(BUILTIN, &FACTORY, &vars()).unwrap();
    let set = rules.to_v1_policy_set();
    let defaults = andromeda_policy::PolicySet::default();
    for root in &defaults.denied_path_roots {
        assert!(set.denied_path_roots.contains(root), "v1 default {root}");
    }
    for rule in &rules.compiled().deny_path {
        for root in &rule.roots {
            let root = root.to_string_lossy();
            assert!(
                set.denied_path_roots.iter().any(|r| *r == root),
                "{}: {root}",
                rule.id
            );
        }
    }
    for host in [
        "169.254.169.254",
        "metadata.google.internal",
        "fd00:ec2::254",
        "[fd00:ec2::254]",
        "localhost",
        "[::1]",
    ] {
        assert!(set.denied_network_hosts.iter().any(|h| h == host), "{host}");
    }
    assert!(set.require_confirmation_for_external_side_effects);
    // Listing an entry twice changes nothing.
    let mut unique = set.denied_path_roots.clone();
    unique.dedup();
    assert_eq!(unique.len(), set.denied_path_roots.len());
}

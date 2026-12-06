//! Profile schema, rules P1–P6, the factory profiles, and their agreement
//! with T02's built-in deny roots (T06 §4.2, §6).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use andromeda_core::{InstallLayout, NetworkNeed, Paths};
use andromeda_executor::profile::{
    DenySet, LandlockScope, PathContext, Profile, ProfileSet, builtin::FACTORY, deny_set,
    write_deny,
};
use andromeda_executor::proto::{
    Account, ErrorCode, OnDisconnect, ProfileName, Requirements, SpawnId, SpawnKind, SpawnLimits,
    SpawnRequest, StdioMode, StdioPlan,
};

fn ctx() -> PathContext {
    PathContext {
        paths: Paths::for_layout(&InstallLayout::LinuxFhs).unwrap(),
        tool_uid: 1000,
    }
}

fn factory() -> ProfileSet {
    ProfileSet::from_texts(FACTORY, &ctx())
}

fn profile(name: &str) -> std::sync::Arc<Profile> {
    factory().get(&ProfileName::new(name).unwrap()).unwrap()
}

fn paths(items: &[&str]) -> Vec<PathBuf> {
    items.iter().map(PathBuf::from).collect()
}

fn workspace_text() -> &'static str {
    FACTORY.iter().find(|(n, _)| *n == "workspace").unwrap().1
}

fn parse_edited(
    from: &str,
    to: &str,
) -> Result<Profile, andromeda_executor::profile::ProfileError> {
    let text = workspace_text();
    assert!(text.contains(from), "{from}");
    Profile::parse(&text.replacen(from, to, 1), "workspace", &ctx())
}

#[test]
fn every_factory_profile_loads() {
    let set = factory();
    assert_eq!(
        set.failures().count(),
        0,
        "{:?}",
        set.failures().collect::<Vec<_>>()
    );
    assert_eq!(
        set.available().collect::<Vec<_>>(),
        [
            "desktop",
            "network-none",
            "package-install",
            "readonly",
            "service-lisa",
            "workspace"
        ]
    );
}

#[test]
fn factory_profiles_match_the_design_table() {
    let ws = profile("workspace");
    assert_eq!(
        ws.accounts.iter().copied().collect::<Vec<_>>(),
        [Account::Tool]
    );
    assert_eq!(ws.read, paths(&["/"]));
    // ${workspace} grants both spellings of the workspace.
    assert_eq!(
        ws.write,
        paths(&["/workspace", "/var/lib/andromeda/workspace", "/tmp"])
    );
    assert_eq!(
        (ws.network_default, ws.network_max),
        (NetworkNeed::None, NetworkNeed::Full)
    );
    assert_eq!(
        ws.landlock_scopes.iter().copied().collect::<Vec<_>>(),
        [LandlockScope::Signal, LandlockScope::AbstractUnixSocket]
    );
    assert!(ws.hide_personal_mounts);
    assert_eq!((ws.oom_score_adj, ws.nofile), (1000, 65536));

    let ro = profile("readonly");
    assert!(ro.write.is_empty() && ro.extra_write_under.is_empty());
    assert_eq!(ro.network_max, NetworkNeed::Allowlist);
    assert_eq!(profile("network-none").network_max, NetworkNeed::None);

    let pkg = profile("package-install");
    assert_eq!(
        pkg.write,
        paths(&[
            "/workspace/.home",
            "/var/lib/andromeda/workspace/.home",
            "/tmp"
        ])
    );
    assert_eq!(pkg.network_default, NetworkNeed::Allowlist);

    let lisa = profile("service-lisa");
    assert_eq!(
        lisa.accounts.iter().copied().collect::<Vec<_>>(),
        [Account::Harness]
    );
    assert_eq!(
        lisa.kinds.iter().copied().collect::<Vec<_>>(),
        [SpawnKind::Exec, SpawnKind::Service]
    );
    assert_eq!(
        lisa.deny_sets.iter().copied().collect::<Vec<_>>(),
        [DenySet::KernelPrivate]
    );
    assert!(
        lisa.write
            .contains(&PathBuf::from("/var/lib/andromeda/lisa"))
    );
    assert!(!lisa.hide_personal_mounts);
    assert_eq!(lisa.oom_score_adj, 300);

    let desktop = profile("desktop");
    assert!(desktop.landlock_scopes.is_empty());
    assert!(desktop.write.contains(&PathBuf::from("/run/user/1000")));
    assert_eq!(
        desktop.kinds.iter().copied().collect::<Vec<_>>(),
        [SpawnKind::Service]
    );
    assert_eq!(desktop.oom_score_adj, 500);
}

#[test]
fn kernel_daemon_is_never_a_helper_profile() {
    let name = ProfileName::new("kernel-daemon").unwrap();
    let err = factory().get(&name).unwrap_err();
    assert_eq!((err.rule, err.code), ("H5", ErrorCode::ProfileUnknown));
    let text = workspace_text().replace("name = \"workspace\"", "name = \"kernel-daemon\"");
    assert_eq!(
        Profile::parse(&text, "kernel-daemon", &ctx())
            .unwrap_err()
            .rule,
        "P1"
    );
}

#[test]
fn deny_sets_mirror_t02_builtin_roots() {
    // Every T02 Ring 0 deny root is enforced by T06: `any` roots through a
    // deny set, `write` roots through the implicit write-deny set.
    let builtin: toml::Table =
        toml::from_str(include_str!("../../andromeda-policy/builtin/builtin.toml")).unwrap();
    let ctx = ctx();
    let expand = |root: &str| -> PathBuf {
        root.replace("${andromeda_home}", ctx.paths.home().to_str().unwrap())
            .replace("${lisa_home}", ctx.paths.lisa_home().to_str().unwrap())
            .into()
    };
    let mut any_roots = deny_set(DenySet::KernelPrivate, &ctx.paths);
    any_roots.extend(deny_set(DenySet::ToolPrivate, &ctx.paths));
    let write_roots = write_deny(&ctx.paths);
    let mut checked = 0;
    for rule in builtin["deny_path"].as_array().unwrap() {
        let id = rule["id"].as_str().unwrap();
        let access = rule["access"].as_str().unwrap();
        let set = if access == "any" {
            &any_roots
        } else {
            &write_roots
        };
        for root in rule["roots"].as_array().unwrap() {
            let path = expand(root.as_str().unwrap());
            assert!(
                set.iter().any(|r| r.rule == id && r.path == path),
                "T02 root {id} {} has no T06 counterpart",
                path.display()
            );
            checked += 1;
        }
    }
    assert!(checked >= 20);
    // And T06 adds only the helper's private directory and harness.d.
    for extra in any_roots.iter().chain(&write_roots) {
        let known = builtin["deny_path"].as_array().unwrap().iter().any(|rule| {
            rule["id"].as_str() == Some(extra.rule)
                && rule["roots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| expand(r.as_str().unwrap()) == extra.path)
        });
        let documented = [
            ("runtime_dir", "/run/andromeda-sandbox"),
            ("harness_view", "/var/lib/andromeda/harness.d"),
        ]
        .iter()
        .any(|(rule, path)| extra.rule == *rule && extra.path == Path::new(path));
        assert!(known || documented, "{extra:?}");
    }
}

/// `(from, to, rule)`: replacing `from` with `to` in the workspace profile violates `rule`.
const REJECTED: &[(&str, &str, &str)] = &[
    ("read = [\"/\"]", "read = [\"tmp\"]", "P2"),
    ("read = [\"/\"]", "read = [\"/usr/../etc\"]", "P2"),
    ("read = [\"/\"]", "read = [\"${nope}\"]", "P2"),
    ("read = [\"/\"]", "read = [\"${workspace\"]", "P2"),
    ("read = [\"/\"]", "read = [\"${workspace}x\"]", "P2"),
    ("\"/dev/null\"", "\"/tmp/null\"", "P2"),
    ("\"/dev/null\"", "\"/dev\"", "P2"),
    ("\"/dev/null\"", "\"/dev/mem\"", "P2"),
    ("\"/dev/null\"", "\"/dev/kmem\"", "P2"),
    ("\"/dev/null\"", "\"/dev/port\"", "P2"),
    ("read = [\"/\"]", "read = [\"/x/${workspace}\"]", "P2"),
    (
        "hide_personal_mounts = true",
        "hide_personal_mounts = false",
        "P3",
    ),
    (
        "deny = [\"@kernel_private\", \"@tool_private\"]",
        "deny = [\"@kernel_private\"]",
        "P3",
    ),
    (
        "deny = [\"@kernel_private\", \"@tool_private\"]",
        "deny = [\"@tool_private\"]",
        "P3",
    ),
    (
        "write = [\"${workspace}\", \"/tmp\"]",
        "write = [\"/\"]",
        "P4",
    ),
    (
        "write = [\"${workspace}\", \"/tmp\"]",
        "write = [\"/etc/x\"]",
        "P4",
    ),
    (
        "write = [\"${workspace}\", \"/tmp\"]",
        "write = [\"${andromeda_home}/harness\"]",
        "P4",
    ),
    (
        "write = [\"${workspace}\", \"/tmp\"]",
        "write = [\"${andromeda_home}/kernel/x\"]",
        "P4",
    ),
    (
        "write = [\"${workspace}\", \"/tmp\"]",
        "write = [\"${lisa_home}\"]",
        "P4",
    ),
    (
        "extra_write_under = [\"${workspace}\", \"/tmp\"]",
        "extra_write_under = [\"/usr/local\"]",
        "P4",
    ),
    (
        "default = \"none\"\nmax = \"full\"",
        "default = \"full\"\nmax = \"allowlist\"",
        "P5",
    ),
    ("policy = \"standard\"", "policy = \"debug\"", "P6"),
    (
        "landlock_scopes = [\"signal\", \"abstract_unix_socket\"]",
        "landlock_scopes = [\"ipc\"]",
        "P6",
    ),
    (
        "hide_personal_mounts = true",
        "hide_personal_mounts = true\nextra = 1",
        "P1",
    ),
    ("schema = 1", "schema = 2", "schema"),
    ("accounts = [\"tool\"]", "accounts = [\"root\"]", "schema"),
    // T06-15: `kernel` is a wire value for init's spec only.
    ("accounts = [\"tool\"]", "accounts = [\"kernel\"]", "schema"),
    ("accounts = [\"tool\"]", "accounts = []", "schema"),
    (
        "kinds = [\"exec\"]",
        "kinds = [\"exec\", \"exec\"]",
        "schema",
    ),
    ("oom_score_adj = 1000", "oom_score_adj = -500", "schema"),
    ("nofile = 65536", "nofile = 0", "schema"),
    (
        "memory_fallback = \"none\"",
        "memory_fallback = \"swap\"",
        "schema",
    ),
    (
        "memory_fallback = \"none\"",
        "memory_fallback = \"none\"\n[env]\nset = { LD_PRELOAD = \"x\" }",
        "schema",
    ),
    (
        "memory_fallback = \"none\"",
        "memory_fallback = \"none\"\n[env]\nset = { https_proxy = \"x\" }",
        "schema",
    ),
];

#[test]
fn rules_p2_to_p6_reject_bad_profiles() {
    for &(from, to, rule) in REJECTED {
        let err = parse_edited(from, to).unwrap_err();
        assert_eq!(err.rule, rule, "{to}: {err}");
    }
    // Mismatched file name.
    assert_eq!(
        Profile::parse(workspace_text(), "other", &ctx())
            .unwrap_err()
            .rule,
        "P1"
    );
    // A harness profile only needs @kernel_private.
    let lisa = FACTORY
        .iter()
        .find(|(n, _)| *n == "service-lisa")
        .unwrap()
        .1;
    let err = Profile::parse(
        &lisa.replace("deny = [\"@kernel_private\"]", "deny = []"),
        "service-lisa",
        &ctx(),
    )
    .unwrap_err();
    assert_eq!(err.rule, "P3");
    // env.set follows H7: valid names, no NUL in values, nothing reserved.
    for set in [
        "{ \"A=B\" = \"x\" }",
        "{ \"FOO BAR\" = \"x\" }",
        "{ \"1X\" = \"x\" }",
        "{ X = \"a\\u0000b\" }",
        "{ LD_PRELOAD = \"x\" }",
    ] {
        let err = parse_edited(
            "memory_fallback = \"none\"",
            &format!("memory_fallback = \"none\"\n[env]\nset = {set}"),
        )
        .unwrap_err();
        assert_eq!(err.rule, "schema", "{set}: {err}");
    }
    // A block device is never granted (any one present on this machine).
    #[cfg(unix)]
    if let Some(block) = std::fs::read_dir("/dev").ok().and_then(|dir| {
        use std::os::unix::fs::FileTypeExt;
        dir.flatten()
            .find(|e| e.file_type().is_ok_and(|t| t.is_block_device()))
            .map(|e| e.path())
    }) {
        let err = parse_edited("\"/dev/null\"", &format!("\"{}\"", block.display())).unwrap_err();
        assert_eq!(err.rule, "P2", "{}: {err}", block.display());
    }
    // Allowed env additions are kept.
    let ok = parse_edited(
        "memory_fallback = \"none\"",
        "memory_fallback = \"none\"\n[env]\nset = { LANG = \"C\" }",
    )
    .unwrap();
    assert_eq!(ok.env_set, BTreeMap::from([("LANG".into(), "C".into())]));
}

fn request(profile: &str) -> SpawnRequest {
    SpawnRequest {
        spawn_id: SpawnId::new(),
        kind: SpawnKind::Exec,
        account: Account::Tool,
        profile: ProfileName::new(profile).unwrap(),
        program: "true".into(),
        args: Vec::new(),
        env: BTreeMap::new(),
        cwd: "/workspace".into(),
        write_roots: Vec::new(),
        hidden_paths: Vec::new(),
        network: NetworkNeed::None,
        limits: SpawnLimits {
            wall_seconds: 60,
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
        },
        stdio: StdioPlan {
            stdin: StdioMode::Null,
            stdout: StdioMode::Pipe,
            stderr: StdioMode::Pipe,
        },
        on_disconnect: OnDisconnect::Kill,
        require: Requirements {
            landlock: true,
            seccomp: true,
            cgroup: false,
        },
        label: "exec:x".into(),
    }
}

#[test]
fn requests_are_checked_against_their_profile() {
    let ws = profile("workspace");
    let mut ok = request("workspace");
    ok.write_roots = paths(&[
        "/workspace/app",
        "/tmp/build",
        "/var/lib/andromeda/workspace/x",
    ]);
    ok.network = NetworkNeed::Full;
    ws.check_request(&ok).unwrap();

    let check =
        |profile: &Profile, edit: &dyn Fn(&mut SpawnRequest), rule: &str, code: ErrorCode| {
            let mut r = request(profile.name.as_str());
            edit(&mut r);
            let err = profile.check_request(&r).unwrap_err();
            assert_eq!((err.rule, err.code), (rule, code), "{err}");
        };
    check(
        &ws,
        &|r| r.account = Account::Harness,
        "H5",
        ErrorCode::ProfileMismatch,
    );
    check(
        &ws,
        &|r| r.kind = SpawnKind::Service,
        "H5",
        ErrorCode::ProfileMismatch,
    );
    check(
        &ws,
        &|r| r.write_roots = paths(&["/etc"]),
        "H8",
        ErrorCode::InvalidRequest,
    );
    check(
        &ws,
        &|r| r.write_roots = paths(&["/home/x"]),
        "H8",
        ErrorCode::InvalidRequest,
    );
    check(
        &ws,
        &|r| r.write_roots = paths(&["/var/lib/andromeda"]),
        "H8",
        ErrorCode::InvalidRequest,
    );
    // T06 §6 A10: unnormalized roots are refused by check_request itself,
    // without relying on validate_shape, and prefixes match whole
    // components.
    for root in [
        "/workspace/../etc",
        "/tmp/../var/lib/andromeda/kernel",
        "/tmp/./x",
        "/workspace2",
        "workspace",
    ] {
        check(
            &ws,
            &|r| r.write_roots = paths(&[root]),
            "H8",
            ErrorCode::InvalidRequest,
        );
    }
    let ro = profile("readonly");
    check(
        &ro,
        &|r| r.write_roots = paths(&["/workspace"]),
        "H8",
        ErrorCode::InvalidRequest,
    );
    check(
        &ro,
        &|r| r.network = NetworkNeed::Full,
        "H9",
        ErrorCode::LimitExceeded,
    );
    let none = profile("network-none");
    check(
        &none,
        &|r| r.network = NetworkNeed::GatewayOnly,
        "H9",
        ErrorCode::LimitExceeded,
    );
    let lisa = profile("service-lisa");
    check(&lisa, &|_| {}, "H5", ErrorCode::ProfileMismatch);
    let mut harness = request("service-lisa");
    harness.account = Account::Harness;
    harness.kind = SpawnKind::Service;
    harness.network = NetworkNeed::Allowlist;
    harness.write_roots = paths(&["/var/lib/andromeda/lisa/sessions"]);
    lisa.check_request(&harness).unwrap();
}

#[test]
fn loading_a_directory_enforces_ownership_and_names() {
    let dir = std::env::temp_dir().join(format!("andromeda-profiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, text) in FACTORY {
        std::fs::write(dir.join(format!("{name}.toml")), text).unwrap();
    }
    std::fs::write(dir.join("README"), "ignored").unwrap();
    std::fs::write(dir.join("renamed.toml"), workspace_text()).unwrap();
    #[cfg(unix)]
    let owner = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Independent of the umask the tests run under.
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&dir, 0o755);
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            mode(&entry.path(), 0o644);
        }
        std::fs::set_permissions(
            dir.join("desktop.toml"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        std::os::unix::fs::symlink(dir.join("readonly.toml"), dir.join("linked.toml")).unwrap();
        std::fs::metadata(&dir).unwrap().uid()
    };
    #[cfg(not(unix))]
    let owner = 0;
    let set = ProfileSet::load_dir(&dir, &ctx(), owner).unwrap();
    let failed: Vec<(&str, &str)> = set.failures().map(|(n, e)| (n, e.rule)).collect();
    #[cfg(unix)]
    assert_eq!(
        failed,
        [("desktop", "P1"), ("linked", "P1"), ("renamed", "P1")]
    );
    assert!(set.get(&ProfileName::new("workspace").unwrap()).is_ok());
    let err = set.get(&ProfileName::new("renamed").unwrap()).unwrap_err();
    assert_eq!(err.code, ErrorCode::ProfileUnknown);
    // A directory owned by anyone else is refused as a whole, and so is
    // a group-writable one.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(ProfileSet::load_dir(&dir, &ctx(), owner.wrapping_add(1)).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(ProfileSet::load_dir(&dir, &ctx(), owner).is_err());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// P4 on disk resolves symlinks: a write grant that leads into a
/// protected root through a symlink is refused, although its spelling is
/// harmless.
#[cfg(unix)]
#[test]
fn write_grants_are_checked_after_resolving_symlinks() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = std::env::temp_dir().join(format!("andromeda-p4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let profiles = dir.join("profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink("/etc", &link).unwrap();
    let text = workspace_text().replacen(
        "write = [\"${workspace}\", \"/tmp\"]",
        &format!("write = [\"${{workspace}}\", \"{}\"]", link.display()),
        1,
    );
    // Spelled out, the grant does not touch /etc.
    assert!(Profile::parse(&text, "workspace", &ctx()).is_ok());
    let file = profiles.join("workspace.toml");
    std::fs::write(&file, &text).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o755)).unwrap();
    let owner = std::fs::metadata(&profiles).unwrap().uid();
    let set = ProfileSet::load_dir(&profiles, &ctx(), owner).unwrap();
    let failed: Vec<(&str, &str)> = set.failures().map(|(n, e)| (n, e.rule)).collect();
    assert_eq!(failed, [("workspace", "P4")]);
    std::fs::remove_dir_all(dir).unwrap();
}

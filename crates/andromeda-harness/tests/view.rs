//! What is in effect (T08-4): materialized views, the `harness` link, the
//! start-up path and `GET /v2/harness`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{ChangeId, GenerationId, HarnessKind, Ring};
use andromeda_harness::store::{
    Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source, StoreError,
};
use andromeda_harness::view::{
    Layout, ViewError, ensure_active, harness_view, linked_generation, materialize, switch_to,
};
use chrono::{TimeZone, Utc};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-view-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        // Views are sealed read-only.
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

const TOOL: &str = r#"
schema = 1
name = "repo_digest"
description = "summarise a repository"
expose_to_harness = true

[entry]
type = "command"
argv = ["./repo-digest", "--json"]

[requires]
files = [{ root = "${workspace}", access = "read" }]
network = []
secrets = []
profile = "workspace"

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576
"#;

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

/// A home with a factory layer: a tool, a policy file, `harness.toml`, a
/// directory the overlay will replace with a file, and the LISA plugin.
fn home() -> (Dir, Layout, GenerationStore) {
    let dir = Dir::new();
    let factory = dir.0.join("lib/defaults/harness");
    fs::create_dir_all(factory.join("tools/repo_digest")).unwrap();
    fs::write(factory.join("tools/repo_digest/tool.toml"), TOOL).unwrap();
    fs::write(factory.join("tools/repo_digest/repo-digest"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(
        factory.join("tools/repo_digest/repo-digest"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::create_dir_all(factory.join("policy")).unwrap();
    fs::write(factory.join("policy/base.toml"), "schema = 1\n").unwrap();
    fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
    fs::create_dir_all(factory.join("ui/old")).unwrap();
    fs::write(factory.join("ui/old/panel.toml"), "x").unwrap();
    let lisa = dir.0.join("lib/defaults/lisa-plugin");
    fs::create_dir_all(&lisa).unwrap();
    fs::write(lisa.join("plugin.json"), "{}").unwrap();
    let layout = Layout {
        factory_harness: factory,
        factory_lisa: lisa,
        views: dir.0.join("home/harness.d"),
        link: dir.0.join("home/harness"),
    };
    fs::create_dir_all(dir.0.join("home")).unwrap();
    let store = GenerationStore::open(&dir.0.join("home/generations")).unwrap();
    (dir, layout, store)
}

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

fn put(store: &GenerationStore, domain: Domain, path: &str, content: &str, mode: u32) -> Entry {
    Entry {
        domain,
        path: path.into(),
        op: EntryOp::Put {
            sha256: store.objects().put(content.as_bytes()).unwrap(),
            mode,
            size: content.len() as u64,
        },
    }
}

fn whiteout(path: &str) -> Entry {
    Entry {
        domain: Domain::Andromeda,
        path: path.into(),
        op: EntryOp::Whiteout,
    }
}

/// Write generation `n` (parent `n - 1`) with `entries`, sorted.
fn generation(store: &GenerationStore, n: u64, mut entries: Vec<Entry>) {
    entries.sort_by(|a, b| (a.domain, &a.path).cmp(&(b.domain, &b.path)));
    let lock = store.lock().unwrap();
    let factory = store.manifest(g(1)).unwrap().factory_digest;
    store
        .write(
            &lock,
            &Manifest {
                generation: g(n),
                factory_digest: factory,
                entries,
            },
            &Meta {
                generation: g(n),
                parent: Some(g(n - 1)),
                created_at: now(),
                source: Source::Change {
                    change: ChangeId::new(),
                },
                proposer: "harness".into(),
                session: None,
                tainted: false,
                classification: None,
                title: format!("generation {n}"),
                verify: None,
                factory_conflicts: Vec::new(),
                marked_good_at: None,
            },
        )
        .unwrap();
    store.set_current(&lock, g(n)).unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

/// The factory layer with the overlay on top, read-only; the LISA
/// domain is not materialized here.
#[test]
fn a_view_is_the_factory_layer_with_the_overlay_sealed() {
    let (_dir, layout, store) = home();
    assert_eq!(ensure_active(&store, &layout, now()).unwrap().current, g(1));
    generation(
        &store,
        2,
        vec![
            put(&store, Domain::Andromeda, "tools/new/tool.toml", "a", 0o644),
            put(&store, Domain::Andromeda, "tools/new/run", "b", 0o755),
            // Replaces a factory file, and a factory directory.
            put(
                &store,
                Domain::Andromeda,
                "harness.toml",
                "schema = 1\n# changed\n",
                0o644,
            ),
            put(&store, Domain::Andromeda, "ui/old", "now a file", 0o644),
            whiteout("policy/base.toml"),
            put(&store, Domain::Lisa, "skills/x/SKILL.md", "skill", 0o644),
        ],
    );
    let name = materialize(&store, &store.lock().unwrap(), &layout, g(2)).unwrap();
    assert_eq!(name, "000002");
    let view = layout.views.join(&name);
    assert_eq!(
        fs::read_to_string(view.join("tools/new/tool.toml")).unwrap(),
        "a"
    );
    assert_eq!(mode(&view.join("tools/new/run")), 0o555);
    assert_eq!(mode(&view.join("tools/new/tool.toml")), 0o444);
    assert_eq!(
        fs::read_to_string(view.join("harness.toml")).unwrap(),
        "schema = 1\n# changed\n"
    );
    assert_eq!(
        fs::read_to_string(view.join("ui/old")).unwrap(),
        "now a file"
    );
    assert!(!view.join("policy/base.toml").exists());
    assert_eq!(
        fs::read_to_string(view.join("tools/repo_digest/tool.toml")).unwrap(),
        TOOL
    );
    assert_eq!(mode(&view.join("tools/repo_digest/repo-digest")), 0o555);
    assert!(!view.join("skills").exists(), "the LISA domain is not here");
    for dir in ["", "tools", "tools/new", "policy"] {
        assert_eq!(mode(&view.join(dir)), 0o555, "{dir:?}");
    }
    assert!(
        fs::write(view.join("tools/new/tool.toml"), "x").is_err()
            || rustix::process::geteuid().is_root()
    );
}

/// The switch replaces the link in one rename; a real `harness` directory
/// from before generations is kept aside; a second view of the same
/// generation gets a new name instead of overwriting a live one; only the
/// current and the previous views are kept.
#[test]
fn the_link_switches_atomically_and_old_views_go() {
    let (_dir, layout, store) = home();
    fs::create_dir_all(layout.link.join("tools")).unwrap();
    fs::write(layout.link.join("tools/legacy"), "x").unwrap();
    ensure_active(&store, &layout, now()).unwrap();
    assert_eq!(
        fs::read_link(&layout.link).unwrap(),
        Path::new("harness.d/000001")
    );
    assert!(layout.views.join("pre-generations/tools/legacy").exists());
    assert_eq!(
        linked_generation(&layout).unwrap(),
        Some((g(1), "000001".into()))
    );
    generation(
        &store,
        2,
        vec![put(&store, Domain::Andromeda, "a.txt", "2", 0o644)],
    );
    assert_eq!(
        switch_to(&store, &store.lock().unwrap(), &layout, g(2)).unwrap(),
        "000002"
    );
    generation(
        &store,
        3,
        vec![put(&store, Domain::Andromeda, "a.txt", "3", 0o644)],
    );
    assert_eq!(
        switch_to(&store, &store.lock().unwrap(), &layout, g(3)).unwrap(),
        "000003"
    );
    assert_eq!(fs::read_to_string(layout.link.join("a.txt")).unwrap(), "3");
    let mut names: Vec<String> = fs::read_dir(&layout.views)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["000002", "000003", "pre-generations"]);
    // Rematerializing the live generation never writes over it.
    assert_eq!(
        switch_to(&store, &store.lock().unwrap(), &layout, g(3)).unwrap(),
        "000003.1"
    );
    assert_eq!(
        linked_generation(&layout).unwrap(),
        Some((g(3), "000003.1".into()))
    );
    assert!(!layout.views.join("000002").exists());
}

/// Start-up: a new store gets generation 1 and its view; a later start
/// keeps a good view, rebuilds a missing one, and follows `current`.
#[test]
fn ensure_active_starts_repairs_and_follows_current() {
    let (_dir, layout, store) = home();
    assert_eq!(ensure_active(&store, &layout, now()).unwrap().current, g(1));
    let pointers = store.pointers().unwrap();
    assert_eq!((pointers.current, pointers.good), (Some(g(1)), Some(g(1))));
    let inode = |p: &Path| std::os::unix::fs::MetadataExt::ino(&fs::metadata(p).unwrap());
    let before = inode(&layout.views.join("000001"));
    ensure_active(&store, &layout, now()).unwrap();
    assert_eq!(
        inode(&layout.views.join("000001")),
        before,
        "a good view is kept"
    );
    std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(layout.views.join("000001"))
        .status()
        .unwrap();
    fs::remove_dir_all(layout.views.join("000001")).unwrap();
    ensure_active(&store, &layout, now()).unwrap();
    assert!(layout.link.join("tools/repo_digest/tool.toml").exists());
    generation(&store, 2, vec![whiteout("harness.toml")]);
    assert_eq!(ensure_active(&store, &layout, now()).unwrap().current, g(2));
    assert_eq!(linked_generation(&layout).unwrap().unwrap().0, g(2));
    assert!(!layout.link.join("harness.toml").exists());
}

/// A generation whose objects do not match is not materialized (§4.12);
/// a factory layer with a symlink is refused (it could point the view
/// outside the tree).
#[test]
fn corrupt_generations_and_factory_links_are_refused() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let entry = put(&store, Domain::Andromeda, "a.txt", "content", 0o644);
    let EntryOp::Put { sha256, .. } = entry.op.clone() else {
        unreachable!()
    };
    generation(&store, 2, vec![entry]);
    let object = store.objects().path(&sha256);
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&object, "CONTENT").unwrap();
    assert!(matches!(
        materialize(&store, &store.lock().unwrap(), &layout, g(2)),
        Err(ViewError::Store(StoreError::Corrupt { .. }))
    ));
    store.objects().put(b"content").unwrap();
    std::os::unix::fs::symlink("/etc", layout.factory_harness.join("escape")).unwrap();
    assert!(matches!(
        materialize(&store, &store.lock().unwrap(), &layout, g(2)),
        Err(ViewError::Invalid(_))
    ));
}

/// `GET /v2/harness`: every component in §4.11's order; factory items
/// with source `factory` since generation 1; changed items since the
/// generation that changed them; LISA items from the overlay; the policy
/// gate as Ring 0.
#[test]
#[allow(clippy::too_many_lines)]
fn the_view_groups_items_by_component_with_their_history() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    generation(
        &store,
        2,
        vec![
            put(
                &store,
                Domain::Andromeda,
                "schedules/daily.toml",
                "x",
                0o644,
            ),
            put(
                &store,
                Domain::Lisa,
                "skills/notes/SKILL.md",
                "skill",
                0o644,
            ),
            put(&store, Domain::Lisa, "skills/notes/helper.py", "py", 0o644),
        ],
    );
    generation(
        &store,
        3,
        vec![
            put(
                &store,
                Domain::Andromeda,
                "schedules/daily.toml",
                "x",
                0o644,
            ),
            put(
                &store,
                Domain::Lisa,
                "skills/notes/SKILL.md",
                "skill",
                0o644,
            ),
            put(&store, Domain::Lisa, "skills/notes/helper.py", "py", 0o644),
            put(
                &store,
                Domain::Andromeda,
                "packages.toml",
                "schema = 1\n[[apt]]\nname = \"ripgrep\"\n",
                0o644,
            ),
        ],
    );
    ensure_active(&store, &layout, now()).unwrap();
    let view = harness_view(&store, &layout).unwrap();
    assert_eq!(view.generation, g(3));
    let names: Vec<&str> = view.components.iter().map(|c| c.component).collect();
    assert_eq!(
        names,
        [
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
            "params"
        ]
    );
    let item = |component: &str, name: &str| {
        view.components
            .iter()
            .find(|c| c.component == component)
            .unwrap()
            .items
            .iter()
            .find(|i| i.name == name)
            .unwrap_or_else(|| panic!("no {component}/{name} in {view:#?}"))
            .clone()
    };
    let tool = item("tools", "repo_digest");
    assert_eq!(
        (
            tool.kind,
            tool.ring,
            tool.source,
            tool.since_generation,
            tool.summary.as_str()
        ),
        (
            HarnessKind::Tool,
            Ring::Ring2,
            "factory",
            g(1),
            "summarise a repository"
        )
    );
    let schedule = item("schedules", "daily");
    assert_eq!(
        (schedule.source, schedule.since_generation),
        ("change", g(2))
    );
    let package = item("packages", "apt:ripgrep");
    assert_eq!((package.source, package.since_generation), ("change", g(3)));
    let skill = item("skills", "notes");
    assert_eq!(
        (skill.domain, skill.path.as_str(), skill.since_generation),
        (Domain::Lisa, "skills/notes", g(2))
    );
    let gate = item("hooks", "andromeda");
    assert_eq!((gate.ring, gate.source), (Ring::Ring0, "factory"));
    assert_eq!(item("policy", "base").kind, HarnessKind::PolicyRule);
    assert_eq!(item("params", "harness").ring, Ring::Ring1);
    assert_eq!(item("ui", "old").kind, HarnessKind::UiPanel);
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["components"][0]["items"][0]["kind"], "tool");
    assert_eq!(json["components"][0]["items"][0]["domain"], "andromeda");
}

/// T11-15 deferred (coordinator, 2026-12-13): third-party MCP servers run
/// as LISA's own children in v0.2.0, so the view names them for `doctor`.
/// `mcp.json` and a plugin's `.mcp.json` (either form) give their servers'
/// names, sorted; nothing else of a server (command, URL) is shown; a
/// plugin without one, the factory plugin and the Andromeda domain carry
/// none; one that does not parse says so in the summary.
#[test]
fn the_view_names_lisas_mcp_servers() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let lisa = |path: &str, content: &str| put(&store, Domain::Lisa, path, content, 0o644);
    generation(
        &store,
        2,
        vec![
            lisa(
                "mcp.json",
                r#"{"mcpServers":{"zeta":{"command":"zeta-mcp","args":["--token","s3cret"]},
                    "alpha":{"type":"http","url":"https://alpha.example/mcp"}}}"#,
            ),
            lisa(
                "plugins/notes/.lisa-plugin/plugin.json",
                r#"{"name":"notes"}"#,
            ),
            lisa(
                "plugins/notes/.mcp.json",
                r#"{"mcpServers":{"notes-db":{"command":"db-mcp"}}}"#,
            ),
            lisa(
                "plugins/table/.mcp.json",
                r#"{"bare":{"command":"bare-mcp"}}"#,
            ),
            lisa(
                "plugins/quiet/.lisa-plugin/plugin.json",
                r#"{"name":"quiet"}"#,
            ),
            lisa("plugins/broken/.mcp.json", "not json"),
        ],
    );
    ensure_active(&store, &layout, now()).unwrap();
    let view = harness_view(&store, &layout).unwrap();
    let item = |component: &str, name: &str| {
        view.components
            .iter()
            .find(|c| c.component == component)
            .unwrap()
            .items
            .iter()
            .find(|i| i.name == name)
            .unwrap_or_else(|| panic!("no {component}/{name} in {view:#?}"))
            .clone()
    };
    let names = |v: &[&str]| Some(v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    assert_eq!(item("tools", "mcp").mcp_servers, names(&["alpha", "zeta"]));
    assert_eq!(item("hooks", "notes").mcp_servers, names(&["notes-db"]));
    assert_eq!(item("hooks", "table").mcp_servers, names(&["bare"]));
    assert_eq!(item("hooks", "quiet").mcp_servers, Some(Vec::new()));
    assert_eq!(item("hooks", "andromeda").mcp_servers, None);
    assert_eq!(item("tools", "repo_digest").mcp_servers, None);
    let broken = item("hooks", "broken");
    assert_eq!(broken.mcp_servers, None);
    assert!(
        broken
            .summary
            .starts_with("plugins/broken/.mcp.json: not JSON"),
        "{}",
        broken.summary
    );
    let json = serde_json::to_string(&view).unwrap();
    for leaked in ["zeta-mcp", "s3cret", "alpha.example", "db-mcp", "bare-mcp"] {
        assert!(!json.contains(leaked), "{leaked} in {json}");
    }
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let tools = &value["components"][0]["items"];
    let repo = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "repo_digest")
        .unwrap();
    assert!(
        repo.get("mcp_servers").is_none(),
        "absent, not null: {repo}"
    );
}

/// #215 review, blocker: a new image on the same state volume. The view
/// is rebuilt from the image's factory layer, not kept from the old one.
#[test]
fn a_new_factory_layer_replaces_the_view_built_from_the_old_one() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    assert_eq!(
        fs::read_to_string(layout.link.join("policy/base.toml")).unwrap(),
        "schema = 1\n"
    );
    fs::write(
        layout.factory_harness.join("policy/base.toml"),
        "schema = 1\n# new image\n",
    )
    .unwrap();
    ensure_active(&store, &layout, now()).unwrap();
    assert_eq!(
        fs::read_to_string(layout.link.join("policy/base.toml")).unwrap(),
        "schema = 1\n# new image\n"
    );
}

/// #215 review: never a setuid, setgid or sticky bit in a view, whatever
/// the factory layer carries.
#[test]
fn special_bits_of_the_factory_layer_never_reach_a_view() {
    let (_dir, layout, store) = home();
    for (name, bits) in [("suid", 0o4755), ("sgid", 0o2755), ("sticky", 0o1777)] {
        let path = layout.factory_harness.join(name);
        fs::write(&path, "x").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(bits)).unwrap();
    }
    ensure_active(&store, &layout, now()).unwrap();
    for name in ["suid", "sgid"] {
        assert_eq!(mode(&layout.link.join(name)), 0o555, "{name}");
    }
    assert_eq!(mode(&layout.link.join("sticky")), 0o555);
}

/// #215 review: leftovers of interrupted runs are removed, links among
/// them are removed, not followed, and the link counts only in the form
/// `activate` writes.
#[test]
fn leftovers_and_links_in_harness_d_are_removed_not_followed() {
    let (dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let outside = dir.0.join("outside");
    fs::create_dir_all(outside.join("000002")).unwrap();
    fs::write(outside.join("000002/keep"), "mine").unwrap();
    // A half-built view, a temporary one, and links in their places.
    fs::create_dir_all(layout.views.join(".000002.tmp/tools")).unwrap();
    fs::create_dir_all(layout.views.join("000009/policy")).unwrap();
    std::os::unix::fs::symlink(outside.join("000002"), layout.views.join("000002")).unwrap();
    std::os::unix::fs::symlink(&outside, layout.views.join(".000003.tmp")).unwrap();
    generation(&store, 2, vec![whiteout("harness.toml")]);
    ensure_active(&store, &layout, now()).unwrap();
    // `000002` was taken by a link: the view got another name.
    let (linked, name) = linked_generation(&layout).unwrap().unwrap();
    assert_eq!((linked, name.as_str()), (g(2), "000002.1"));
    for gone in [".000002.tmp", "000009", "000002", ".000003.tmp"] {
        assert!(
            fs::symlink_metadata(layout.views.join(gone)).is_err(),
            "{gone} is still there"
        );
    }
    assert_eq!(
        fs::read_to_string(outside.join("000002/keep")).unwrap(),
        "mine"
    );

    // A link whose last segment names a view but which points elsewhere is
    // not this store's view: it is replaced, and nothing is read there.
    for target in [outside.join("000002"), PathBuf::from("../outside/000002")] {
        fs::remove_file(&layout.link).unwrap();
        std::os::unix::fs::symlink(&target, &layout.link).unwrap();
        assert_eq!(linked_generation(&layout).unwrap(), None, "{target:?}");
        ensure_active(&store, &layout, now()).unwrap();
        let written = fs::read_link(&layout.link).unwrap();
        assert!(written.starts_with("harness.d"), "{written:?}");
        assert!(!layout.link.join("keep").exists());
    }
}

/// #215 review: `harness.d/` and the link's directory must be this user's
/// alone; a link or a directory others can write is refused, not used.
#[test]
fn harness_d_must_be_a_private_directory() {
    let (dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    generation(&store, 2, vec![whiteout("harness.toml")]);
    fs::set_permissions(&layout.views, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        switch_to(&store, &store.lock().unwrap(), &layout, g(2)),
        Err(ViewError::Invalid(_))
    ));
    fs::set_permissions(&layout.views, fs::Permissions::from_mode(0o755)).unwrap();
    // `harness.d` replaced by a link to a directory elsewhere.
    let elsewhere = dir.0.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::rename(&layout.views, dir.0.join("views-aside")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &layout.views).unwrap();
    assert!(matches!(
        switch_to(&store, &store.lock().unwrap(), &layout, g(2)),
        Err(ViewError::Invalid(_))
    ));
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
    // The link's own directory open to others.
    fs::remove_file(&layout.views).unwrap();
    fs::rename(dir.0.join("views-aside"), &layout.views).unwrap();
    let home = layout.link.parent().unwrap();
    fs::set_permissions(home, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        switch_to(&store, &store.lock().unwrap(), &layout, g(2)),
        Err(ViewError::Invalid(_))
    ));
    fs::set_permissions(home, fs::Permissions::from_mode(0o755)).unwrap();
    switch_to(&store, &store.lock().unwrap(), &layout, g(2)).unwrap();
}

/// #215 re-review: a start that keeps its view prunes `harness.d` too, so
/// it checks it first: a `harness.d` that is a link to a directory
/// elsewhere (holding the view the `harness` link names) is refused, and
/// nothing there is removed.
#[test]
fn a_start_that_keeps_its_view_never_prunes_through_a_linked_harness_d() {
    let (dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let elsewhere = dir.0.join("elsewhere");
    fs::rename(&layout.views, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &layout.views).unwrap();
    fs::create_dir_all(elsewhere.join(".ssh")).unwrap();
    fs::create_dir_all(elsewhere.join("000009")).unwrap();
    assert!(matches!(
        ensure_active(&store, &layout, now()),
        Err(ViewError::Invalid(_))
    ));
    assert!(elsewhere.join(".ssh").is_dir());
    assert!(elsewhere.join("000009").is_dir());
}

/// #215 review: `GET /v2/harness`'s wire format, pinned. Generation 2
/// comes from a drift (no random change id in it).
#[test]
fn the_harness_view_matches_its_golden() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let lock = store.lock().unwrap();
    let factory = store.manifest(g(1)).unwrap().factory_digest;
    let mut entries = vec![
        put(
            &store,
            Domain::Andromeda,
            "policy/extra.toml",
            "schema = 1\n",
            0o644,
        ),
        put(
            &store,
            Domain::Lisa,
            "skills/demo/SKILL.md",
            "# demo\n",
            0o644,
        ),
        whiteout("ui/old/panel.toml"),
    ];
    entries.sort_by(|a, b| (a.domain, &a.path).cmp(&(b.domain, &b.path)));
    store
        .write(
            &lock,
            &Manifest {
                generation: g(2),
                factory_digest: factory,
                entries,
            },
            &Meta {
                generation: g(2),
                parent: Some(g(1)),
                created_at: now(),
                source: Source::Drift {},
                proposer: "harness".into(),
                session: None,
                tainted: false,
                classification: None,
                title: "adopted".into(),
                verify: None,
                factory_conflicts: Vec::new(),
                marked_good_at: None,
            },
        )
        .unwrap();
    store.set_current(&lock, g(2)).unwrap();
    switch_to(&store, &lock, &layout, g(2)).unwrap();
    drop(lock);
    let view = serde_json::to_value(harness_view(&store, &layout).unwrap()).unwrap();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/harness_view.json"
    );
    if std::env::var_os("ANDROMEDA_UPDATE_GOLDEN").is_some() {
        fs::create_dir_all(Path::new(path).parent().unwrap()).unwrap();
        fs::write(path, serde_json::to_string_pretty(&view).unwrap() + "\n").unwrap();
    }
    let golden: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(view, golden);
}

/// #215 review: once cleanup (T08-15) has removed an ancestor, the history
/// starts at the oldest generation still there; the view still answers.
#[test]
fn the_view_survives_a_removed_ancestor() {
    let (dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    generation(&store, 2, vec![whiteout("harness.toml")]);
    generation(
        &store,
        3,
        vec![whiteout("harness.toml"), whiteout("ui/old/panel.toml")],
    );
    ensure_active(&store, &layout, now()).unwrap();
    fs::remove_dir_all(dir.0.join("home/generations/000002")).unwrap();
    let view = harness_view(&store, &layout).unwrap();
    assert_eq!(view.generation, g(3));
}

/// After cleanup (T08-15) removed a generation's parent, the history of an
/// item starts at the oldest generation still there.
#[test]
fn the_view_survives_pruned_history() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    for n in 2..=4 {
        generation(
            &store,
            n,
            vec![put(
                &store,
                Domain::Andromeda,
                "schedules/daily.toml",
                "same",
                0o644,
            )],
        );
    }
    let lock = store.lock().unwrap();
    let pruned = store
        .prune(
            &lock,
            andromeda_harness::store::Retention {
                keep: 1,
                keep_days: 365,
            },
            now(),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    drop(lock);
    assert_eq!(pruned.generations, vec![g(2), g(3)]);
    ensure_active(&store, &layout, now()).unwrap();
    let view = harness_view(&store, &layout).unwrap();
    let schedule = view
        .components
        .iter()
        .find(|c| c.component == "schedules")
        .unwrap()
        .items[0]
        .clone();
    assert_eq!(
        (schedule.since_generation, schedule.source),
        (g(4), "change")
    );
}

/// A new image with a new factory layer (§4.1): the next start writes a
/// `factory_update` generation with the same overlay on the new layer. It
/// lists as conflicts only the overlay paths the new layer changed; the
/// overlay wins, and a whiteout stays a whiteout (§9 #2).
#[test]
fn a_new_factory_layer_gets_a_generation_with_the_overlay_on_top() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    generation(
        &store,
        2,
        vec![
            put(
                &store,
                Domain::Andromeda,
                "harness.toml",
                "schema = 1\n# mine\n",
                0o644,
            ),
            put(
                &store,
                Domain::Andromeda,
                "policy/extra.toml",
                "schema = 1\n",
                0o644,
            ),
            whiteout("tools/repo_digest/repo-digest"),
        ],
    );
    let started = ensure_active(&store, &layout, now()).unwrap();
    assert_eq!((started.current, started.factory_update), (g(2), None));
    // The image changes harness.toml and the tool's program, adds a file,
    // and leaves policy/ alone.
    let factory = &layout.factory_harness;
    fs::write(factory.join("harness.toml"), "schema = 1\n# new image\n").unwrap();
    fs::write(
        factory.join("tools/repo_digest/repo-digest"),
        "#!/bin/sh\n# v2\n",
    )
    .unwrap();
    fs::write(factory.join("new-default.toml"), "x").unwrap();
    let started = ensure_active(&store, &layout, now()).unwrap();
    let update = started.factory_update.expect("a factory update");
    assert_eq!(update.generation, g(3));
    assert_eq!(started.current, g(3));
    assert_eq!(
        update.conflicts,
        [
            "andromeda:harness.toml",
            "andromeda:tools/repo_digest/repo-digest"
        ]
    );
    assert_eq!(update.overlay_dropped, None);
    let meta = store.meta(g(3)).unwrap();
    assert_eq!(
        (meta.source, meta.parent),
        (Source::FactoryUpdate {}, Some(g(2)))
    );
    assert_eq!(meta.factory_conflicts, update.conflicts);
    assert_eq!(
        store.manifest(g(3)).unwrap().entries,
        store.manifest(g(2)).unwrap().entries
    );
    assert_ne!(
        store.manifest(g(3)).unwrap().factory_digest,
        store.manifest(g(2)).unwrap().factory_digest
    );
    // In effect: the overlay over the new layer.
    assert_eq!(
        fs::read_to_string(layout.link.join("harness.toml")).unwrap(),
        "schema = 1\n# mine\n"
    );
    assert!(!layout.link.join("tools/repo_digest/repo-digest").exists());
    assert_eq!(
        fs::read_to_string(layout.link.join("new-default.toml")).unwrap(),
        "x"
    );
    // A further start with the same layer changes nothing.
    let started = ensure_active(&store, &layout, now()).unwrap();
    assert_eq!((started.current, started.factory_update), (g(3), None));
}

/// §4.12: when the overlay does not pass the check on the new factory
/// layer, the start goes on with the factory layer alone and says why; the
/// overlay is still in the earlier generations.
#[test]
fn an_overlay_that_fails_on_the_new_layer_is_dropped_and_reported() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    generation(
        &store,
        2,
        vec![put(
            &store,
            Domain::Andromeda,
            "tools/mine/tool.toml",
            "not toml at all [",
            0o644,
        )],
    );
    // Accepted before (no check runs without a factory update) …
    ensure_active(&store, &layout, now()).unwrap();
    fs::write(
        layout.factory_harness.join("harness.toml"),
        "schema = 1\n# new\n",
    )
    .unwrap();
    // … refused on the new layer.
    let started = ensure_active(&store, &layout, now()).unwrap();
    let update = started.factory_update.expect("a factory update");
    assert_eq!(started.current, g(4));
    assert!(
        update
            .overlay_dropped
            .as_deref()
            .is_some_and(|r| r.contains("tools/mine/tool.toml")),
        "{update:?}"
    );
    assert_eq!(update.conflicts, ["andromeda:tools/mine/tool.toml"]);
    assert_eq!(store.manifest(g(4)).unwrap().entries, Vec::<Entry>::new());
    assert_eq!(store.meta(g(4)).unwrap().parent, Some(g(3)));
    assert_eq!(
        store.manifest(g(3)).unwrap().entries,
        store.manifest(g(2)).unwrap().entries
    );
    assert!(!layout.link.join("tools/mine").exists());
    assert_eq!(
        fs::read_to_string(layout.link.join("harness.toml")).unwrap(),
        "schema = 1\n# new\n"
    );
    assert_eq!(linked_generation(&layout).unwrap().unwrap().0, g(4));
    // #219 re-review: the notice is in the store, not only in this start's
    // answer: the next start (say after one that failed) says it again
    // until the generation is verified.
    assert_eq!(started.overlay_dropped, update.overlay_dropped);
    let again = ensure_active(&store, &layout, now()).unwrap();
    assert_eq!(again.factory_update, None);
    assert!(again.unverified_update);
    assert_eq!(again.overlay_dropped, update.overlay_dropped);
    let lock = store.lock().unwrap();
    let mut meta = store.meta(g(4)).unwrap();
    meta.verify = Some(andromeda_harness::store::VerifyResult {
        ok: true,
        checks: Vec::new(),
    });
    store.update_meta(&lock, &meta).unwrap();
    drop(lock);
    assert_eq!(
        ensure_active(&store, &layout, now())
            .unwrap()
            .overlay_dropped,
        None
    );
}

/// #219 re-review: an I/O error while the new layer's view is built (a full
/// disk, here a `harness.d` it cannot write) fails the start and drops
/// nothing; the next start, once it can write, keeps the overlay. Starts
/// that fail again and again reuse the one generation the first wrote.
#[test]
fn an_io_error_on_the_new_layer_fails_the_start_and_keeps_the_overlay() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root writes regardless of mode bits");
        return;
    }
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let entry = put(
        &store,
        Domain::Andromeda,
        "policy/extra.toml",
        "schema = 1\n",
        0o644,
    );
    generation(&store, 2, vec![entry]);
    ensure_active(&store, &layout, now()).unwrap();
    fs::write(
        layout.factory_harness.join("harness.toml"),
        "schema = 1\n# v2\n",
    )
    .unwrap();
    fs::set_permissions(&layout.views, fs::Permissions::from_mode(0o555)).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            ensure_active(&store, &layout, now()),
            Err(ViewError::Io { .. })
        ));
    }
    fs::set_permissions(&layout.views, fs::Permissions::from_mode(0o755)).unwrap();
    let started = ensure_active(&store, &layout, now()).unwrap();
    let update = started.factory_update.expect("a factory update");
    assert_eq!(update.overlay_dropped, None);
    assert!(layout.link.join("policy/extra.toml").exists());
    // Exactly one new generation, the one the first failed start wrote.
    assert_eq!(update.generation, g(3));
    assert_eq!(store.list().unwrap(), [g(1), g(2), g(3)]);
    assert_eq!(store.pointers().unwrap().current, Some(g(3)));
}

/// The same for the store: an object that cannot be read for now (here a
/// link to itself) is not a missing one. While the update's generation is
/// written, and while its view is built from one an earlier start wrote,
/// the start fails and the overlay stays; an object that is not there drops
/// it.
#[test]
fn an_unreadable_object_fails_the_start_and_keeps_the_overlay() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root writes regardless of mode bits");
        return;
    }
    let (dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let entry = put(
        &store,
        Domain::Andromeda,
        "policy/extra.toml",
        "schema = 1\n",
        0o644,
    );
    generation(&store, 2, vec![entry.clone()]);
    ensure_active(&store, &layout, now()).unwrap();
    let EntryOp::Put { sha256, .. } = &entry.op else {
        unreachable!()
    };
    let (object, aside) = (store.objects().path(sha256), dir.0.join("aside"));
    let unreadable = || {
        fs::rename(&object, &aside).unwrap();
        std::os::unix::fs::symlink(&object, &object).unwrap();
        assert!(matches!(store.check(g(2)), Err(StoreError::Io { .. })));
        let started = ensure_active(&store, &layout, now());
        assert!(
            matches!(started, Err(ViewError::Store(StoreError::Io { .. }))),
            "{started:?}"
        );
        assert_eq!(store.pointers().unwrap().current, Some(g(2)));
        fs::remove_file(&object).unwrap();
        fs::rename(&aside, &object).unwrap();
    };
    let layer = layout.factory_harness.join("harness.toml");
    fs::write(&layer, "schema = 1\n# v2\n").unwrap();
    // The new generation is not written.
    unreadable();
    assert_eq!(store.list().unwrap(), [g(1), g(2)]);
    // It is written, but its view cannot be built.
    fs::set_permissions(&layout.views, fs::Permissions::from_mode(0o555)).unwrap();
    assert!(ensure_active(&store, &layout, now()).is_err());
    fs::set_permissions(&layout.views, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(store.list().unwrap(), [g(1), g(2), g(3)]);
    assert_eq!(store.pointers().unwrap().current, Some(g(2)));
    unreadable();
    let started = ensure_active(&store, &layout, now()).unwrap();
    let update = started.factory_update.expect("a factory update");
    assert_eq!((update.generation, update.overlay_dropped), (g(3), None));
    assert!(layout.link.join("policy/extra.toml").exists());

    fs::remove_file(&object).unwrap();
    fs::write(&layer, "schema = 1\n# v3\n").unwrap();
    let started = ensure_active(&store, &layout, now()).unwrap();
    let dropped = started.factory_update.unwrap().overlay_dropped;
    assert!(dropped.is_some_and(|r| r.contains("is missing")));
}

/// A store from before listings were kept has no listing of the old layer:
/// every overlay path the new layer has counts as a conflict.
#[test]
fn without_the_old_listing_every_overlaid_factory_path_is_a_conflict() {
    let (dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    generation(
        &store,
        2,
        vec![
            put(
                &store,
                Domain::Andromeda,
                "harness.toml",
                "schema = 1\n# mine\n",
                0o644,
            ),
            put(&store, Domain::Andromeda, "only-mine.txt", "x", 0o644),
        ],
    );
    fs::remove_dir_all(dir.0.join("home/generations/factory")).unwrap();
    fs::write(
        layout.factory_harness.join("policy/base.toml"),
        "schema = 1\n# new\n",
    )
    .unwrap();
    let update = ensure_active(&store, &layout, now())
        .unwrap()
        .factory_update
        .unwrap();
    assert_eq!(update.conflicts, ["andromeda:harness.toml"]);
}

/// Write generation `n` on top of `current` with `entries`, `tainted` as
/// given, and make it current.
fn generation_tainted(store: &GenerationStore, n: u64, mut entries: Vec<Entry>, tainted: bool) {
    generation(store, n, std::mem::take(&mut entries));
    let lock = store.lock().unwrap();
    let mut meta = store.meta(g(n)).unwrap();
    meta.tainted = tainted;
    store.update_meta(&lock, &meta).unwrap();
}

/// #219 review, blocker 1: the new image turns directory `ui/old` into a
/// file while the overlay whites out `ui/old/panel.toml`. The start goes
/// on (nothing to white out there), once.
#[test]
fn a_whiteout_below_a_path_that_became_a_file_does_not_stop_the_start() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    generation(&store, 2, vec![whiteout("ui/old/panel.toml")]);
    ensure_active(&store, &layout, now()).unwrap();
    let factory = &layout.factory_harness;
    fs::remove_dir_all(factory.join("ui/old")).unwrap();
    fs::write(factory.join("ui/old"), "now a file").unwrap();
    let started = ensure_active(&store, &layout, now()).unwrap();
    let update = started.factory_update.expect("a factory update");
    assert_eq!((update.generation, update.overlay_dropped), (g(3), None));
    assert_eq!(update.conflicts, ["andromeda:ui/old/panel.toml"]);
    assert_eq!(
        fs::read_to_string(layout.link.join("ui/old")).unwrap(),
        "now a file"
    );
    assert_eq!(ensure_active(&store, &layout, now()).unwrap().current, g(3));
    assert_eq!(store.list().unwrap().last(), Some(&g(3)));
}

/// #219 review, blocker 1: an overlay that cannot be carried over (here a
/// corrupt object) is dropped like one that fails the check, instead of
/// failing every start.
#[test]
fn an_overlay_that_cannot_be_built_is_dropped_once() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let entry = put(
        &store,
        Domain::Andromeda,
        "policy/extra.toml",
        "schema = 1\n",
        0o644,
    );
    generation(&store, 2, vec![entry.clone()]);
    ensure_active(&store, &layout, now()).unwrap();
    let EntryOp::Put { sha256, .. } = &entry.op else {
        unreachable!()
    };
    let object = store.objects().path(sha256);
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&object, "tampered").unwrap();
    fs::write(
        layout.factory_harness.join("harness.toml"),
        "schema = 1\n# v2\n",
    )
    .unwrap();
    let started = ensure_active(&store, &layout, now()).unwrap();
    let update = started.factory_update.expect("a factory update");
    assert!(
        update
            .overlay_dropped
            .as_deref()
            .is_some_and(|r| r.contains("corrupt")),
        "{update:?}"
    );
    // The overlay with the corrupt object cannot be written again: the
    // factory layer alone follows generation 2 directly.
    assert_eq!(started.current, g(3));
    assert_eq!(store.meta(g(3)).unwrap().parent, Some(g(2)));
    assert_eq!(ensure_active(&store, &layout, now()).unwrap().current, g(3));
    assert_eq!(store.list().unwrap().last(), Some(&g(3)));
}

/// #219 review, blocker 2: the overlay keeps its review flag across a
/// factory update (§4.9).
#[test]
fn a_factory_update_keeps_the_review_flag() {
    let (_dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    let entry = put(
        &store,
        Domain::Andromeda,
        "policy/extra.toml",
        "schema = 1\n",
        0o644,
    );
    generation_tainted(&store, 2, vec![entry], true);
    ensure_active(&store, &layout, now()).unwrap();
    fs::write(
        layout.factory_harness.join("harness.toml"),
        "schema = 1\n# v2\n",
    )
    .unwrap();
    let started = ensure_active(&store, &layout, now()).unwrap();
    assert_eq!(started.current, g(3));
    assert!(store.meta(g(3)).unwrap().tainted);
}

/// #219 review, minors 3 and 4: a whiteout of a whole directory conflicts
/// with an image change below it; a damaged listing of the old layer
/// counts as missing instead of stopping the start.
#[test]
fn directory_whiteouts_conflict_and_a_damaged_listing_is_ignored() {
    let (dir, layout, store) = home();
    ensure_active(&store, &layout, now()).unwrap();
    generation(&store, 2, vec![whiteout("ui/old")]);
    ensure_active(&store, &layout, now()).unwrap();
    fs::write(layout.factory_harness.join("ui/old/panel.toml"), "v2").unwrap();
    let update = ensure_active(&store, &layout, now())
        .unwrap()
        .factory_update
        .unwrap();
    assert_eq!(update.conflicts, ["andromeda:ui/old"]);
    assert!(!layout.link.join("ui/old").exists());
    // Damage every listing, then change the image again.
    for entry in fs::read_dir(dir.0.join("home/generations/factory")).unwrap() {
        let path = entry.unwrap().path();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, "not a listing").unwrap();
    }
    fs::write(layout.factory_harness.join("ui/old/panel.toml"), "v3").unwrap();
    let update = ensure_active(&store, &layout, now())
        .unwrap()
        .factory_update
        .unwrap();
    assert_eq!(update.conflicts, ["andromeda:ui/old"]);
}

/// #219 review, minor 5: a factory update without a verification result is
/// reported at every start until one is recorded, so a crash before
/// verifying cannot leave it unverified for good.
#[test]
fn an_unverified_factory_update_is_reported_until_verified() {
    let (_dir, layout, store) = home();
    assert!(
        !ensure_active(&store, &layout, now())
            .unwrap()
            .unverified_update
    );
    fs::write(
        layout.factory_harness.join("harness.toml"),
        "schema = 1\n# v2\n",
    )
    .unwrap();
    assert!(
        ensure_active(&store, &layout, now())
            .unwrap()
            .unverified_update
    );
    assert!(
        ensure_active(&store, &layout, now())
            .unwrap()
            .unverified_update
    );
    let lock = store.lock().unwrap();
    let mut meta = store.meta(g(2)).unwrap();
    meta.verify = Some(andromeda_harness::store::VerifyResult {
        ok: true,
        checks: Vec::new(),
    });
    store.update_meta(&lock, &meta).unwrap();
    drop(lock);
    assert!(
        !ensure_active(&store, &layout, now())
            .unwrap()
            .unverified_update
    );
}

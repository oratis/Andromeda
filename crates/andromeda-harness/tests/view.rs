//! What is in effect (T08-4): materialized views, the `harness` link, the
//! start-up path and `GET /v2/harness`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{ChangeId, GenerationId, HarnessKind, Ring};
use andromeda_harness::store::{
    Digest, Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source, StoreError,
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
    assert_eq!(ensure_active(&store, &layout, now()).unwrap(), g(1));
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
    let name = materialize(&store, &layout, g(2)).unwrap();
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
    assert_eq!(switch_to(&store, &layout, g(2)).unwrap(), "000002");
    generation(
        &store,
        3,
        vec![put(&store, Domain::Andromeda, "a.txt", "3", 0o644)],
    );
    assert_eq!(switch_to(&store, &layout, g(3)).unwrap(), "000003");
    assert_eq!(fs::read_to_string(layout.link.join("a.txt")).unwrap(), "3");
    let mut names: Vec<String> = fs::read_dir(&layout.views)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["000002", "000003", "pre-generations"]);
    // Rematerializing the live generation never writes over it.
    assert_eq!(switch_to(&store, &layout, g(3)).unwrap(), "000003.1");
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
    assert_eq!(ensure_active(&store, &layout, now()).unwrap(), g(1));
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
    assert_eq!(ensure_active(&store, &layout, now()).unwrap(), g(2));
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
        materialize(&store, &layout, g(2)),
        Err(ViewError::Store(StoreError::Corrupt { .. }))
    ));
    store.objects().put(b"content").unwrap();
    std::os::unix::fs::symlink("/etc", layout.factory_harness.join("escape")).unwrap();
    assert!(matches!(
        materialize(&store, &layout, g(2)),
        Err(ViewError::Invalid(_))
    ));
    let _ = Digest::of(b"");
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

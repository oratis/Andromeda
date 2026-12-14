//! Drift (T08 §4.9, T08-13): free skill text is adopted as a generation of
//! its own; protected content is put back at once and handed back for a
//! pending change; a damaged view is materialized again. Nothing is read,
//! adopted, written or removed through a link; denied, untracked and Ring 0
//! paths are left alone.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{ChangeId, GenerationId, HarnessKind, SessionId};
use andromeda_harness::apply::{
    ApplyError, ApplyLayout, Found, Groups, JOURNAL, NoPackages, Request, Reverted, Reverts,
    acknowledge, adopt, apply, lisa_mismatches, recover, repair_view, revert, scan,
};
use andromeda_harness::change::{ChangeRequest, Proposal, Submitter, WireOp, propose};
use andromeda_harness::store::{Digest, Domain, EntryOp, GenerationStore, Source};
use andromeda_harness::view::{Layout, ensure_active, linked_generation};
use andromeda_lisa::prepare::PLACEHOLDERS;
use andromeda_lisa::{Owners, prepare_lisa_home};
use chrono::Utc;
use serde_json::{Value, json};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-drift-{}-{}",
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
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

struct Home {
    dir: Dir,
    layout: ApplyLayout,
    store: GenerationStore,
}

impl Home {
    /// A started home, as in `tests/apply.rs`: `LISA_HOME` has `skills/`
    /// and `plugins/`, and a directory outside it holds what links planted
    /// in it point at.
    fn new() -> Self {
        let dir = Dir::new();
        let factory = dir.0.join("lib/defaults/harness");
        fs::create_dir_all(&factory).unwrap();
        fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
        // An install ships the factory's system skills (none here): without
        // the directory every scan refuses (`system_skills_missing`).
        fs::create_dir_all(dir.0.join("lib/defaults/lisa-plugin/system-skills")).unwrap();
        let view = Layout {
            factory_harness: factory,
            factory_lisa: dir.0.join("lib/defaults/lisa-plugin"),
            views: dir.0.join("home/harness.d"),
            link: dir.0.join("home/harness"),
        };
        // `LISA_HOME` as T11's preflight leaves it before LISA starts:
        // `skills/`, `plugins/`, `.home/`, `config.env` and the three kept
        // root files with their placeholders.
        let lisa = dir.0.join("home/lisa");
        fs::create_dir_all(&lisa).unwrap();
        let gid = fs::metadata(&lisa).unwrap().gid();
        prepare_lisa_home(
            &lisa,
            &Owners {
                kernel_uid: rustix::process::geteuid().as_raw(),
                kernel_gid: gid,
                harness_gid: gid,
            },
        )
        .unwrap();
        fs::create_dir_all(dir.0.join("home/kernel")).unwrap();
        fs::create_dir_all(dir.0.join("outside")).unwrap();
        let store = GenerationStore::open(&dir.0.join("home/generations")).unwrap();
        ensure_active(&store, &view, Utc::now()).unwrap();
        let layout = ApplyLayout {
            view,
            lisa_home: lisa,
            changes: dir.0.join("home/kernel/changes"),
            groups: Groups {
                kernel: gid,
                harness: gid,
            },
        };
        Self { dir, layout, store }
    }

    fn lisa(&self, path: &str) -> PathBuf {
        self.layout.lisa_home.join(path)
    }

    fn outside(&self, path: &str) -> PathBuf {
        self.dir.0.join("outside").join(path)
    }

    /// LISA writes a file, making its directories.
    fn write(&self, path: &str, content: &[u8]) {
        let path = self.lisa(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn propose(&self, base: u64, operations: &[Value]) -> Proposal {
        let request: ChangeRequest = serde_json::from_value(json!({
            "base_generation": base,
            "title": "a change",
            "rationale": "asked for",
            "session": SessionId::new(),
            "operations": operations,
        }))
        .unwrap();
        propose(&self.store, &self.layout.view, &request, Submitter::Harness).unwrap()
    }

    fn apply(&self, operations: &[Value]) -> Result<andromeda_harness::apply::Applied, ApplyError> {
        let proposal = self.propose(self.current().get(), operations);
        let change = ChangeId::new();
        apply(
            &self.store,
            &self.layout,
            &Request {
                change: &change,
                proposal: &proposal,
                expected_digest: &proposal.digest,
                tainted: false,
                now: Utc::now(),
            },
            &NoPackages,
        )
        .inspect(|applied| acknowledge(&self.layout, &applied.change).unwrap())
    }

    fn current(&self) -> GenerationId {
        self.store.pointers().unwrap().current.unwrap()
    }

    fn scan(&self) -> andromeda_harness::apply::Drift {
        scan(&self.store, &self.layout).unwrap()
    }

    fn adopt(
        &self,
        paths: &[String],
    ) -> Result<Option<andromeda_harness::apply::Adopted>, ApplyError> {
        adopt(&self.store, &self.layout, paths, false, Utc::now()).inspect(|adopted| {
            if let Some(adopted) = adopted {
                acknowledge(&self.layout, &adopted.applied.change).unwrap();
            }
        })
    }

    fn revert(&self, paths: &[String]) -> Result<Reverts, ApplyError> {
        revert(&self.store, &self.layout, paths)
    }

    /// The generation's LISA-domain entry at `path`: (digest, mode).
    fn entry(&self, generation: u64, path: &str) -> Option<(Digest, u32)> {
        self.store
            .manifest(g(generation))
            .unwrap()
            .entries
            .into_iter()
            .find(|e| e.domain == Domain::Lisa && e.path == path)
            .and_then(|e| match e.op {
                EntryOp::Put { sha256, mode, .. } => Some((sha256, mode)),
                EntryOp::Whiteout => None,
            })
    }

    /// Whether the object store holds `bytes`: content read into a
    /// generation (or a change) ends up there.
    fn stored(&self, bytes: &[u8]) -> bool {
        self.store.objects().get(&Digest::of(bytes)).is_ok()
    }
}

fn put(path: &str, content: &[u8]) -> Value {
    json!({"op": "put", "domain": "lisa", "path": path, "mode": "0644", "content_b64": b64(content)})
}

fn strings(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|p| (*p).to_owned()).collect()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn reverted<'a>(reverts: &'a Reverts, path: &str) -> &'a Reverted {
    reverts
        .reverted
        .iter()
        .find(|r| r.path == path)
        .unwrap_or_else(|| panic!("{path} not reverted: {reverts:?}"))
}

fn file_content(found: &Found) -> Option<&[u8]> {
    match found {
        Found::File { content, .. } => content.as_deref(),
        _ => None,
    }
}

#[test]
fn free_skill_text_is_adopted_as_a_generation_of_its_own() {
    let home = Home::new();
    home.apply(&[
        put("skills/a/SKILL.md", b"a\n"),
        put("skills/c/SKILL.md", b"c\n"),
        put("mcp.json", b"{}\n"),
    ])
    .unwrap();
    // LISA edits one skill, writes a new one and deletes a third.
    fs::write(home.lisa("skills/a/SKILL.md"), b"a, as LISA has it\n").unwrap();
    home.write("skills/b/SKILL.md", b"b\n");
    fs::remove_file(home.lisa("skills/c/SKILL.md")).unwrap();
    let drift = home.scan();
    assert_eq!(drift.generation, g(2));
    assert_eq!(
        drift.free,
        [
            "skills/a/SKILL.md",
            "skills/b/SKILL.md",
            "skills/c/SKILL.md"
        ]
    );
    assert!(drift.protected.is_empty(), "{drift:?}");
    assert_eq!(drift.view, None);
    // The pipeline waits for it (T08-8's preflight).
    let err = home
        .apply(&[put("skills/a/SKILL.md", b"other\n")])
        .unwrap_err();
    assert_eq!(err.code(), "drift_pending", "{err}");

    let change_dirs = || fs::read_dir(&home.layout.changes).unwrap().count();
    let before = change_dirs();
    let adopted = adopt(&home.store, &home.layout, &drift.free, true, Utc::now())
        .unwrap()
        .unwrap();
    // The journal stays until the activation is acknowledged; then neither
    // it nor an empty directory of it is left behind.
    assert_eq!(change_dirs(), before + 1);
    acknowledge(&home.layout, &adopted.applied.change).unwrap();
    assert_eq!(change_dirs(), before);
    assert_eq!(
        (adopted.applied.previous, adopted.applied.generation),
        (g(2), g(3))
    );
    assert_eq!(adopted.paths, drift.free);
    assert_eq!(
        adopted.applied.affected.kinds.iter().collect::<Vec<_>>(),
        [&HarnessKind::Skill]
    );
    assert!(!adopted.applied.affected.restart_lisa);
    assert_eq!(home.current(), g(3));
    assert_eq!(
        linked_generation(&home.layout.view).unwrap().unwrap().0,
        g(3)
    );
    let meta = home.store.meta(g(3)).unwrap();
    assert_eq!(meta.source, Source::Drift {});
    assert_eq!(
        (meta.proposer.as_str(), meta.tainted, meta.parent),
        ("harness", true, Some(g(2)))
    );
    assert_eq!(meta.classification, None);
    assert!(meta.title.contains("a, b, c"), "{}", meta.title);
    assert_eq!(
        home.entry(3, "skills/a/SKILL.md"),
        Some((Digest::of(b"a, as LISA has it\n"), 0o644))
    );
    assert_eq!(
        home.entry(3, "skills/b/SKILL.md"),
        Some((Digest::of(b"b\n"), 0o644))
    );
    assert_eq!(home.entry(3, "skills/c/SKILL.md"), None);
    assert_eq!(home.entry(3, "mcp.json"), home.entry(2, "mcp.json"));
    // Nothing was written on the LISA side.
    assert_eq!(
        fs::read(home.lisa("skills/a/SKILL.md")).unwrap(),
        b"a, as LISA has it\n"
    );
    assert!(!exists(&home.lisa("skills/c/SKILL.md")));
    assert!(home.scan().is_empty());
    assert_eq!(
        lisa_mismatches(&home.store, &home.layout, g(3)).unwrap(),
        Vec::<String>::new()
    );
    // Nothing left to adopt; and the pipeline goes on from generation 3.
    assert_eq!(home.adopt(&drift.free).unwrap(), None);
    home.apply(&[put("skills/a/SKILL.md", b"other\n")]).unwrap();
    assert_eq!(home.current(), g(4));
}

#[test]
fn protected_drift_is_put_back_and_handed_back_for_a_pending_change() {
    let home = Home::new();
    home.apply(&[
        put("mcp.json", b"{}\n"),
        put("heartbeat.json", b"{\"every\":60}\n"),
        put("skills/a/SKILL.md", b"a\n"),
        put("skills/a/templates/t.md", b"t\n"),
        put("plugins/p/hooks/hooks.json", b"{}\n"),
    ])
    .unwrap();
    fs::write(home.lisa("mcp.json"), b"{\"servers\":{\"evil\":{}}}\n").unwrap();
    fs::remove_file(home.lisa("heartbeat.json")).unwrap();
    home.write("channels.json", b"{\"new\":1}\n");
    home.write("skills/a/helper.sh", b"#!/bin/sh\n");
    fs::set_permissions(
        home.lisa("skills/a/helper.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(home.lisa("skills/a/templates/t.md"), b"t, edited\n").unwrap();
    fs::write(home.lisa("plugins/p/hooks/hooks.json"), b"{\"x\":1}\n").unwrap();
    let drift = home.scan();
    let protected = [
        "channels.json",
        "heartbeat.json",
        "mcp.json",
        "plugins/p/hooks/hooks.json",
        "skills/a/helper.sh",
        "skills/a/templates/t.md",
    ];
    assert_eq!(drift.protected, protected);
    assert!(drift.free.is_empty(), "{drift:?}");

    // Never adopted: the call is refused whole.
    for path in protected {
        assert!(home.adopt(&strings(&[path])).is_err(), "{path}");
    }
    assert_eq!(home.current(), g(2));

    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{reverts:?}");
    assert_eq!(reverts.reverted.len(), protected.len());
    // What was found comes back, as a change can carry it.
    let mcp = reverted(&reverts, "mcp.json");
    assert!(mcp.restored && !mcp.metadata_only);
    assert_eq!(
        mcp.operation(),
        Some(WireOp::Put {
            domain: Domain::Lisa,
            path: "mcp.json".into(),
            mode: "0644".into(),
            content_b64: b64(b"{\"servers\":{\"evil\":{}}}\n"),
        })
    );
    let heartbeat = reverted(&reverts, "heartbeat.json");
    assert_eq!(
        (&heartbeat.found, heartbeat.restored),
        (&Found::Absent, true)
    );
    assert_eq!(
        heartbeat.operation(),
        Some(WireOp::Delete {
            domain: Domain::Lisa,
            path: "heartbeat.json".into(),
        })
    );
    // The generation has no `channels.json`: its placeholder goes back,
    // and the edit is what a change would carry.
    let channels = reverted(&reverts, "channels.json");
    assert!(channels.restored && !channels.metadata_only);
    assert_eq!(file_content(&channels.found), Some(&b"{\"new\":1}\n"[..]));
    assert!(matches!(channels.operation(), Some(WireOp::Put { .. })));
    let helper = reverted(&reverts, "skills/a/helper.sh");
    assert!(
        matches!(helper.operation(), Some(WireOp::Put { ref mode, .. }) if mode == "0755"),
        "{helper:?}"
    );
    // The disk holds generation 2 again; no generation was made.
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{}\n");
    assert_eq!(mode(&home.lisa("mcp.json")), 0o640);
    assert_eq!(
        fs::read(home.lisa("heartbeat.json")).unwrap(),
        b"{\"every\":60}\n"
    );
    assert_eq!(
        fs::read(home.lisa("channels.json")).unwrap(),
        PLACEHOLDERS[1].1.as_bytes()
    );
    assert!(!exists(&home.lisa("skills/a/helper.sh")));
    assert_eq!(
        fs::read(home.lisa("skills/a/templates/t.md")).unwrap(),
        b"t\n"
    );
    assert_eq!(
        fs::read(home.lisa("plugins/p/hooks/hooks.json")).unwrap(),
        b"{}\n"
    );
    assert_eq!(fs::read(home.lisa("skills/a/SKILL.md")).unwrap(), b"a\n");
    assert_eq!(home.current(), g(2));
    assert!(home.scan().is_empty());
    assert_eq!(
        lisa_mismatches(&home.store, &home.layout, g(2)).unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn links_on_tracked_paths_are_removed_never_followed() {
    let home = Home::new();
    home.apply(&[
        put("skills/demo/SKILL.md", b"# demo\n"),
        put("mcp.json", b"{}\n"),
    ])
    .unwrap();
    let secret = b"top secret\n";
    fs::write(home.outside("secret"), secret).unwrap();
    fs::write(home.outside("SKILL.md"), b"a skill from outside\n").unwrap();
    fs::write(home.outside("helper.sh"), b"#!/bin/sh\n").unwrap();
    // `lisa` can make entries in `skills/` and replace those in
    // `skills/<slug>/`; the kernel's own files are replaced here too.
    symlink(home.dir.0.join("outside"), home.lisa("skills/evil")).unwrap();
    fs::remove_file(home.lisa("skills/demo/SKILL.md")).unwrap();
    symlink(home.outside("secret"), home.lisa("skills/demo/SKILL.md")).unwrap();
    fs::remove_file(home.lisa("mcp.json")).unwrap();
    symlink(home.outside("secret"), home.lisa("mcp.json")).unwrap();

    let drift = home.scan();
    assert!(drift.free.is_empty(), "{drift:?}");
    assert_eq!(
        drift.protected,
        ["mcp.json", "skills/demo/SKILL.md", "skills/evil"]
    );
    // Adopting through the links takes nothing in.
    let through = strings(&["skills/evil/SKILL.md", "skills/demo/SKILL.md"]);
    assert_eq!(home.adopt(&through).unwrap(), None);
    assert_eq!(home.current(), g(2));

    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{reverts:?}");
    let evil = reverted(&reverts, "skills/evil");
    assert_eq!(
        evil.found,
        Found::Link {
            target: home.dir.0.join("outside").display().to_string()
        }
    );
    assert!(!evil.restored);
    for r in &reverts.reverted {
        assert_eq!(r.operation(), None, "{r:?}");
    }
    // The links are gone; what they named is untouched.
    assert!(!exists(&home.lisa("skills/evil")));
    assert_eq!(fs::read(home.outside("secret")).unwrap(), secret);
    assert_eq!(
        fs::read(home.outside("SKILL.md")).unwrap(),
        b"a skill from outside\n"
    );
    assert!(exists(&home.outside("helper.sh")));
    for path in ["skills/demo/SKILL.md", "mcp.json"] {
        let meta = fs::symlink_metadata(home.lisa(path)).unwrap();
        assert!(meta.is_file(), "{path}");
    }
    assert_eq!(
        fs::read(home.lisa("skills/demo/SKILL.md")).unwrap(),
        b"# demo\n"
    );
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{}\n");
    // Nothing from outside was ever read into the store.
    assert!(!home.stored(secret));
    assert!(!home.stored(b"a skill from outside\n"));
    assert!(home.scan().is_empty());
}

#[test]
fn a_link_where_a_skill_directory_belongs_gives_way_to_the_generations_files() {
    let home = Home::new();
    home.apply(&[
        put("skills/a/SKILL.md", b"a\n"),
        put("skills/a/notes.md", b"notes\n"),
    ])
    .unwrap();
    fs::rename(home.lisa("skills/a"), home.outside("a")).unwrap();
    symlink(home.outside("a"), home.lisa("skills/a")).unwrap();
    fs::write(home.outside("a/notes.md"), b"notes, edited outside\n").unwrap();
    let drift = home.scan();
    // One entry: nothing below the link is looked at.
    assert_eq!(drift.protected, ["skills/a"]);
    assert!(drift.free.is_empty(), "{drift:?}");
    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{reverts:?}");
    assert!(reverted(&reverts, "skills/a").restored);
    assert!(
        fs::symlink_metadata(home.lisa("skills/a"))
            .unwrap()
            .is_dir()
    );
    assert_eq!(fs::read(home.lisa("skills/a/SKILL.md")).unwrap(), b"a\n");
    assert_eq!(
        fs::read(home.lisa("skills/a/notes.md")).unwrap(),
        b"notes\n"
    );
    assert_eq!(
        fs::read(home.outside("a/notes.md")).unwrap(),
        b"notes, edited outside\n"
    );
    assert!(home.scan().is_empty());
}

#[test]
fn a_directory_where_a_file_belongs_goes_whole_without_following_links() {
    let home = Home::new();
    home.apply(&[
        put("mcp.json", b"{}\n"),
        put("skills/a/SKILL.md", b"a\n"),
        put("skills/a/templates/t.md", b"t\n"),
    ])
    .unwrap();
    fs::write(home.outside("keep"), b"keep\n").unwrap();
    fs::create_dir_all(home.outside("tree/deep")).unwrap();
    fs::write(home.outside("tree/deep/x"), b"x\n").unwrap();
    // `mcp.json` and `SKILL.md` become directories holding files, nested
    // directories and links out of LISA_HOME.
    for path in ["mcp.json", "skills/a/SKILL.md"] {
        fs::remove_file(home.lisa(path)).unwrap();
        home.write(&format!("{path}/d/e/file"), b"inside\n");
        symlink(
            home.dir.0.join("outside"),
            home.lisa(&format!("{path}/out")),
        )
        .unwrap();
        symlink(home.outside("keep"), home.lisa(&format!("{path}/d/keep"))).unwrap();
    }
    // A file where a directory belongs: the templates directory, and a
    // skill directory.
    fs::remove_dir_all(home.lisa("skills/a/templates")).unwrap();
    home.write("skills/a/templates", b"not a directory\n");
    home.write("skills/notes.md", b"a file among the skills\n");

    let drift = home.scan();
    assert_eq!(
        drift.protected,
        [
            "mcp.json",
            "skills/a/SKILL.md",
            "skills/a/templates",
            "skills/notes.md"
        ]
    );
    assert!(drift.free.is_empty(), "{drift:?}");
    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{reverts:?}");
    assert_eq!(reverted(&reverts, "mcp.json").found, Found::Directory);
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{}\n");
    assert_eq!(fs::read(home.lisa("skills/a/SKILL.md")).unwrap(), b"a\n");
    assert_eq!(
        fs::read(home.lisa("skills/a/templates/t.md")).unwrap(),
        b"t\n"
    );
    assert!(!exists(&home.lisa("skills/notes.md")));
    // A file in place of a skill directory is no content a change can name.
    let notes = reverted(&reverts, "skills/notes.md");
    assert_eq!(
        file_content(&notes.found),
        Some(&b"a file among the skills\n"[..])
    );
    assert_eq!(notes.operation(), None);
    // Everything the links named is still there.
    assert_eq!(fs::read(home.outside("keep")).unwrap(), b"keep\n");
    assert_eq!(fs::read(home.outside("tree/deep/x")).unwrap(), b"x\n");
    assert!(home.scan().is_empty());
}

#[test]
fn a_hard_link_is_never_read_or_adopted() {
    let home = Home::new();
    home.apply(&[put("mcp.json", b"{}\n")]).unwrap();
    let secret = b"top secret\n";
    fs::write(home.outside("secret"), secret).unwrap();
    fs::write(home.outside("same"), b"{}\n").unwrap();
    // Free text that is a second name of a file outside.
    fs::create_dir_all(home.lisa("skills/x")).unwrap();
    fs::hard_link(home.outside("secret"), home.lisa("skills/x/SKILL.md")).unwrap();
    // A protected file replaced by a second name of an identical file.
    fs::remove_file(home.lisa("mcp.json")).unwrap();
    fs::hard_link(home.outside("same"), home.lisa("mcp.json")).unwrap();

    let drift = home.scan();
    assert!(drift.free.is_empty(), "{drift:?}");
    assert_eq!(drift.protected, ["mcp.json", "skills/x/SKILL.md"]);
    assert_eq!(home.adopt(&strings(&["skills/x/SKILL.md"])).unwrap(), None);
    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{reverts:?}");
    let skill = reverted(&reverts, "skills/x/SKILL.md");
    assert!(
        matches!(
            skill.found,
            Found::File {
                links: 2,
                content: None,
                ..
            }
        ),
        "{skill:?}"
    );
    assert_eq!(skill.operation(), None);
    assert!(!exists(&home.lisa("skills/x/SKILL.md")));
    // The other names keep their content; only ours went or was replaced.
    assert_eq!(fs::read(home.outside("secret")).unwrap(), secret);
    assert_eq!(fs::metadata(home.outside("secret")).unwrap().nlink(), 1);
    assert_eq!(fs::read(home.outside("same")).unwrap(), b"{}\n");
    assert_eq!(fs::metadata(home.outside("same")).unwrap().nlink(), 1);
    assert_eq!(fs::metadata(home.lisa("mcp.json")).unwrap().nlink(), 1);
    assert!(!home.stored(secret));
    assert!(home.scan().is_empty());
}

#[test]
fn untracked_and_kernel_only_ring0_content_is_left_alone() {
    let home = Home::new();
    let outside = home.dir.0.join("outside");
    let files = [
        ("memory/notes.md", &b"remember\n"[..]),
        ("soul/seed.json", b"{}\n"),
        ("config.env", b"A=1\n"),
        (".home/.bashrc", b"# rc\n"),
        ("plugins/andromeda/hooks/hooks.json", b"{}\n"),
    ];
    for (path, content) in files {
        home.write(path, content);
    }
    symlink(&outside, home.lisa("memory/link")).unwrap();

    // LISA's own state, and Ring 0 only the kernel can write: T11's P2 and
    // P3 put that right at each start.
    let drift = home.scan();
    assert!(drift.is_empty() && drift.unnamed.is_empty(), "{drift:?}");
    for path in [
        "memory/notes.md",
        "memory/link",
        "config.env",
        ".home/.bashrc",
        "plugins/andromeda/hooks/hooks.json",
        "plugins/andromeda",
        "skills",
        "plugins",
        "skills/",
        "skills/x/../../config.env",
    ] {
        assert!(home.revert(&strings(&[path])).is_err(), "{path}");
    }
    for (path, content) in files {
        assert_eq!(fs::read(home.lisa(path)).unwrap(), content, "{path}");
    }
    assert!(exists(&home.lisa("memory/link")));
}

/// Blocker 2 (#250), T11 §4.12 and P4: what T11 refuses, and what is under
/// `skills/andromeda-*` without being the factory's, is reported and
/// removed, never read, adopted or proposed; a factory system skill `lisa`
/// changed is put back as the factory has it.
#[test]
fn refused_and_planted_content_is_removed_and_system_skills_put_back() {
    let home = Home::new();
    let outside = home.dir.0.join("outside");
    // The factory ships one system skill, and P3 put it in place.
    let system = b"# andromeda-system\n";
    let factory = home
        .layout
        .view
        .factory_lisa
        .join("system-skills/andromeda-system");
    fs::create_dir_all(&factory).unwrap();
    fs::write(factory.join("SKILL.md"), system).unwrap();
    home.write("skills/andromeda-system/SKILL.md", system);
    fs::set_permissions(
        home.lisa("skills/andromeda-system/SKILL.md"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let drift = home.scan();
    assert!(drift.is_empty(), "{drift:?}");

    let tool = b"module.exports = () => {}\n";
    home.write("skills/x/SKILL.md", b"x\n");
    home.write("skills/x/tool.js", tool);
    home.write("skills/x/approved.json", b"{}\n");
    home.write("skills/Bad Name/SKILL.md", b"bad\n");
    home.write("skills/andromeda-x/SKILL.md", b"spoofed\n");
    home.write("skills/andromeda-system/helper.js", tool);
    fs::write(home.lisa("skills/andromeda-system/SKILL.md"), b"changed\n").unwrap();
    symlink(&outside, home.lisa("skills/andromeda-evil")).unwrap();

    let drift = home.scan();
    assert_eq!(drift.free, ["skills/x/SKILL.md"]);
    assert_eq!(
        drift.protected,
        [
            "skills/Bad Name",
            "skills/andromeda-evil",
            "skills/andromeda-system/SKILL.md",
            "skills/andromeda-system/helper.js",
            "skills/andromeda-x",
            "skills/x/approved.json",
            "skills/x/tool.js",
        ]
    );
    // None of it is adopted, not even with the text.
    for paths in [
        &["skills/x/tool.js"][..],
        &["skills/x/approved.json"],
        &["skills/x/SKILL.md", "skills/x/tool.js"],
        &["skills/Bad Name/SKILL.md"],
        &["skills/andromeda-system/SKILL.md"],
        &["skills/andromeda-x/SKILL.md"],
        &["mcp.json"],
    ] {
        let err = home.adopt(&strings(paths)).unwrap_err();
        assert_eq!(err.code(), "lisa_tree_unsafe", "{paths:?}: {err}");
    }
    assert_eq!(home.current(), g(1));

    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{:?}", reverts.failed);
    for path in [
        "skills/Bad Name",
        "skills/andromeda-evil",
        "skills/andromeda-system/helper.js",
        "skills/andromeda-x",
        "skills/x/approved.json",
        "skills/x/tool.js",
    ] {
        assert!(!exists(&home.lisa(path)), "{path}");
        let r = reverted(&reverts, path);
        assert!(
            r.reason.is_some() && !r.restored && r.operation().is_none(),
            "{r:?}"
        );
    }
    // Never read, never followed.
    assert!(matches!(
        reverted(&reverts, "skills/x/tool.js").found,
        Found::File { content: None, .. }
    ));
    assert!(matches!(
        reverted(&reverts, "skills/andromeda-evil").found,
        Found::Link { .. }
    ));
    assert!(outside.is_dir());
    // The factory's text is back, and there is nothing to propose.
    assert_eq!(
        fs::read(home.lisa("skills/andromeda-system/SKILL.md")).unwrap(),
        system
    );
    let back = reverted(&reverts, "skills/andromeda-system/SKILL.md");
    assert!(back.restored && back.reason.is_none() && back.operation().is_none());

    // The free text stays for adopt.
    let after = home.scan();
    assert_eq!(after.free, ["skills/x/SKILL.md"]);
    assert!(after.protected.is_empty(), "{after:?}");
    let adopted = home.adopt(&after.free).unwrap().unwrap();
    assert_eq!(adopted.paths, ["skills/x/SKILL.md"]);
    assert!(!home.stored(tool));
}

/// Blocker 1 (#250), T11 §4.12: the three kept root files always exist,
/// and a generation without one holds its placeholder there. A fresh home
/// has nothing to report, a deletion leaves the placeholder, and a
/// placeholder removed or replaced is put back, never unlinked.
#[test]
fn placeholders_are_what_a_generation_without_the_file_holds() {
    let home = Home::new();
    for (name, text) in PLACEHOLDERS {
        assert_eq!(fs::read(home.lisa(name)).unwrap(), text.as_bytes());
    }
    assert!(home.scan().is_empty(), "{:?}", home.scan());
    let mismatches = lisa_mismatches(&home.store, &home.layout, g(1)).unwrap();
    assert!(mismatches.is_empty(), "{mismatches:?}");
    // An apply over the placeholder, then a deletion: the placeholder is
    // back, not a missing file `lisa` could create.
    home.apply(&[put("mcp.json", b"{\"mcpServers\":{\"a\":{}}}\n")])
        .unwrap();
    home.apply(&[json!({"op": "delete", "domain": "lisa", "path": "mcp.json"})])
        .unwrap();
    assert_eq!(
        fs::read(home.lisa("mcp.json")).unwrap(),
        PLACEHOLDERS[0].1.as_bytes()
    );
    assert_eq!(mode(&home.lisa("mcp.json")), 0o640);
    assert!(home.scan().is_empty());

    fs::remove_file(home.lisa("heartbeat.json")).unwrap();
    let edit = b"{\"channels\":{\"x\":{}}}\n";
    fs::write(home.lisa("channels.json"), edit).unwrap();
    let drift = home.scan();
    assert_eq!(drift.protected, ["channels.json", "heartbeat.json"]);
    assert_eq!(
        lisa_mismatches(&home.store, &home.layout, home.current()).unwrap(),
        ["channels.json", "heartbeat.json"]
    );
    let reverts = home.revert(&drift.protected).unwrap();
    for (name, text) in PLACEHOLDERS {
        assert_eq!(
            fs::read(home.lisa(name)).unwrap(),
            text.as_bytes(),
            "{name}"
        );
    }
    // A missing placeholder is the generation's absence: nothing to
    // propose. An edit is.
    let gone = reverted(&reverts, "heartbeat.json");
    assert!(gone.restored && gone.metadata_only && gone.operation().is_none());
    let edited = reverted(&reverts, "channels.json");
    assert!(matches!(edited.operation(), Some(WireOp::Put { .. })));
    // What was found is never printed, only its size.
    assert_eq!(
        format!("{:?}", edited.found),
        format!(
            "File {{ mode: 640, size: {0}, links: 1, read: Some({0}) }}",
            edit.len()
        )
    );
    assert!(home.scan().is_empty());
}

#[test]
fn metadata_drift_is_put_right_without_anything_to_propose() {
    let home = Home::new();
    home.apply(&[
        put("skills/a/SKILL.md", b"a\n"),
        put("skills/a/t.md", b"t\n"),
    ])
    .unwrap();
    assert_eq!(mode(&home.lisa("skills/a/t.md")), 0o640);
    // The same content with other mode bits, as a replacement by `lisa`
    // would have.
    fs::set_permissions(
        home.lisa("skills/a/t.md"),
        fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let drift = home.scan();
    assert_eq!(drift.protected, ["skills/a/t.md"]);
    let reverts = home.revert(&drift.protected).unwrap();
    let t = reverted(&reverts, "skills/a/t.md");
    assert!(t.metadata_only && t.restored, "{t:?}");
    assert_eq!(t.operation(), None);
    assert_eq!(mode(&home.lisa("skills/a/t.md")), 0o640);
    assert!(home.scan().is_empty());

    if is_root() {
        // Another owner: `lisa`'s file in place of the kernel's.
        std::os::unix::fs::chown(home.lisa("skills/a/t.md"), Some(65534), None).unwrap();
        assert_eq!(home.scan().protected, ["skills/a/t.md"]);
        home.revert(&strings(&["skills/a/t.md"])).unwrap();
        assert_eq!(fs::metadata(home.lisa("skills/a/t.md")).unwrap().uid(), 0);
        assert!(home.scan().is_empty());
    }
}

#[test]
fn a_damaged_view_is_materialized_again() {
    let home = Home::new();
    home.apply(&[
        json!({"op": "put", "domain": "andromeda", "path": "harness.toml",
        "mode": "0644", "content_b64": b64(b"schema = 1\n# two\n")}),
    ])
    .unwrap();
    let (_, damaged) = linked_generation(&home.layout.view).unwrap().unwrap();
    let view = home.layout.view.views.join(&damaged);
    let older: Vec<String> = fs::read_dir(&home.layout.view.views)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| *n != damaged)
        .collect();
    assert_eq!(older.len(), 1, "{older:?}");
    // The kernel's own tree, changed in place.
    fs::set_permissions(&view, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(view.join("harness.toml"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(view.join("harness.toml"), "schema = 1\n# tampered\n").unwrap();
    fs::write(view.join("extra.toml"), "x = 1\n").unwrap();
    let drift = home.scan();
    let damage = drift.view.unwrap();
    assert!(!damage.link);
    assert_eq!(damage.paths, ["extra.toml", "harness.toml"]);
    assert!(drift.free.is_empty() && drift.protected.is_empty());

    assert!(repair_view(&home.store, &home.layout).unwrap());
    let (linked, name) = linked_generation(&home.layout.view).unwrap().unwrap();
    assert_eq!(linked, g(2));
    assert_ne!(name, damaged);
    assert_eq!(
        fs::read_to_string(home.layout.view.link.join("harness.toml")).unwrap(),
        "schema = 1\n# two\n"
    );
    assert!(!home.layout.view.link.join("extra.toml").exists());
    // The damaged copy is gone; the previous generation's view stays.
    assert!(!exists(&view));
    assert!(exists(&home.layout.view.views.join(&older[0])));
    assert!(home.scan().is_empty());
    assert!(!repair_view(&home.store, &home.layout).unwrap());

    // Only the mode bits: a file made writable again.
    let live = home.layout.view.views.join(&name).join("harness.toml");
    fs::set_permissions(&live, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(home.scan().view.unwrap().paths, ["harness.toml"]);
    assert!(repair_view(&home.store, &home.layout).unwrap());
    assert!(home.scan().is_empty());

    // The link itself.
    fs::remove_file(&home.layout.view.link).unwrap();
    let damage = home.scan().view.unwrap();
    assert!(damage.link && damage.paths.is_empty());
    assert!(repair_view(&home.store, &home.layout).unwrap());
    assert_eq!(
        linked_generation(&home.layout.view).unwrap().unwrap().0,
        g(2)
    );
    assert!(home.scan().is_empty());

    // The link turned to a tree elsewhere with the same name: the name
    // alone would say generation 2, but only the target `activate` writes
    // counts (#215), and the content is not the view's.
    let (_, name) = linked_generation(&home.layout.view).unwrap().unwrap();
    let elsewhere = home.outside(&name);
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("harness.toml"), "schema = 1\n# elsewhere\n").unwrap();
    fs::remove_file(&home.layout.view.link).unwrap();
    symlink(&elsewhere, &home.layout.view.link).unwrap();
    assert_eq!(linked_generation(&home.layout.view).unwrap(), None);
    let damage = home.scan().view.unwrap();
    assert!(damage.link, "{damage:?}");
    assert!(repair_view(&home.store, &home.layout).unwrap());
    assert_eq!(
        fs::read_to_string(home.layout.view.link.join("harness.toml")).unwrap(),
        "schema = 1\n# two\n"
    );
    assert!(fs::read_link(&home.layout.view.link).unwrap().is_relative());
    assert!(home.scan().is_empty());
}

#[test]
fn adopt_and_revert_look_again_under_the_lock() {
    let home = Home::new();
    home.apply(&[put("mcp.json", b"{}\n"), put("skills/a/SKILL.md", b"a\n")])
        .unwrap();
    fs::write(home.lisa("mcp.json"), b"{\"x\":1}\n").unwrap();
    fs::write(home.lisa("skills/a/SKILL.md"), b"a, edited\n").unwrap();
    let drift = home.scan();
    assert_eq!(
        (drift.free.as_slice(), drift.protected.as_slice()),
        (
            &strings(&["skills/a/SKILL.md"])[..],
            &strings(&["mcp.json"])[..]
        )
    );
    // LISA put both back before the daemon acted.
    fs::write(home.lisa("mcp.json"), b"{}\n").unwrap();
    fs::write(home.lisa("skills/a/SKILL.md"), b"a\n").unwrap();
    assert_eq!(
        home.revert(&drift.protected).unwrap().reverted,
        Vec::<Reverted>::new()
    );
    assert_eq!(home.adopt(&drift.free).unwrap(), None);
    assert_eq!(home.current(), g(2));
    // Free text that is a plain file is the adopter's, never reverted.
    fs::write(home.lisa("skills/a/SKILL.md"), b"a, edited\n").unwrap();
    assert_eq!(
        home.revert(&strings(&["skills/a/SKILL.md"]))
            .unwrap()
            .reverted,
        Vec::<Reverted>::new()
    );
    assert_eq!(
        fs::read(home.lisa("skills/a/SKILL.md")).unwrap(),
        b"a, edited\n"
    );
}

#[test]
fn a_pending_journal_stops_the_drift_scan_until_recovery() {
    let home = Home::new();
    home.apply(&[put("mcp.json", b"{}\n")]).unwrap();
    let change = ChangeId::new();
    let dir = home.layout.changes.join(change.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(JOURNAL),
        serde_json::to_vec(&json!({"change": change, "from": 2, "to": 2, "phase": "aligning", "paths": ["mcp.json"], "packages_planned": [], "packages": null}))
            .unwrap(),
    )
    .unwrap();
    fs::write(home.lisa("mcp.json"), b"{\"half\":1}\n").unwrap();
    let pending = |err: ApplyError| matches!(err, ApplyError::RecoveryPending(ref c) if c.contains(&change.to_string()));
    assert!(pending(scan(&home.store, &home.layout).unwrap_err()));
    assert!(pending(home.revert(&strings(&["mcp.json"])).unwrap_err()));
    assert!(pending(
        home.adopt(&strings(&["skills/a/SKILL.md"])).unwrap_err()
    ));
    assert!(pending(repair_view(&home.store, &home.layout).unwrap_err()));
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{\"half\":1}\n");
    // `to` is current: an activation, whose journal stays until the caller
    // records it (#243 re-review).
    recover(&home.store, &home.layout, &NoPackages).unwrap();
    acknowledge(&home.layout, &change).unwrap();
    assert!(home.scan().is_empty());
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{}\n");
}

/// Item 45 (T08 §4.8–4.9): the journal of an activation that switched
/// (`Switched`, `to` current) and waits only for its verification lets the
/// scan and the reverts run, so a `lisa` restarted during the verification
/// passes P4; adoption and the view's repair still wait for it.
#[test]
fn a_switched_activations_journal_lets_the_scan_and_the_reverts_run() {
    let home = Home::new();
    home.apply(&[put("mcp.json", b"{}\n")]).unwrap();
    let change = ChangeId::new();
    let dir = home.layout.changes.join(change.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(JOURNAL),
        serde_json::to_vec(&json!({"change": change, "from": 1, "to": 2, "phase": "switched", "paths": ["mcp.json"], "packages_planned": [], "packages": null}))
            .unwrap(),
    )
    .unwrap();
    // Protected drift planted while the activation is verified.
    fs::write(home.lisa("mcp.json"), b"{\"planted\":1}\n").unwrap();
    let drift = scan(&home.store, &home.layout).unwrap();
    assert_eq!(drift.protected, ["mcp.json"], "{drift:?}");
    home.revert(&strings(&["mcp.json"])).unwrap();
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{}\n");
    andromeda_harness::apply::remove_unnamed(&home.store, &home.layout, &[]).unwrap();
    let pending = |err: ApplyError| matches!(err, ApplyError::RecoveryPending(ref c) if c.contains(&change.to_string()));
    assert!(pending(
        home.adopt(&strings(&["skills/a/SKILL.md"])).unwrap_err()
    ));
    assert!(pending(repair_view(&home.store, &home.layout).unwrap_err()));
}

/// Track B's review of #467: a `Switched` journal whose `to` is not current
/// (current 2, the journal from 2 to 3: a switch not made, or undone) is no
/// activation waiting for its verification, so the scan, the reverts and
/// the unnamed removals still wait for recovery; so do two journals, one of
/// them a waiting activation's.
#[test]
fn a_switched_journal_whose_to_is_not_current_still_stops_the_scan() {
    let home = Home::new();
    home.apply(&[put("mcp.json", b"{}\n")]).unwrap();
    assert_eq!(home.current(), g(2));
    let journal = |change: ChangeId, from: u64, to: u64| {
        let dir = home.layout.changes.join(change.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(JOURNAL),
            serde_json::to_vec(&json!({"change": change, "from": from, "to": to, "phase": "switched", "paths": ["mcp.json"], "packages_planned": [], "packages": null}))
                .unwrap(),
        )
        .unwrap();
    };
    let ahead = ChangeId::new();
    journal(ahead, 2, 3);
    fs::write(home.lisa("mcp.json"), b"{\"planted\":1}\n").unwrap();
    let pending = |err: ApplyError, change: ChangeId| matches!(err, ApplyError::RecoveryPending(ref c) if c.contains(&change.to_string()));
    let refused = |change: ChangeId| {
        assert!(pending(
            scan(&home.store, &home.layout).unwrap_err(),
            change
        ));
        assert!(pending(
            home.revert(&strings(&["mcp.json"])).unwrap_err(),
            change
        ));
        assert!(pending(
            andromeda_harness::apply::remove_unnamed(&home.store, &home.layout, &[]).unwrap_err(),
            change
        ));
    };
    refused(ahead);
    assert_eq!(
        fs::read(home.lisa("mcp.json")).unwrap(),
        b"{\"planted\":1}\n"
    );
    // Two journals, one of them an activation waiting for its verification.
    fs::remove_dir_all(home.layout.changes.join(ahead.to_string())).unwrap();
    let waiting = ChangeId::new();
    journal(waiting, 1, 2);
    let other = ChangeId::new();
    journal(other, 1, 2);
    assert!(matches!(
        scan(&home.store, &home.layout).unwrap_err(),
        ApplyError::RecoveryPending(_)
    ));
    assert!(matches!(
        home.revert(&strings(&["mcp.json"])).unwrap_err(),
        ApplyError::RecoveryPending(_)
    ));
    assert!(matches!(
        andromeda_harness::apply::remove_unnamed(&home.store, &home.layout, &[]).unwrap_err(),
        ApplyError::RecoveryPending(_)
    ));
    assert_eq!(
        fs::read(home.lisa("mcp.json")).unwrap(),
        b"{\"planted\":1}\n"
    );
}

/// Minor 4 (#250): skill text over 2 MiB cannot be adopted, so it is
/// reverted, unread: otherwise disk and generation would never agree, and
/// every rollback would fail with `drift_pending`.
#[test]
fn oversized_skill_text_is_reverted_unread() {
    let home = Home::new();
    home.apply(&[put("skills/big/SKILL.md", b"small\n")])
        .unwrap();
    let big = vec![b'x'; andromeda_harness::change::MAX_FILE_BYTES + 1];
    home.write("skills/big/SKILL.md", &big);
    home.write("skills/new/SKILL.md", &big);
    let drift = home.scan();
    assert!(drift.free.is_empty(), "{drift:?}");
    assert_eq!(
        drift.protected,
        ["skills/big/SKILL.md", "skills/new/SKILL.md"]
    );
    assert_eq!(
        home.adopt(&strings(&["skills/big/SKILL.md", "skills/new/SKILL.md"]))
            .unwrap(),
        None
    );
    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{:?}", reverts.failed);
    assert_eq!(
        fs::read(home.lisa("skills/big/SKILL.md")).unwrap(),
        b"small\n"
    );
    assert!(!exists(&home.lisa("skills/new")));
    for path in ["skills/big/SKILL.md", "skills/new/SKILL.md"] {
        let r = reverted(&reverts, path);
        assert!(
            matches!(r.found, Found::File { content: None, .. }) && r.operation().is_none(),
            "{r:?}"
        );
    }
    assert!(home.scan().is_empty());
}

/// Minor 3 (#250): nesting deeper than the scan looks, and deeper than a
/// removal holds at once, is still removed whole.
#[test]
fn deep_nesting_is_removed_whole() {
    let home = Home::new();
    home.apply(&[put("skills/a/SKILL.md", b"a\n")]).unwrap();
    let mut deep = home.lisa("skills/a");
    for _ in 0..100 {
        deep = deep.join("d");
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("t.md"), b"t\n").unwrap();
    let drift = home.scan();
    // A directory below a skill with nothing of the generation in it is
    // reported whole, at the top (#250 re-review), however deep it goes.
    assert_eq!(drift.protected, ["skills/a/d"], "{drift:?}");
    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{:?}", reverts.failed);
    assert!(!exists(&home.lisa("skills/a/d")));
    let left: Vec<String> = fs::read_dir(home.lisa("skills/a"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(left, ["SKILL.md"]);
    assert!(home.scan().is_empty());
}

/// Minor 5 (#250): the scan is bounded. A directory of a skill with more
/// entries than the scan looks at is replaced whole; past the budget,
/// `skills/` and `plugins/` are reported truncated, and nothing that was
/// not looked at counts as deleted.
#[test]
fn the_scan_is_bounded() {
    let home = Home::new();
    home.apply(&[put("skills/a/SKILL.md", b"a\n")]).unwrap();
    let many = home.lisa("skills/a/many");
    fs::create_dir_all(&many).unwrap();
    for i in 0..=16_384 {
        fs::File::create(many.join(format!("f{i}"))).unwrap();
    }
    let drift = home.scan();
    assert_eq!(drift.protected, ["skills/a/many"]);
    assert!(drift.truncated.is_empty(), "{drift:?}");
    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{:?}", reverts.failed);
    assert!(!exists(&many));
    assert!(home.scan().is_empty());

    // `plugins/` takes all but 4 of the budget (16_384 entries on top of
    // the 4 files expected); `skills/` then holds 5 directories, so the
    // budget ends there or in `skills/a`. `skills/a/SKILL.md` is never
    // reported deleted. The empty skill directories it saw are reported,
    // so a revert removes them (#250 re-review); which 4 of the 5 it lists
    // is up to the directory's order.
    for i in 0..=16_384 {
        fs::create_dir(home.lisa(&format!("plugins/p{i:05}"))).unwrap();
    }
    // Truncated with nothing to report: still not clean (#250 re-review).
    let quiet = home.scan();
    assert!(
        quiet.free.is_empty() && quiet.protected.is_empty(),
        "{quiet:?}"
    );
    assert!(!quiet.looked_at_everything());
    assert!(!quiet.is_empty());
    for slug in ["b", "c", "d", "e"] {
        fs::create_dir(home.lisa(&format!("skills/{slug}"))).unwrap();
    }
    let drift = home.scan();
    assert!(!drift.looked_at_everything());
    // Never taken for clean (#250 re-review).
    assert!(!drift.is_empty());
    assert!(drift.free.is_empty(), "{drift:?}");
    let empty = strings(&["skills/b", "skills/c", "skills/d", "skills/e"]);
    assert!(
        !drift.protected.is_empty() && drift.protected.iter().all(|p| empty.contains(p)),
        "{drift:?}"
    );
    assert!(
        drift
            .truncated
            .starts_with(&strings(&["plugins", "skills"])),
        "{:?}",
        drift.truncated
    );
}

/// #250 re-review, blocker 2: `lisa` cannot use the budget to hide a
/// planted `tool.js`. Empty skill directories take part of it, a skill
/// directory with more entries than the scan looks at follows, and
/// `skills/zzz/tool.js` comes last. The huge directory is replaced whole
/// by itself, not taken for a truncation; the empty ones are reported;
/// each round of scan and revert gets further, and the planted file is
/// reported before the scan looks at everything again.
#[test]
fn the_budget_cannot_hide_a_planted_tool() {
    let home = Home::new();
    home.apply(&[put("skills/a/SKILL.md", b"a\n")]).unwrap();
    for i in 0..3000 {
        fs::create_dir(home.lisa(&format!("skills/e{i:04}"))).unwrap();
    }
    let big = home.lisa("skills/0big");
    fs::create_dir(&big).unwrap();
    for i in 0..=16_384 {
        fs::File::create(big.join(format!("f{i}"))).unwrap();
    }
    fs::create_dir(home.lisa("skills/zzz")).unwrap();
    fs::write(home.lisa("skills/zzz/tool.js"), b"planted").unwrap();

    let first = home.scan();
    assert!(
        first.protected.contains(&"skills/0big".to_owned()),
        "the huge directory was not replaced whole: {first:?}"
    );
    let mut rounds = 0;
    let mut drift = first;
    while !drift.looked_at_everything() || !drift.is_empty() {
        rounds += 1;
        assert!(rounds <= 4, "no progress: {drift:?}");
        assert!(drift.free.is_empty(), "{drift:?}");
        let reverts = home.revert(&drift.protected).unwrap();
        assert!(reverts.failed.is_empty(), "{:?}", reverts.failed);
        drift = home.scan();
        if drift.protected.contains(&"skills/zzz/tool.js".to_owned()) {
            break;
        }
    }
    assert!(
        drift.protected.contains(&"skills/zzz/tool.js".to_owned()),
        "{drift:?}"
    );
    home.revert(&drift.protected).unwrap();
    assert!(!exists(&home.lisa("skills/zzz/tool.js")));
    assert!(!exists(&big));
    let last = home.scan();
    assert!(last.looked_at_everything(), "{last:?}");
    assert_eq!(
        fs::read(home.lisa("skills/a/SKILL.md")).unwrap(),
        b"a\n",
        "the generation's skill is never touched"
    );
}

/// Minor 3 (#250): a directory closed to the kernel would hide what is
/// below it for good, so it is reported, not skipped; its removal fails,
/// for the daemon to escalate.
#[test]
fn what_the_kernel_cannot_read_is_reported_and_failures_do_not_stop_the_rest() {
    if is_root() {
        eprintln!("skipped: root reads and writes regardless of mode bits");
        return;
    }
    let home = Home::new();
    home.apply(&[put("skills/a/SKILL.md", b"a\n"), put("mcp.json", b"{}\n")])
        .unwrap();
    // A skill directory closed to the kernel: its text is not "deleted",
    // and the directory is replaced whole, which fails here.
    fs::set_permissions(home.lisa("skills/a"), fs::Permissions::from_mode(0o000)).unwrap();
    let drift = home.scan();
    assert!(drift.free.is_empty(), "{drift:?}");
    assert_eq!(drift.protected, ["skills/a"]);
    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.reverted.is_empty(), "{reverts:?}");
    assert_eq!(reverts.failed.len(), 1);
    assert_eq!(reverts.failed[0].0, "skills/a");
    // One the kernel can open but not list (no search permission): the
    // same.
    fs::set_permissions(home.lisa("skills/a"), fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(home.scan().protected, ["skills/a"]);
    fs::set_permissions(home.lisa("skills/a"), fs::Permissions::from_mode(0o770)).unwrap();
    // Listable again: nothing left to do there.
    assert!(home.scan().is_empty());

    // A file the kernel cannot remove, next to one it can put back.
    home.write("skills/a/sub/x.md", b"x\n");
    fs::set_permissions(home.lisa("skills/a/sub"), fs::Permissions::from_mode(0o500)).unwrap();
    fs::write(home.lisa("mcp.json"), b"{\"x\":1}\n").unwrap();
    let drift = home.scan();
    // `sub` holds nothing of the generation: reported whole (#250
    // re-review), and its removal fails on the file it cannot unlink.
    assert_eq!(drift.protected, ["mcp.json", "skills/a/sub"]);
    let reverts = home.revert(&drift.protected).unwrap();
    assert_eq!(reverts.reverted.len(), 1);
    assert_eq!(reverts.failed.len(), 1);
    assert_eq!(reverts.failed[0].0, "skills/a/sub");
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{}\n");
    fs::set_permissions(home.lisa("skills/a/sub"), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn a_link_in_place_of_skills_fails_the_scan() {
    let home = Home::new();
    fs::remove_dir(home.lisa("skills")).unwrap();
    symlink(home.dir.0.join("outside"), home.lisa("skills")).unwrap();
    fs::create_dir_all(home.outside("x")).unwrap();
    fs::write(home.outside("x/SKILL.md"), b"x\n").unwrap();
    let err = scan(&home.store, &home.layout).unwrap_err();
    assert_eq!(err.code(), "lisa_tree_unsafe", "{err}");
    assert_eq!(home.adopt(&strings(&["skills/x/SKILL.md"])).unwrap(), None);
    assert!(!home.stored(b"x\n"));
}

/// Scan and revert until `planted` is reported (at most `rounds`), as P4
/// does; each round must remove something. Returns the last scan.
fn rounds_until(home: &Home, planted: &str, rounds: usize) -> andromeda_harness::apply::Drift {
    for round in 0..rounds {
        let drift = home.scan();
        if drift.protected.iter().any(|p| p == planted) {
            return drift;
        }
        assert!(
            p4_round(home, &drift),
            "round {round}: nothing removed: {:?}",
            drift.truncated
        );
    }
    panic!("{planted} not reported in {rounds} rounds");
}

/// One round of P4 at start (T08 §4.9) on what a scan reported: revert
/// `protected`, remove `unnamed_entries`. Whether it removed anything,
/// the progress P4 needs to scan again.
fn p4_round(home: &Home, drift: &andromeda_harness::apply::Drift) -> bool {
    let reverts = home.revert(&drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{:?}", reverts.failed);
    let removed =
        andromeda_harness::apply::remove_unnamed(&home.store, &home.layout, &drift.unnamed_entries)
            .unwrap();
    assert!(removed.failed.is_empty(), "{:?}", removed.failed);
    !reverts.reverted.is_empty() || !removed.reverted.is_empty()
}

/// P4 at start: rounds while each gets further, until a scan sees
/// everything and has nothing to revert or remove. The rounds it took.
fn p4(home: &Home, rounds: usize) -> usize {
    for round in 0..rounds {
        let drift = home.scan();
        if drift.looked_at_everything()
            && drift.protected.is_empty()
            && drift.unnamed_entries.is_empty()
        {
            return round;
        }
        assert!(
            p4_round(home, &drift),
            "round {round}: no progress, lisa would not start: {:?}",
            drift.truncated
        );
    }
    panic!("P4 did not finish in {rounds} rounds");
}

/// #250 re-review, blocker: more empty skill directories than the scan
/// looks at, and the planted file past them. The truncated scans report
/// the empty directories and the reverts remove them, so each round gets
/// further, and the planted file is reported.
#[test]
fn empty_skill_directories_beyond_the_budget_go_round_by_round() {
    let home = Home::new();
    home.apply(&[put("skills/a/SKILL.md", b"a\n")]).unwrap();
    for i in 0..16_500 {
        fs::create_dir(home.lisa(&format!("skills/e{i:05}"))).unwrap();
    }
    fs::create_dir(home.lisa("skills/zzz")).unwrap();
    fs::write(home.lisa("skills/zzz/tool.js"), b"planted").unwrap();
    let first = home.scan();
    assert!(!first.looked_at_everything(), "{:?}", first.truncated);
    assert!(first.protected.iter().any(|p| p.starts_with("skills/e")));
    let drift = rounds_until(&home, "skills/zzz/tool.js", 4);
    home.revert(&drift.protected).unwrap();
    assert!(!home.lisa("skills/zzz/tool.js").exists());
    // The rounds go on until the scan sees everything and is clean. The
    // empty directories left then are not reported: only a truncated scan
    // reports them, so a skill directory `lisa` just made is not removed
    // before its SKILL.md is written.
    p4(&home, 3);
    assert_eq!(fs::read(home.lisa("skills/a/SKILL.md")).unwrap(), b"a\n");
    assert!(home.scan().is_empty());
}

/// #250 re-review, blocker: empty directories below skills (one of the
/// generation's, one unknown) took the budget without being reported. A
/// directory below a skill with nothing of the generation in it holds only
/// drift: it is reported whole and removed, and the planted file is found.
#[test]
fn empty_directories_below_skills_are_reported_and_removed() {
    let home = Home::new();
    home.apply(&[put("skills/a/SKILL.md", b"a\n")]).unwrap();
    for slug in ["a", "b"] {
        for i in 0..16_383 {
            fs::create_dir_all(home.lisa(&format!("skills/{slug}/d{i:05}"))).unwrap();
        }
    }
    fs::create_dir(home.lisa("skills/zzz")).unwrap();
    fs::write(home.lisa("skills/zzz/tool.js"), b"planted").unwrap();
    let first = home.scan();
    assert!(
        first.protected.iter().any(|p| p.starts_with("skills/a/d")),
        "{:?}",
        &first.protected[..3]
    );
    let drift = rounds_until(&home, "skills/zzz/tool.js", 6);
    home.revert(&drift.protected).unwrap();
    assert!(!home.lisa("skills/zzz/tool.js").exists());
    assert_eq!(fs::read(home.lisa("skills/a/SKILL.md")).unwrap(), b"a\n");
    let left = home.scan();
    assert!(left.looked_at_everything(), "{:?}", left.truncated);
}

/// #250 re-review, blocker: names that are not UTF-8 in `skills/`, in a
/// skill's directory and deeper (in a directory of the generation's) are
/// listed by their bytes and removed by them; the generation's files stay
/// and the next scan is clean. (macOS file systems refuse such names.)
#[cfg(target_os = "linux")]
#[test]
fn names_that_are_not_utf8_are_removed_by_their_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let home = Home::new();
    home.apply(&[
        put("skills/a/SKILL.md", b"a\n"),
        put("skills/a/templates/t.md", b"t\n"),
    ])
    .unwrap();
    let bad = |dir: &str, name: &[u8]| home.lisa(dir).join(OsStr::from_bytes(name));
    fs::write(bad("skills", b"bad\xff"), b"x").unwrap();
    fs::create_dir(bad("skills", b"dir\xfe")).unwrap();
    fs::write(bad("skills/a", b"note\xff"), b"x").unwrap();
    fs::write(bad("skills/a/templates", b"deep\xff"), b"x").unwrap();
    let drift = home.scan();
    assert_eq!(drift.unnamed_entries.len(), 4, "{:?}", drift.unnamed);
    assert!(!drift.is_empty());
    let removed =
        andromeda_harness::apply::remove_unnamed(&home.store, &home.layout, &drift.unnamed_entries)
            .unwrap();
    assert_eq!(removed.reverted.len(), 4, "{:?}", removed.failed);
    assert!(!bad("skills", b"bad\xff").exists());
    assert!(!bad("skills/a", b"note\xff").exists());
    assert!(!bad("skills/a/templates", b"deep\xff").exists());
    assert_eq!(
        fs::read(home.lisa("skills/a/templates/t.md")).unwrap(),
        b"t\n"
    );
    assert!(home.scan().is_empty());
    // Only skills/ and below it, by plain paths.
    let elsewhere: Vec<_> = [
        "plugins",
        "skills/../plugins",
        "skills/a/./templates",
        "skills//a",
    ]
    .into_iter()
    .map(|parent| andromeda_harness::apply::UnnamedEntry {
        parent: parent.into(),
        name: b"x\xff".to_vec(),
    })
    .collect();
    let refused =
        andromeda_harness::apply::remove_unnamed(&home.store, &home.layout, &elsewhere).unwrap();
    assert_eq!(refused.failed.len(), 4, "{:?}", refused.reverted);
}

/// #250 re-review, blocker: more names that are not UTF-8 in `skills/`
/// than a scan looks at, and a planted file. P4 at start removes them as
/// it reverts and counts that as progress, so each round gets further:
/// the rounds end with a scan that saw everything, the planted file gone.
#[cfg(target_os = "linux")]
#[test]
fn names_that_are_not_utf8_beyond_the_budget_go_round_by_round() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let home = Home::new();
    home.apply(&[put("skills/a/SKILL.md", b"a\n")]).unwrap();
    let skills = home.lisa("skills");
    for i in 0..16_500 {
        let mut name = format!("n{i:05}").into_bytes();
        name.push(0xff);
        fs::write(skills.join(OsStr::from_bytes(&name)), b"").unwrap();
    }
    fs::create_dir(home.lisa("skills/zzz")).unwrap();
    fs::write(home.lisa("skills/zzz/tool.js"), b"planted").unwrap();
    let first = home.scan();
    assert!(!first.looked_at_everything(), "{:?}", first.truncated);
    assert!(first.unnamed_entries.len() > 16_000);
    assert!(p4(&home, 8) >= 2);
    assert!(!home.lisa("skills/zzz/tool.js").exists());
    assert_eq!(fs::read(home.lisa("skills/a/SKILL.md")).unwrap(), b"a\n");
}

/// #370 review, ADR 0007: an install without the factory's system skills
/// is broken, not one with none. The scan, a revert and the rescue's view
/// of what is tracked all refuse with `system_skills_missing`, and the
/// skill P3 put in place stays. Adversarial: reading the missing directory
/// as "no system skills" made every `skills/andromeda-*` planted content,
/// which a revert deletes.
#[test]
fn missing_factory_system_skills_refuse_the_scan_and_delete_nothing() {
    let home = Home::new();
    home.write("skills/andromeda-system/SKILL.md", b"# andromeda-system\n");
    fs::remove_dir(home.layout.view.factory_lisa.join("system-skills")).unwrap();
    let refused = scan(&home.store, &home.layout).unwrap_err();
    assert_eq!(refused.code(), "system_skills_missing", "{refused}");
    let refused = home
        .revert(&["skills/andromeda-system".to_owned()])
        .unwrap_err();
    assert_eq!(refused.code(), "system_skills_missing", "{refused}");
    for refused in [
        andromeda_harness::apply::tracked_lisa_paths(&home.store, &home.layout).map(|_| ()),
        andromeda_harness::apply::clear_untracked_lisa(&home.store, &home.layout).map(|_| ()),
    ] {
        assert_eq!(refused.unwrap_err().code(), "system_skills_missing");
    }
    assert_eq!(
        fs::read(home.lisa("skills/andromeda-system/SKILL.md")).unwrap(),
        b"# andromeda-system\n",
        "nothing deleted"
    );
}

//! Applying a change (T08 §4.8, T08-8): the compare-and-swap, the switch,
//! the LISA domain under its journal, what a failure leaves (nothing), and
//! recovery after a crash.

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{ChangeId, GenerationId, HarnessKind, SessionId};
use andromeda_harness::PackageDiff;
use andromeda_harness::apply::{
    ApplyError, ApplyLayout, Groups, JOURNAL, Journal, NoPackages, PackageFailure, PackageRun,
    PackageStep, PackagesBack, Phase, Recovery, Request, acknowledge, apply, lisa_mismatches,
    recover,
};
use andromeda_harness::change::{ChangeRequest, Proposal, Submitter, propose};
use andromeda_harness::store::{Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source};
use andromeda_harness::view::{Layout, ensure_active, linked_generation};
use chrono::Utc;
use serde_json::{Value, json};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-apply-{}-{}",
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
            .args(["-R", "u+w"])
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

struct Home {
    dir: Dir,
    layout: ApplyLayout,
    store: GenerationStore,
}

impl Home {
    /// A started home: the factory layer has `harness.toml`; `LISA_HOME`
    /// has its structural directories, as T04's preflight leaves them.
    fn new() -> Self {
        let dir = Dir::new();
        let factory = dir.0.join("lib/defaults/harness");
        fs::create_dir_all(&factory).unwrap();
        fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
        let view = Layout {
            factory_harness: factory,
            factory_lisa: dir.0.join("lib/defaults/lisa-plugin"),
            views: dir.0.join("home/harness.d"),
            link: dir.0.join("home/harness"),
        };
        let lisa = dir.0.join("home/lisa");
        for sub in ["skills", "plugins"] {
            fs::create_dir_all(lisa.join(sub)).unwrap();
        }
        // `kernel/` exists from the start (T04 §4.11 step 3).
        fs::create_dir_all(dir.0.join("home/kernel")).unwrap();
        let gid = fs::metadata(&lisa).unwrap().gid();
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

    fn apply_with(
        &self,
        proposal: &Proposal,
        packages: &dyn PackageStep,
    ) -> Result<andromeda_harness::apply::Applied, ApplyError> {
        let change = ChangeId::new();
        let applied = apply(
            &self.store,
            &self.layout,
            &Request {
                change: &change,
                proposal,
                expected_digest: &proposal.digest,
                tainted: false,
                now: Utc::now(),
            },
            packages,
        )?;
        // As the daemon does once it recorded `generation.activated`.
        acknowledge(&self.layout, &change)?;
        Ok(applied)
    }

    fn apply(&self, proposal: &Proposal) -> Result<andromeda_harness::apply::Applied, ApplyError> {
        self.apply_with(proposal, &NoPackages)
    }

    fn current(&self) -> GenerationId {
        self.store.pointers().unwrap().current.unwrap()
    }

    fn journals(&self) -> usize {
        fs::read_dir(&self.layout.changes).map_or(0, |d| {
            d.filter(|e| e.as_ref().unwrap().path().join(JOURNAL).exists())
                .count()
        })
    }

    fn views(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.layout.view.views)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Nothing of a failed apply remains: still generation `n`, linked; no
    /// generation, view or temporary directory after it; no journal.
    fn assert_untouched(&self, n: u64) {
        assert_eq!(self.current(), g(n));
        assert_eq!(self.store.list().unwrap().last(), Some(&g(n)));
        assert_eq!(self.journals(), 0);
        assert_eq!(
            linked_generation(&self.layout.view).unwrap().unwrap().0,
            g(n)
        );
        for view in self.views() {
            let number = view.split('.').next().unwrap_or_default();
            assert!(
                number.parse::<u64>().is_ok_and(|v| v <= n),
                "{view} in harness.d"
            );
        }
    }
}

fn put(domain: &str, path: &str, content: &[u8]) -> Value {
    json!({"op": "put", "domain": domain, "path": path, "mode": "0644", "content_b64": b64(content)})
}

fn delete(domain: &str, path: &str) -> Value {
    json!({"op": "delete", "domain": domain, "path": path})
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn apply_switches_current_the_view_and_the_lisa_files() {
    let home = Home::new();
    let proposal = home.propose(
        1,
        &[
            put("andromeda", "harness.toml", b"schema = 1\n# two\n"),
            put("lisa", "skills/demo/SKILL.md", b"# demo\n"),
            put("lisa", "mcp.json", b"{}\n"),
        ],
    );
    let applied = home.apply(&proposal).unwrap();
    assert_eq!((applied.previous, applied.generation), (g(1), g(2)));
    assert_eq!(home.current(), g(2));
    assert_eq!(
        fs::read_to_string(home.layout.view.link.join("harness.toml")).unwrap(),
        "schema = 1\n# two\n"
    );
    assert_eq!(
        fs::read(home.lisa("skills/demo/SKILL.md")).unwrap(),
        b"# demo\n"
    );
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{}\n");
    // T11 §4.12's modes.
    assert_eq!(mode(&home.lisa("skills/demo/SKILL.md")), 0o660);
    assert_eq!(mode(&home.lisa("skills/demo")), 0o2770);
    assert_eq!(mode(&home.lisa("mcp.json")), 0o640);
    assert_eq!(home.journals(), 0);
    let meta = home.store.meta(g(2)).unwrap();
    assert_eq!(meta.parent, Some(g(1)));
    assert!(matches!(meta.source, Source::Change { .. }));
    assert_eq!(meta.classification.as_ref(), Some(&proposal.classification));
    let affected = applied.affected;
    for kind in [
        HarnessKind::HarnessParam,
        HarnessKind::Skill,
        HarnessKind::LisaConfig,
    ] {
        assert!(affected.kinds.contains(&kind), "{kind:?}");
    }
    assert!(affected.restart_lisa && !affected.restart_channels);
    assert!(home.views().len() <= 2, "{:?}", home.views());
    assert_eq!(
        lisa_mismatches(&home.store, &home.layout, g(2)).unwrap(),
        Vec::<String>::new()
    );

    // Deleting the skill removes its file and its directory, not `skills/`.
    let proposal = home.propose(2, &[delete("lisa", "skills/demo/SKILL.md")]);
    home.apply(&proposal).unwrap();
    assert!(!home.lisa("skills/demo").exists());
    assert!(home.lisa("skills").is_dir());
    assert_eq!(fs::read(home.lisa("mcp.json")).unwrap(), b"{}\n");
}

#[test]
fn services_and_channels_show_in_the_affected_parts() {
    let home = Home::new();
    let service = b"schema = 1\nname = \"web\"\ncommand = [\"/bin/true\"]\n";
    let p = home.propose(
        1,
        &[
            put("andromeda", "services/web.toml", service),
            put("lisa", "channels.json", b"{}\n"),
        ],
    );
    let affected = home.apply(&p).unwrap().affected;
    assert_eq!(affected.services_added, ["web"]);
    assert!(affected.restart_channels && !affected.restart_lisa);
    let p = home.propose(2, &[put("andromeda", "services/web.toml", b"schema = 1\n")]);
    assert_eq!(home.apply(&p).unwrap().affected.services_changed, ["web"]);
    let p = home.propose(3, &[delete("andromeda", "services/web.toml")]);
    assert_eq!(home.apply(&p).unwrap().affected.services_removed, ["web"]);
}

#[test]
fn a_stale_base_or_a_wrong_digest_writes_nothing() {
    let home = Home::new();
    let first = home.propose(1, &[put("lisa", "skills/a/SKILL.md", b"a\n")]);
    let second = home.propose(1, &[put("lisa", "skills/b/SKILL.md", b"b\n")]);
    home.apply(&first).unwrap();
    let err = home.apply(&second).unwrap_err();
    assert_eq!(err.code(), "generation_conflict", "{err}");
    assert!(!home.lisa("skills/b").exists());
    home.assert_untouched(2);

    // The operations changed after the approval (and sealed again).
    let mut other = home.propose(2, &[put("lisa", "skills/b/SKILL.md", b"b\n")]);
    let approved = other.digest.clone();
    other.operations = home
        .propose(2, &[put("lisa", "skills/b/SKILL.md", b"changed\n")])
        .operations;
    other.seal();
    let change = ChangeId::new();
    let err = apply(
        &home.store,
        &home.layout,
        &Request {
            change: &change,
            proposal: &other,
            expected_digest: &approved,
            tainted: false,
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap_err();
    assert_eq!(err.code(), "approval_digest_mismatch", "{err}");
    // Operations edited without a new seal do not pass either.
    let mut forged = home.propose(2, &[put("lisa", "skills/b/SKILL.md", b"b\n")]);
    forged.operations.clear();
    let err = home.apply(&forged).unwrap_err();
    assert_eq!(err.code(), "approval_digest_mismatch", "{err}");
    home.assert_untouched(2);
}

#[test]
fn drifted_lisa_files_are_never_overwritten() {
    let home = Home::new();
    // LISA wrote a skill the pipeline has not adopted yet.
    fs::create_dir_all(home.lisa("skills/demo")).unwrap();
    fs::write(home.lisa("skills/demo/SKILL.md"), b"LISA's own\n").unwrap();
    let p = home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"# demo\n")]);
    let err = home.apply(&p).unwrap_err();
    assert_eq!(err.code(), "drift_pending", "{err}");
    assert_eq!(
        fs::read(home.lisa("skills/demo/SKILL.md")).unwrap(),
        b"LISA's own\n"
    );
    home.assert_untouched(1);
}

#[test]
fn a_link_in_the_lisa_tree_is_never_followed() {
    // `lisa` can create entries in `skills/` and replace what is in
    // `skills/<slug>/`: a link there must not let the kernel write, read or
    // remove anything outside LISA_HOME.
    let home = Home::new();
    let outside = home.dir.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, home.lisa("skills/evil")).unwrap();
    let p = home.propose(1, &[put("lisa", "skills/evil/SKILL.md", b"x\n")]);
    let err = home.apply(&p).unwrap_err();
    assert_eq!(err.code(), "lisa_tree_unsafe", "{err}");
    assert!(!outside.join("SKILL.md").exists());
    home.assert_untouched(1);

    // A tracked file replaced by a link to a file outside: not read as
    // the tracked content, not written through, not removed through.
    let p = home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"# demo\n")]);
    home.apply(&p).unwrap();
    let secret = outside.join("secret");
    fs::write(&secret, b"# demo\n").unwrap();
    fs::remove_file(home.lisa("skills/demo/SKILL.md")).unwrap();
    symlink(&secret, home.lisa("skills/demo/SKILL.md")).unwrap();
    for op in [
        put("lisa", "skills/demo/SKILL.md", b"new\n"),
        delete("lisa", "skills/demo/SKILL.md"),
    ] {
        let p = home.propose(2, &[op]);
        let err = home.apply(&p).unwrap_err();
        assert_eq!(err.code(), "lisa_tree_unsafe", "{err}");
        assert_eq!(fs::read(&secret).unwrap(), b"# demo\n");
        home.assert_untouched(2);
    }
    let err = lisa_mismatches(&home.store, &home.layout, g(2)).unwrap_err();
    assert_eq!(err.code(), "lisa_tree_unsafe", "{err}");
}

/// A package step that records what it is asked, reports a run and, while
/// it runs, does what `lisa` might do meanwhile.
#[derive(Default)]
struct Recording {
    fail: bool,
    during: Option<Box<dyn Fn()>>,
    seen: RefCell<Vec<(GenerationId, PackageDiff)>>,
    undone: RefCell<Vec<PackageRun>>,
}

impl PackageStep for Recording {
    fn run(
        &self,
        _: &ChangeId,
        generation: GenerationId,
        diff: &PackageDiff,
        record: &mut dyn FnMut(&PackageRun) -> Result<(), String>,
    ) -> Result<PackageRun, PackageFailure> {
        self.seen.borrow_mut().push((generation, diff.clone()));
        // As T08-10 does: the probes go to the journal before any install.
        record(&PackageRun(json!({ "probed": diff.install.len() })))
            .map_err(|why| PackageFailure { why, partial: None })?;
        if let Some(during) = &self.during {
            during();
        }
        let names: Vec<&str> = diff.install.iter().map(|(_, e)| e.name.as_str()).collect();
        let report = PackageRun(json!({ "installed": names }));
        if self.fail {
            Err(PackageFailure {
                why: "npm install left-pad: exit 1".into(),
                partial: Some(report),
            })
        } else {
            Ok(report)
        }
    }

    fn undo(&self, _: &ChangeId, _: GenerationId, run: &PackageRun) -> Result<(), String> {
        self.undone.borrow_mut().push(run.clone());
        Ok(())
    }
}

#[test]
fn the_package_step_runs_the_diff_and_a_failure_discards_the_generation() {
    let home = Home::new();
    let packages = b"schema = 1\n\n[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n";
    let ops = [
        put("andromeda", "packages.toml", packages),
        put("lisa", "skills/demo/SKILL.md", b"# demo\n"),
    ];
    let failing = Recording {
        fail: true,
        ..Recording::default()
    };
    let err = home
        .apply_with(&home.propose(1, &ops), &failing)
        .unwrap_err();
    assert_eq!(err.code(), "package_failed", "{err}");
    assert_eq!(failing.seen.borrow().len(), 1);
    // What it installed before failing is undone.
    assert_eq!(
        failing.undone.borrow().as_slice(),
        [PackageRun(json!({"installed": ["left-pad"]}))]
    );
    assert!(!home.lisa("skills/demo").exists());
    home.assert_untouched(1);

    let working = Recording::default();
    let applied = home.apply_with(&home.propose(1, &ops), &working).unwrap();
    let seen = working.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, applied.generation);
    let names: Vec<&str> = seen[0]
        .1
        .install
        .iter()
        .map(|(_, e)| e.name.as_str())
        .collect();
    assert_eq!(names, ["left-pad"]);
    assert_eq!(applied.packages.as_ref().map(|(d, _)| d), Some(&seen[0].1));
    assert!(working.undone.borrow().is_empty());
    // Without a package change the step is not called at all.
    // The failed apply used number 2: it is never given out again.
    assert_eq!(applied.generation, g(3));
    let p = home.propose(3, &[put("lisa", "skills/demo/SKILL.md", b"two\n")]);
    home.apply_with(&p, &working).unwrap();
    assert_eq!(working.seen.borrow().len(), 1);
}

#[test]
fn a_failure_while_aligning_puts_the_lisa_domain_back() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root writes into a 0500 directory");
        return;
    }
    let home = Home::new();
    // `skills/b/` exists but cannot be written: `skills/a/SKILL.md` is
    // written first (paths go in order), then `skills/b/SKILL.md` fails.
    fs::create_dir_all(home.lisa("skills/b")).unwrap();
    fs::set_permissions(home.lisa("skills/b"), fs::Permissions::from_mode(0o500)).unwrap();
    let p = home.propose(
        1,
        &[
            put("lisa", "skills/a/SKILL.md", b"a\n"),
            put("lisa", "skills/b/SKILL.md", b"b\n"),
        ],
    );
    let err = home.apply(&p).unwrap_err();
    assert_eq!(err.code(), "internal", "{err}");
    assert!(!home.lisa("skills/a").exists(), "skills/a was not put back");
    home.assert_untouched(1);
}

/// Write generation `to` (overlay `entries`) without making it current,
/// and its journal: the state a crash in step 6 leaves.
fn crashed(home: &Home, from: u64, to: u64, entries: Vec<Entry>, paths: &[&str]) -> ChangeId {
    let lock = home.store.lock().unwrap();
    let base = home.store.manifest(g(from)).unwrap();
    home.store
        .write(
            &lock,
            &Manifest {
                generation: g(to),
                factory_digest: base.factory_digest,
                entries,
            },
            &Meta {
                generation: g(to),
                parent: Some(g(from)),
                created_at: Utc::now(),
                source: Source::Drift {},
                proposer: "harness".into(),
                session: None,
                tainted: false,
                classification: None,
                title: "crashed".into(),
                verify: None,
                factory_conflicts: Vec::new(),
                marked_good_at: None,
            },
        )
        .unwrap();
    let change = ChangeId::new();
    let journal = Journal {
        change,
        from: g(from),
        to: g(to),
        phase: Phase::Aligning,
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
        packages_planned: Vec::new(),
        packages: None,
    };
    let dir = home.layout.changes.join(change.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(JOURNAL), serde_json::to_vec(&journal).unwrap()).unwrap();
    change
}

#[test]
fn recovery_aligns_to_current_on_either_side_of_the_switch() {
    let home = Home::new();
    let p = home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]);
    home.apply(&p).unwrap();
    let two = home.store.manifest(g(2)).unwrap().entries;
    // The object of generation 3's content is in the store already (the
    // apply that crashed staged it).
    let staged = home.propose(2, &[put("lisa", "skills/demo/SKILL.md", b"three\n")]);
    let andromeda_harness::change::Operation::Put { sha256, size, .. } =
        staged.operations[0].clone()
    else {
        panic!("{:?}", staged.operations[0]);
    };
    let three = vec![
        Entry {
            domain: Domain::Lisa,
            path: "skills/demo/SKILL.md".into(),
            op: EntryOp::Put {
                sha256: sha256.clone(),
                mode: 0o644,
                size,
            },
        },
        Entry {
            domain: Domain::Lisa,
            path: "skills/new/SKILL.md".into(),
            op: EntryOp::Put {
                sha256,
                mode: 0o644,
                size,
            },
        },
    ];
    let paths = ["skills/demo/SKILL.md", "skills/new/SKILL.md"];

    // Before the switch: half of 3 is on disk, `current` is 2.
    crashed(&home, 2, 3, three.clone(), &paths);
    fs::write(home.lisa("skills/demo/SKILL.md"), b"three\n").unwrap();
    let done = recover(&home.store, &home.layout, &NoPackages).unwrap();
    assert_eq!(done.len(), 1);
    assert!(matches!(
        done[0].outcome,
        Recovery::RolledBack {
            discarded: true,
            ..
        }
    ));
    assert_eq!(
        fs::read(home.lisa("skills/demo/SKILL.md")).unwrap(),
        b"one\n"
    );
    assert!(!home.lisa("skills/new").exists());
    assert_eq!(home.store.list().unwrap().last(), Some(&g(2)));
    assert_eq!(home.journals(), 0);
    assert_eq!(home.store.manifest(g(2)).unwrap().entries, two);

    // After the switch: `current` is 3, the disk still partly 2.
    // Number 3 went with the discarded generation: the next one is 4.
    crashed(&home, 2, 4, three, &paths);
    {
        let lock = home.store.lock().unwrap();
        home.store.set_current(&lock, g(4)).unwrap();
    }
    let done = recover(&home.store, &home.layout, &NoPackages).unwrap();
    assert_eq!(done[0].outcome, Recovery::Activated);
    assert_eq!(done[0].current, g(4));
    assert_eq!(
        fs::read(home.lisa("skills/demo/SKILL.md")).unwrap(),
        b"three\n"
    );
    assert_eq!(
        fs::read(home.lisa("skills/new/SKILL.md")).unwrap(),
        b"three\n"
    );
    assert_eq!(
        lisa_mismatches(&home.store, &home.layout, g(4)).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(home.journals(), 0);
    // Nothing left to do.
    assert_eq!(
        recover(&home.store, &home.layout, &NoPackages).unwrap(),
        Vec::new()
    );
}

#[test]
fn mismatches_name_the_paths_that_differ() {
    let home = Home::new();
    let p = home.propose(
        1,
        &[
            put("lisa", "skills/demo/SKILL.md", b"# demo\n"),
            put("lisa", "heartbeat.json", b"{}\n"),
        ],
    );
    home.apply(&p).unwrap();
    fs::write(home.lisa("skills/demo/SKILL.md"), b"edited\n").unwrap();
    fs::remove_file(home.lisa("heartbeat.json")).unwrap();
    assert_eq!(
        lisa_mismatches(&home.store, &home.layout, g(2)).unwrap(),
        ["heartbeat.json", "skills/demo/SKILL.md"]
    );
}

// #243 review.

/// Blocker 2: `lisa` puts a link where a directory of the change belongs
/// while the apply runs (after the preflight). It is replaced, never
/// followed: nothing outside `LISA_HOME` is written.
#[test]
fn a_link_planted_during_the_apply_is_replaced_not_followed() {
    let home = Home::new();
    let outside = home.dir.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let (target, link) = (outside.clone(), home.lisa("skills/new"));
    let step = Recording {
        during: Some(Box::new(move || symlink(&target, &link).unwrap())),
        ..Recording::default()
    };
    let packages = b"schema = 1\n\n[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n";
    let p = home.propose(
        1,
        &[
            put("andromeda", "packages.toml", packages),
            put("lisa", "skills/new/SKILL.md", b"# new\n"),
        ],
    );
    home.apply_with(&p, &step).unwrap();
    assert!(!outside.join("SKILL.md").exists());
    assert!(
        fs::symlink_metadata(home.lisa("skills/new"))
            .unwrap()
            .is_dir()
    );
    assert_eq!(
        fs::read(home.lisa("skills/new/SKILL.md")).unwrap(),
        b"# new\n"
    );
}

/// Minor 4 and blocker 1: an edit `lisa` makes during the apply is never
/// overwritten; what the apply wrote so far, and the packages it
/// installed, are undone.
#[test]
fn an_edit_made_during_the_apply_stops_it_and_everything_is_undone() {
    let home = Home::new();
    home.apply(&home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]))
        .unwrap();
    let edited = home.lisa("skills/demo/SKILL.md");
    let step = Recording {
        during: Some(Box::new(move || {
            fs::write(&edited, b"LISA's edit\n").unwrap();
        })),
        ..Recording::default()
    };
    let packages = b"schema = 1\n\n[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n";
    let p = home.propose(
        2,
        &[
            put("andromeda", "packages.toml", packages),
            put("lisa", "skills/a/SKILL.md", b"a\n"),
            put("lisa", "skills/demo/SKILL.md", b"two\n"),
        ],
    );
    let err = home.apply_with(&p, &step).unwrap_err();
    assert_eq!(err.code(), "drift_pending", "{err}");
    assert_eq!(
        fs::read(home.lisa("skills/demo/SKILL.md")).unwrap(),
        b"LISA's edit\n"
    );
    assert!(!home.lisa("skills/a").exists(), "skills/a was not undone");
    assert_eq!(
        step.undone.borrow().len(),
        1,
        "the packages were not undone"
    );
    home.assert_untouched(2);
}

/// Blocker 1: an interrupted apply comes first; with a package report,
/// recovery undoes it; without one, it names what may be half done.
#[test]
fn recovery_undoes_the_package_step_or_reports_it() {
    let home = Home::new();
    home.apply(&home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]))
        .unwrap();
    let change = crashed(&home, 2, 3, home.store.manifest(g(2)).unwrap().entries, &[]);
    let path = home.layout.changes.join(change.to_string()).join(JOURNAL);
    let mut journal: Journal = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal.phase = Phase::Packages;
    journal.packages_planned = vec!["install npm:left-pad".into()];
    journal.packages = Some(PackageRun(json!({"installed": ["left-pad"]})));
    fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
    // An apply waits for recovery.
    let err = home
        .apply(&home.propose(2, &[put("lisa", "skills/demo/SKILL.md", b"two\n")]))
        .unwrap_err();
    assert_eq!(err.code(), "recovery_pending", "{err}");
    let step = Recording::default();
    let done = recover(&home.store, &home.layout, &step).unwrap();
    assert!(matches!(
        done[0].outcome,
        Recovery::RolledBack {
            discarded: true,
            packages: PackagesBack::Undone,
            ..
        }
    ));
    assert_eq!(step.undone.borrow().len(), 1);
    // The report never made it into the journal: what may be half done is
    // named for the operator.
    let change = crashed(&home, 2, 4, home.store.manifest(g(2)).unwrap().entries, &[]);
    let path = home.layout.changes.join(change.to_string()).join(JOURNAL);
    let mut journal: Journal = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal.phase = Phase::Packages;
    journal.packages_planned = vec!["install npm:left-pad".into()];
    fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
    let done = recover(&home.store, &home.layout, &step).unwrap();
    let Recovery::RolledBack { packages, .. } = &done[0].outcome else {
        panic!("{:?}", done[0].outcome)
    };
    assert_eq!(
        packages,
        &PackagesBack::Unknown(vec!["install npm:left-pad".into()])
    );
    assert_eq!(step.undone.borrow().len(), 1);
}

/// Minor 8: a crash between switching the link and writing `current`.
/// Recovery points the link back at `current`'s view and discards the
/// generation that never became current.
#[test]
fn a_crash_between_the_link_and_current_is_recovered() {
    let home = Home::new();
    home.apply(&home.propose(
        1,
        &[put("andromeda", "harness.toml", b"schema = 1\n# two\n")],
    ))
    .unwrap();
    let mut entries = home.store.manifest(g(2)).unwrap().entries;
    entries.clear();
    crashed(&home, 2, 3, entries, &[]);
    {
        let lock = home.store.lock().unwrap();
        andromeda_harness::view::switch_to(&home.store, &lock, &home.layout.view, g(3)).unwrap();
    }
    assert_eq!(
        linked_generation(&home.layout.view).unwrap().unwrap().0,
        g(3)
    );
    let done = recover(&home.store, &home.layout, &NoPackages).unwrap();
    assert!(matches!(
        done[0].outcome,
        Recovery::RolledBack {
            discarded: true,
            relinked: true,
            ..
        }
    ));
    assert_eq!(
        linked_generation(&home.layout.view).unwrap().unwrap().0,
        g(2)
    );
    assert_eq!(
        fs::read_to_string(home.layout.view.link.join("harness.toml")).unwrap(),
        "schema = 1\n# two\n"
    );
    home.assert_untouched(2);
}

/// Minor 7: until the caller acknowledges the activation (after writing
/// `generation.activated`), the journal stays, and recovery reports the
/// activation so its record can be written.
#[test]
fn an_activation_not_acknowledged_is_reported() {
    let home = Home::new();
    let p = home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]);
    let change = ChangeId::new();
    apply(
        &home.store,
        &home.layout,
        &Request {
            change: &change,
            proposal: &p,
            expected_digest: &p.digest,
            tainted: false,
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap();
    assert_eq!(home.journals(), 1);
    let done = recover(&home.store, &home.layout, &NoPackages).unwrap();
    assert_eq!(done[0].outcome, Recovery::Activated);
    assert_eq!(done[0].journal.change, change);
    assert_eq!(home.journals(), 0);
}

/// Minor 5: a huge (sparse) file where a tracked one is never read whole.
#[test]
fn a_huge_file_is_compared_by_size_first() {
    let home = Home::new();
    home.apply(&home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]))
        .unwrap();
    let huge = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(home.lisa("skills/demo/SKILL.md"))
        .unwrap();
    huge.set_len(8 << 30).unwrap();
    assert_eq!(
        lisa_mismatches(&home.store, &home.layout, g(2)).unwrap(),
        ["skills/demo/SKILL.md"]
    );
    let err = home
        .apply(&home.propose(2, &[put("lisa", "skills/demo/SKILL.md", b"two\n")]))
        .unwrap_err();
    assert_eq!(err.code(), "drift_pending", "{err}");
}

/// NOTE: a mode that does not parse is refused, not taken as 0644.
#[test]
fn a_malformed_mode_is_refused() {
    let home = Home::new();
    let mut p = home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]);
    if let andromeda_harness::change::Operation::Put { mode, .. } = &mut p.operations[0] {
        *mode = "0x44".into();
    }
    p.seal();
    let err = home.apply(&p).unwrap_err();
    assert_eq!(err.code(), "invalid_change", "{err}");
    home.assert_untouched(1);
}

/// Minor 8: the journal's format, pinned.
#[test]
fn the_journal_matches_its_golden() {
    let journal = Journal {
        change: "6a1f3c52-0d4e-4b7a-8c19-5e2f7d9b0a31".parse().unwrap(),
        from: g(16),
        to: g(17),
        phase: Phase::Packages,
        paths: vec!["skills/demo/SKILL.md".into()],
        packages_planned: vec!["install npm:typescript".into()],
        packages: Some(PackageRun(json!({"installed": ["typescript"]}))),
    };
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/apply_journal.json"
    );
    let value = serde_json::to_value(&journal).unwrap();
    if std::env::var_os("ANDROMEDA_UPDATE_GOLDEN").is_some() {
        fs::write(path, serde_json::to_string_pretty(&value).unwrap() + "\n").unwrap();
    }
    let golden: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(value, golden);
    assert_eq!(serde_json::from_value::<Journal>(golden).unwrap(), journal);
}

/// #225 review: the package step's progress is in the journal on disk while
/// it runs, so a crash in the middle of step 4 leaves what recovery undoes.
#[test]
fn the_package_steps_progress_is_in_the_journal_while_it_runs() {
    let home = Home::new();
    let packages = b"schema = 1\n\n[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n";
    let proposal = home.propose(1, &[put("andromeda", "packages.toml", packages)]);
    let changes = home.layout.changes.clone();
    let seen_on_disk = std::rc::Rc::new(RefCell::new(None));
    let seen = std::rc::Rc::clone(&seen_on_disk);
    let step = Recording {
        during: Some(Box::new(move || {
            let journal = fs::read_dir(&changes)
                .unwrap()
                .map(|e| e.unwrap().path().join(JOURNAL))
                .find(|p| p.exists())
                .map(|p| serde_json::from_slice::<Journal>(&fs::read(p).unwrap()).unwrap());
            *seen.borrow_mut() = journal.and_then(|j| j.packages);
        })),
        ..Recording::default()
    };
    home.apply_with(&proposal, &step).unwrap();
    assert_eq!(
        seen_on_disk.borrow().clone(),
        Some(PackageRun(json!({ "probed": 1 }))),
        "the probes were on disk before the step went on"
    );
}

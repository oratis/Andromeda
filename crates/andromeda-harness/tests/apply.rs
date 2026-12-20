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
use andromeda_lisa::{Owners, prepare_lisa_home};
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
        // `kernel/` exists from the start (T04 §4.11 step 3).
        fs::create_dir_all(dir.0.join("home/kernel")).unwrap();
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
    /// What the undo leaves for the operator.
    left: Vec<String>,
    /// The undo fails with this.
    undo_fails: Option<String>,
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

    fn undo(&self, _: &ChangeId, _: GenerationId, run: &PackageRun) -> Result<Vec<String>, String> {
        self.undone.borrow_mut().push(run.clone());
        match &self.undo_fails {
            Some(why) => Err(why.clone()),
            None => Ok(self.left.clone()),
        }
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
    crashed_at(home, Phase::Aligning, from, to, entries, paths)
}

/// [`crashed`], at `phase`.
fn crashed_at(
    home: &Home,
    phase: Phase,
    from: u64,
    to: u64,
    entries: Vec<Entry>,
    paths: &[&str],
) -> ChangeId {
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
        phase,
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
    // The journal stays until the activation is recorded.
    assert_eq!(home.journals(), 1);
    acknowledge(&home.layout, &done[0].journal.change).unwrap();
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

/// Write a journal at `phase` for a crashed apply 2 → `to` with
/// `packages_planned` and `packages`.
fn crashed_packages(home: &Home, to: u64, planned: &[&str], run: Option<PackageRun>) {
    let change = crashed(home, 2, to, home.store.manifest(g(2)).unwrap().entries, &[]);
    let path = home.layout.changes.join(change.to_string()).join(JOURNAL);
    let mut journal: Journal = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal.phase = Phase::Packages;
    journal.packages_planned = planned.iter().map(|p| (*p).to_owned()).collect();
    journal.packages = run;
    fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
}

/// #243 re-review: an undo that fails does not stop recovery (the link and
/// N+1 still go back, the journal goes, and the failure is reported); an
/// undo that leaves a run for the operator (in progress or failed when the
/// report was recorded) names its packages; a package step with nothing
/// planned is not reported as unknown.
#[test]
fn recovery_goes_on_past_a_package_undo_and_names_what_it_left() {
    let home = Home::new();
    home.apply(&home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]))
        .unwrap();
    let run = PackageRun(json!({"installed": ["left-pad"], "running": "pip:requests"}));
    crashed_packages(&home, 3, &["install npm:left-pad"], Some(run.clone()));
    let broken = Recording {
        undo_fails: Some("npm uninstall left-pad: exit 1".into()),
        ..Recording::default()
    };
    let done = recover(&home.store, &home.layout, &broken).unwrap();
    assert_eq!(
        done[0].outcome,
        Recovery::RolledBack {
            discarded: true,
            relinked: false,
            packages: PackagesBack::Failed("npm uninstall left-pad: exit 1".into()),
        }
    );
    // The journal is the only record of what may still be installed: it
    // stays until the caller records it (#243 re-review), and the next
    // recovery tries the undo again (the failure may have been for now).
    assert!(done[0].awaits_acknowledge());
    assert_eq!(home.journals(), 1);
    let working = Recording::default();
    let again = recover(&home.store, &home.layout, &working).unwrap();
    assert_eq!(again[0].journal.change, done[0].journal.change);
    assert!(matches!(
        again[0].outcome,
        Recovery::RolledBack {
            packages: PackagesBack::Undone,
            ..
        }
    ));
    assert!(!again[0].awaits_acknowledge());
    assert_eq!(working.undone.borrow().len(), 1);
    home.assert_untouched(2);

    crashed_packages(&home, 4, &["install npm:left-pad"], Some(run));
    let leaving = Recording {
        left: vec!["Pip:requests".into()],
        ..Recording::default()
    };
    let done = recover(&home.store, &home.layout, &leaving).unwrap();
    let Recovery::RolledBack { packages, .. } = &done[0].outcome else {
        panic!("{:?}", done[0].outcome)
    };
    assert_eq!(
        packages,
        &PackagesBack::Unknown(vec!["Pip:requests".into()])
    );
    assert!(done[0].awaits_acknowledge());
    acknowledge(&home.layout, &done[0].journal.change).unwrap();
    home.assert_untouched(2);

    // Past the package step's phase with nothing planned: nothing ran.
    crashed_packages(&home, 5, &[], None);
    let done = recover(&home.store, &home.layout, &NoPackages).unwrap();
    let Recovery::RolledBack { packages, .. } = &done[0].outcome else {
        panic!("{:?}", done[0].outcome)
    };
    assert_eq!(packages, &PackagesBack::NotRun);
    home.assert_untouched(2);
}

/// #243 re-review, minor 4: a crash right after N+1 was written, and one
/// after its view was made but before the link moved: N+1 and its view go,
/// `current` and the link stay.
#[test]
fn a_crash_after_writing_or_after_the_view_is_recovered() {
    let home = Home::new();
    home.apply(&home.propose(
        1,
        &[put("andromeda", "harness.toml", b"schema = 1\n# two\n")],
    ))
    .unwrap();
    let entries = home.store.manifest(g(2)).unwrap().entries;
    crashed_at(&home, Phase::Written, 2, 3, entries.clone(), &[]);
    let done = recover(&home.store, &home.layout, &NoPackages).unwrap();
    assert_eq!(
        done[0].outcome,
        Recovery::RolledBack {
            discarded: true,
            relinked: false,
            packages: PackagesBack::NotRun,
        }
    );
    home.assert_untouched(2);

    crashed_at(&home, Phase::Aligning, 2, 4, entries, &[]);
    {
        let lock = home.store.lock().unwrap();
        andromeda_harness::view::materialize(&home.store, &lock, &home.layout.view, g(4)).unwrap();
    }
    assert!(home.views().iter().any(|v| v.starts_with("000004")));
    let done = recover(&home.store, &home.layout, &NoPackages).unwrap();
    assert!(matches!(
        done[0].outcome,
        Recovery::RolledBack {
            discarded: true,
            relinked: false,
            ..
        }
    ));
    home.assert_untouched(2);
}

/// #243 re-review, blocker 2: `lisa` moves a file the apply wrote away and
/// puts a directory closed to the kernel account in its place (and one
/// where a directory of the change belongs). Recovery neither recurses
/// into them nor fails: it moves them aside in their kernel-owned parent
/// and puts `current` back. (As root every directory opens, so the test
/// runs as another user.)
#[test]
fn recovery_moves_closed_directories_aside() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root opens any directory");
        return;
    }
    let home = Home::new();
    home.apply(&home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]))
        .unwrap();
    let staged = home.propose(2, &[put("lisa", "skills/demo/SKILL.md", b"three\n")]);
    let andromeda_harness::change::Operation::Put { sha256, size, .. } =
        staged.operations[0].clone()
    else {
        panic!("{:?}", staged.operations[0]);
    };
    let put_entry = |path: &str| Entry {
        domain: Domain::Lisa,
        path: path.into(),
        op: EntryOp::Put {
            sha256: sha256.clone(),
            mode: 0o644,
            size,
        },
    };
    let paths = ["skills/demo/SKILL.md", "skills/new/SKILL.md"];
    crashed(
        &home,
        2,
        3,
        vec![put_entry(paths[0]), put_entry(paths[1])],
        &paths,
    );
    // What the crashed apply wrote, then what `lisa` did to it.
    let closed = |dir: &Path| {
        fs::create_dir_all(dir.join("inside")).unwrap();
        fs::write(dir.join("inside/tool.js"), b"planted").unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
    };
    fs::create_dir_all(home.lisa("skills/new")).unwrap();
    closed(&home.lisa("skills/new/SKILL.md"));
    fs::rename(home.lisa("skills/demo"), home.lisa("skills/demo-moved")).unwrap();
    closed(&home.lisa("skills/demo"));

    let done = recover(&home.store, &home.layout, &NoPackages).unwrap();
    assert!(
        matches!(
            done[0].outcome,
            Recovery::RolledBack {
                discarded: true,
                ..
            }
        ),
        "{:?}",
        done[0].outcome
    );
    assert_eq!(
        fs::read(home.lisa("skills/demo/SKILL.md")).unwrap(),
        b"one\n"
    );
    assert!(!home.lisa("skills/new/SKILL.md").exists());
    assert_eq!(home.journals(), 0);
    // Moved aside, not removed: the drift scan reports them.
    let aside = |dir: &str| -> Vec<PathBuf> {
        fs::read_dir(home.lisa(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".andromeda-removing-")
            })
            .collect()
    };
    let moved: Vec<PathBuf> = aside("skills")
        .into_iter()
        .chain(aside("skills/new"))
        .collect();
    assert_eq!(moved.len(), 2, "{moved:?}");
    for dir in moved {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read(dir.join("inside/tool.js")).unwrap(), b"planted");
    }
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
    // Recovery leaves the journal too (#243 re-review NOTE): a crash before
    // the record is written reports the activation again.
    assert_eq!(home.journals(), 1);
    let again = recover(&home.store, &home.layout, &NoPackages).unwrap();
    assert_eq!(again[0].outcome, Recovery::Activated);
    acknowledge(&home.layout, &change).unwrap();
    assert_eq!(home.journals(), 0);
    assert_eq!(
        recover(&home.store, &home.layout, &NoPackages).unwrap(),
        Vec::new()
    );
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

/// #243 re-review, minor 3: the views of a discarded generation are
/// removed only from a `harness.d` that is checked like [`prune`] checks
/// it (#215): one others can write is refused, not listed.
#[test]
fn views_of_a_discarded_generation_go_only_from_a_checked_directory() {
    let home = Home::new();
    home.apply(&home.propose(
        1,
        &[put("andromeda", "harness.toml", b"schema = 1\n# two\n")],
    ))
    .unwrap();
    let entries = home.store.manifest(g(2)).unwrap().entries;
    crashed(&home, 2, 3, entries, &[]);
    {
        let lock = home.store.lock().unwrap();
        andromeda_harness::view::materialize(&home.store, &lock, &home.layout.view, g(3)).unwrap();
    }
    let views = &home.layout.view.views;
    fs::set_permissions(views, fs::Permissions::from_mode(0o777)).unwrap();
    let err = recover(&home.store, &home.layout, &NoPackages).unwrap_err();
    assert!(err.to_string().contains("harness.d"), "{err}");
    assert!(home.views().iter().any(|v| v.starts_with("000003")));
    fs::set_permissions(views, fs::Permissions::from_mode(0o755)).unwrap();
    recover(&home.store, &home.layout, &NoPackages).unwrap();
    home.assert_untouched(2);
}

// T08-11: rollback, pinning, marking good, observation, fallback at start.

fn rollback_to(home: &Home, to: u64) -> Result<andromeda_harness::apply::Applied, ApplyError> {
    let applied = andromeda_harness::apply::rollback(
        &home.store,
        &home.layout,
        &andromeda_harness::apply::Rollback {
            to: g(to),
            proposer: "operator",
            now: Utc::now(),
        },
        &NoPackages,
    )?;
    acknowledge(&home.layout, &applied.change)?;
    Ok(applied)
}

/// Generation 2 has skill `a` and a new `harness.toml`; generation 3
/// drops `a`, adds `b` and changes `harness.toml` again.
fn two_changes() -> Home {
    let home = Home::new();
    let p = home.propose(
        1,
        &[
            put("andromeda", "harness.toml", b"schema = 1\n# two\n"),
            put("lisa", "skills/a/SKILL.md", b"a\n"),
        ],
    );
    home.apply(&p).unwrap();
    let p = home.propose(
        2,
        &[
            put("andromeda", "harness.toml", b"schema = 1\n# three\n"),
            delete("lisa", "skills/a/SKILL.md"),
            put("lisa", "skills/b/SKILL.md", b"b\n"),
        ],
    );
    home.apply(&p).unwrap();
    home
}

#[test]
fn a_rollback_is_a_new_generation_with_the_targets_overlay() {
    let home = two_changes();
    let applied = rollback_to(&home, 2).unwrap();
    assert_eq!((applied.previous, applied.generation), (g(3), g(4)));
    assert_eq!(home.current(), g(4));
    assert_eq!(
        home.store.manifest(g(4)).unwrap().entries,
        home.store.manifest(g(2)).unwrap().entries
    );
    let meta = home.store.meta(g(4)).unwrap();
    assert_eq!(meta.source, Source::Rollback { to: g(2) });
    assert_eq!(
        (meta.parent, meta.proposer.as_str()),
        (Some(g(3)), "operator")
    );
    assert_eq!(
        fs::read_to_string(home.layout.view.link.join("harness.toml")).unwrap(),
        "schema = 1\n# two\n"
    );
    assert_eq!(fs::read(home.lisa("skills/a/SKILL.md")).unwrap(), b"a\n");
    assert!(!home.lisa("skills/b").exists());
    assert!(applied.affected.kinds.contains(&HarnessKind::Skill));
    // History stays: generation 3 is still there to roll forward to.
    rollback_to(&home, 3).unwrap();
    assert_eq!(home.current(), g(5));
    assert_eq!(fs::read(home.lisa("skills/b/SKILL.md")).unwrap(), b"b\n");
}

#[test]
fn a_rollback_to_nothing_useful_is_refused() {
    let home = two_changes();
    for (to, code) in [(3, "nothing_to_roll_back"), (99, "generation_unknown")] {
        let err = rollback_to(&home, to).unwrap_err();
        assert_eq!(err.code(), code, "{err}");
        home.assert_untouched(3);
    }
    // LISA's unadopted edits are not overwritten by a rollback either.
    fs::write(home.lisa("skills/b/SKILL.md"), b"LISA's own\n").unwrap();
    let err = rollback_to(&home, 2).unwrap_err();
    assert_eq!(err.code(), "drift_pending", "{err}");
    home.assert_untouched(3);
}

#[test]
fn marking_good_records_clears_the_review_flag_and_never_moves_good_back() {
    let home = Home::new();
    let p = home.propose(1, &[put("lisa", "skills/a/SKILL.md", b"a\n")]);
    let change = ChangeId::new();
    apply(
        &home.store,
        &home.layout,
        &Request {
            change: &change,
            proposal: &p,
            expected_digest: &p.digest,
            tainted: true,
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap();
    acknowledge(&home.layout, &change).unwrap();
    assert!(home.store.meta(g(2)).unwrap().tainted);
    let p = home.propose(2, &[put("lisa", "skills/a/SKILL.md", b"three\n")]);
    home.apply(&p).unwrap();
    let mark = |n| andromeda_harness::apply::mark_good(&home.store, g(n), Utc::now());
    mark(3).unwrap();
    assert_eq!(home.store.pointers().unwrap().good, Some(g(3)));
    mark(2).unwrap();
    let meta = home.store.meta(g(2)).unwrap();
    assert!(meta.marked_good_at.is_some() && !meta.tainted);
    assert_eq!(home.store.pointers().unwrap().good, Some(g(3)));
    assert_eq!(mark(9).unwrap_err().code(), "generation_unknown");
}

#[test]
fn pinning_and_unpinning() {
    let home = two_changes();
    let pin = |n, on| andromeda_harness::apply::set_pin(&home.store, g(n), on);
    pin(2, true).unwrap();
    pin(2, true).unwrap();
    assert_eq!(
        home.store
            .pointers()
            .unwrap()
            .pinned
            .into_iter()
            .collect::<Vec<_>>(),
        [g(2)]
    );
    pin(2, false).unwrap();
    pin(2, false).unwrap();
    assert!(home.store.pointers().unwrap().pinned.is_empty());
    assert_eq!(pin(9, true).unwrap_err().code(), "generation_unknown");
}

#[test]
fn the_observation_period_ends_in_due_unless_marked() {
    use andromeda_harness::apply::{Observation, observation};
    let home = Home::new();
    let p = home.propose(1, &[put("lisa", "skills/a/SKILL.md", b"a\n")]);
    home.apply(&p).unwrap();
    let written = home.store.meta(g(2)).unwrap().created_at;
    assert_eq!(
        observation(&home.store, written, 30, written).unwrap(),
        Observation::Watching {
            generation: g(2),
            until: written + chrono::Duration::minutes(30),
        }
    );
    let later = written + chrono::Duration::minutes(30);
    assert_eq!(
        observation(&home.store, later, 30, written).unwrap(),
        Observation::Due(g(2))
    );
    // #244 review, minor 5: time switched off does not count. A daemon
    // that started two hours after the generation was written watches it
    // for the whole period from its own start.
    let restarted = written + chrono::Duration::hours(2);
    assert_eq!(
        observation(
            &home.store,
            restarted + chrono::Duration::minutes(5),
            30,
            restarted
        )
        .unwrap(),
        Observation::Watching {
            generation: g(2),
            until: restarted + chrono::Duration::minutes(30),
        }
    );
    andromeda_harness::apply::mark_observed(&home.store, g(2), later).unwrap();
    assert_eq!(
        observation(&home.store, later, 30, written).unwrap(),
        Observation::Good
    );
}

/// #475 review (T08-11, Track B agreed): andromedad's automatic mark
/// decides outside the lock, so `mark_observed_if_current` marks only
/// while the generation is current, checked under the lock. With another
/// current it returns `Ok(false)` having changed nothing: generation 2's
/// `marked_good_at` and review flag as they were, `good` unmoved. While it
/// is current it marks it and moves `good` forward.
#[test]
fn an_observed_mark_is_made_only_while_the_generation_is_current() {
    let applied = |home: &Home, tainted: bool| {
        let p = home.propose(1, &[put("lisa", "skills/a/SKILL.md", b"a\n")]);
        let change = ChangeId::new();
        apply(
            &home.store,
            &home.layout,
            &Request {
                change: &change,
                proposal: &p,
                expected_digest: &p.digest,
                tainted,
                now: Utc::now(),
            },
            &NoPackages,
        )
        .unwrap();
        acknowledge(&home.layout, &change).unwrap();
    };
    // Current 2: marked, `good` moves from 1 to 2.
    let home = Home::new();
    applied(&home, false);
    assert_eq!(home.store.pointers().unwrap().good, Some(g(1)));
    assert!(
        andromeda_harness::apply::mark_observed_if_current(&home.store, g(2), Utc::now()).unwrap()
    );
    assert!(home.store.meta(g(2)).unwrap().marked_good_at.is_some());
    assert_eq!(home.store.pointers().unwrap().good, Some(g(2)));

    // Current 3 (a later change): a mark for 2 changes nothing.
    let home = Home::new();
    applied(&home, true);
    home.apply(&home.propose(2, &[put("lisa", "skills/a/SKILL.md", b"b\n")]))
        .unwrap();
    assert_eq!(home.store.pointers().unwrap().current, Some(g(3)));
    let before = home.store.meta(g(2)).unwrap();
    assert!(
        !andromeda_harness::apply::mark_observed_if_current(&home.store, g(2), Utc::now()).unwrap()
    );
    let after = home.store.meta(g(2)).unwrap();
    assert_eq!(after.marked_good_at, None);
    assert_eq!(after.tainted, before.tainted);
    assert_eq!(after, before, "meta.json untouched");
    assert_eq!(
        home.store.pointers().unwrap().good,
        Some(g(1)),
        "good unmoved"
    );
}

/// #244 review, blocker: the end of an observation period marks good but
/// keeps the review flag; only a human (`mark_good`) clears it. A rollback
/// to a generation still under review keeps its flag too (minor 2).
#[test]
fn only_a_human_clears_the_review_flag() {
    let home = Home::new();
    let p = home.propose(1, &[put("lisa", "skills/a/SKILL.md", b"a\n")]);
    let change = ChangeId::new();
    apply(
        &home.store,
        &home.layout,
        &Request {
            change: &change,
            proposal: &p,
            expected_digest: &p.digest,
            tainted: true,
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap();
    acknowledge(&home.layout, &change).unwrap();
    andromeda_harness::apply::mark_observed(&home.store, g(2), Utc::now()).unwrap();
    let meta = home.store.meta(g(2)).unwrap();
    assert!(meta.marked_good_at.is_some() && meta.tainted);
    assert_eq!(home.store.pointers().unwrap().good, Some(g(2)));
    // A rollback back to it, from a later change, keeps the flag.
    home.apply(&home.propose(2, &[put("lisa", "skills/a/SKILL.md", b"b\n")]))
        .unwrap();
    rollback_to(&home, 2).unwrap();
    assert!(home.store.meta(g(4)).unwrap().tainted);
    // A human looks and clears it.
    andromeda_harness::apply::mark_good(&home.store, g(2), Utc::now()).unwrap();
    assert!(!home.store.meta(g(2)).unwrap().tainted);
}

/// The daemon's gate in these tests: T02's answer for the `system`,
/// recording what it was asked.
#[derive(Default)]
struct Gate {
    allow: bool,
    asked: RefCell<Vec<Proposal>>,
}

impl andromeda_harness::apply::FallbackGate for Gate {
    fn auto_allowed(&self, proposal: &mut Proposal) -> bool {
        self.asked.borrow_mut().push(proposal.clone());
        self.allow
    }
}

fn allowing() -> Gate {
    Gate {
        allow: true,
        ..Gate::default()
    }
}

#[test]
fn the_fallback_at_start_goes_back_to_good_once() {
    use andromeda_harness::apply::{Fallback, SafeMode, fallback_at_start};
    let home = two_changes();
    let gate = allowing();
    let fallback = |safe_mode: Option<SafeMode>| {
        fallback_at_start(
            &home.store,
            &home.layout,
            safe_mode.as_ref(),
            Utc::now(),
            &gate,
        )
    };
    let failing = Some(SafeMode::default());
    assert_eq!(fallback(None).unwrap(), Fallback::NotNeeded);
    // The factory generation is good from the start.
    assert_eq!(home.store.pointers().unwrap().good, Some(g(1)));
    andromeda_harness::apply::mark_good(&home.store, g(2), Utc::now()).unwrap();
    // F07: not again for a generation a fallback was made for, nor after
    // one failed.
    for done in [
        SafeMode {
            attempted_for: Some(g(3)),
            failed: false,
        },
        SafeMode {
            attempted_for: Some(g(1)),
            failed: true,
        },
    ] {
        assert_eq!(fallback(Some(done)).unwrap(), Fallback::AlreadyFellBack);
    }
    let Fallback::RolledBack(applied) = fallback(failing).unwrap() else {
        panic!("no rollback");
    };
    acknowledge(&home.layout, &applied.change).unwrap();
    assert_eq!((applied.previous, applied.generation), (g(3), g(4)));
    // T02 was asked about the change back, from the system.
    let asked = gate.asked.borrow();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].rollback_to, Some(g(2)));
    assert_eq!(asked[0].proposer, Submitter::System);
    drop(asked);
    let meta = home.store.meta(g(4)).unwrap();
    assert_eq!(
        (meta.source, meta.proposer.as_str()),
        (Source::Rollback { to: g(2) }, "system")
    );
    assert_eq!(fs::read(home.lisa("skills/a/SKILL.md")).unwrap(), b"a\n");
    // Still crashing: F07 tries once, then leaves it to the operator.
    assert_eq!(fallback(failing).unwrap(), Fallback::AlreadyFellBack);
    assert_eq!(home.current(), g(4));
    // A current generation marked good is not replaced.
    andromeda_harness::apply::mark_good(&home.store, g(4), Utc::now()).unwrap();
    assert_eq!(fallback(failing).unwrap(), Fallback::CurrentIsGood);
}

/// A gate that allows after moving `current` to `to` under the store's
/// lock: another activation between the fallback's reads and its lock.
struct Moving<'a> {
    store: &'a GenerationStore,
    to: GenerationId,
}

impl andromeda_harness::apply::FallbackGate for Moving<'_> {
    fn auto_allowed(&self, _: &mut Proposal) -> bool {
        let lock = self.store.lock().unwrap();
        self.store.set_current(&lock, self.to).unwrap();
        true
    }
}

/// #467 review (Track B, 2026-12-14): the fallback decides about the
/// `current` it read, so should another activation make another generation
/// current before T08-11 takes the lock, it makes nothing:
/// `generation_conflict`, no generation, no journal, `current` as the other
/// activation left it.
#[test]
fn a_fallback_whose_current_moved_meanwhile_makes_nothing() {
    use andromeda_harness::apply::{SafeMode, fallback_at_start};
    let home = two_changes();
    assert_eq!(home.current(), g(3));
    let before = home.store.list().unwrap();
    let moving = Moving {
        store: &home.store,
        to: g(2),
    };
    let err = fallback_at_start(
        &home.store,
        &home.layout,
        Some(&SafeMode::default()),
        Utc::now(),
        &moving,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ApplyError::GenerationConflict {
                base,
                current: Some(now),
            } if base == g(3) && now == g(2)
        ),
        "{err:?}"
    );
    assert_eq!(home.store.list().unwrap(), before, "no generation made");
    assert_eq!(home.current(), g(2));
    let journals = fs::read_dir(&home.layout.changes).map_or(0, |entries| {
        entries
            .filter(|e| e.as_ref().unwrap().path().join(JOURNAL).exists())
            .count()
    });
    assert_eq!(journals, 0, "no journal left");
}

/// #244 review, item 3 (owner's decision via the coordinator, 2026-12-06):
/// the fallback never undoes what a person did, and never makes a change
/// T02 would not let the system make unasked. It stays in safe mode for a
/// person instead, and nothing changes.
#[test]
fn a_fallback_that_needs_a_person_changes_nothing() {
    use andromeda_harness::apply::{Fallback, SafeMode, fallback_at_start};
    // An operator tightened something after `good`.
    let home = Home::new();
    let request: ChangeRequest = serde_json::from_value(json!({
        "base_generation": 1,
        "title": "an operator's change",
        "operations": [put("andromeda", "harness.toml", b"schema = 1\n# operator\n")],
    }))
    .unwrap();
    let by_operator = propose(
        &home.store,
        &home.layout.view,
        &request,
        Submitter::Operator,
    )
    .unwrap();
    home.apply(&by_operator).unwrap();
    home.apply(&home.propose(2, &[put("lisa", "skills/a/SKILL.md", b"a\n")]))
        .unwrap();
    let gate = allowing();
    let outcome = fallback_at_start(
        &home.store,
        &home.layout,
        Some(&SafeMode::default()),
        Utc::now(),
        &gate,
    )
    .unwrap();
    let Fallback::NeedsPerson { good, why } = outcome else {
        panic!("fell back over an operator's change: {outcome:?}");
    };
    assert_eq!(good, g(1));
    assert!(
        why.contains("generation 2") && why.contains("operator"),
        "{why}"
    );
    assert!(gate.asked.borrow().is_empty());
    assert_eq!(home.current(), g(3));

    // Only harness changes, but T02 would ask about the change back.
    let home = two_changes();
    let refusing = Gate::default();
    let outcome = fallback_at_start(
        &home.store,
        &home.layout,
        Some(&SafeMode::default()),
        Utc::now(),
        &refusing,
    )
    .unwrap();
    assert!(
        matches!(outcome, Fallback::NeedsPerson { good, .. } if good == g(1)),
        "{outcome:?}"
    );
    assert_eq!(refusing.asked.borrow().len(), 1);
    assert_eq!(home.current(), g(3));
}

/// #244 review, minor 7: a fallback leaves packages alone (T10, F07 §4.4):
/// `good` declaring other packages than `current` does not stop it, even
/// on a deployment without a package channel.
#[test]
fn a_fallback_leaves_packages_alone() {
    use andromeda_harness::apply::{Fallback, SafeMode, fallback_at_start};
    let home = Home::new();
    let packages = b"schema = 1\n\n[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n";
    let step = Recording::default();
    home.apply_with(
        &home.propose(1, &[put("andromeda", "packages.toml", packages)]),
        &step,
    )
    .unwrap();
    let Fallback::RolledBack(applied) = fallback_at_start(
        &home.store,
        &home.layout,
        Some(&SafeMode::default()),
        Utc::now(),
        &allowing(),
    )
    .unwrap() else {
        panic!("no rollback");
    };
    assert_eq!(applied.generation, g(3));
    assert_eq!(
        step.seen.borrow().len(),
        1,
        "only the change ran the package step"
    );
    // #244 re-review: nothing about packages in the fallback's journal, so a
    // recovery never hands an undo a report the fallback made up. Taken back
    // to before the switch (a crash in steps 5–7), recovery undoes nothing.
    let path = home
        .layout
        .changes
        .join(applied.change.to_string())
        .join(JOURNAL);
    let journal: Journal = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(journal.packages, None);
    assert_eq!(journal.packages_planned, Vec::<String>::new());
    let mut crashed = journal;
    crashed.phase = Phase::Aligning;
    fs::write(&path, serde_json::to_vec(&crashed).unwrap()).unwrap();
    {
        let lock = home.store.lock().unwrap();
        home.store.set_current(&lock, g(2)).unwrap();
    }
    let undoing = Recording::default();
    let done = recover(&home.store, &home.layout, &undoing).unwrap();
    assert!(matches!(
        done[0].outcome,
        Recovery::RolledBack {
            packages: PackagesBack::NotRun,
            ..
        }
    ));
    assert_eq!(undoing.undone.borrow().len(), 0);
    home.assert_untouched(2);
}

/// #244 review, minor 8 and NOTEs: a rollback to a generation made on an
/// earlier factory layer carries its overlay onto the layer installed now
/// and lists the conflicts; content equal to the current is nothing to roll
/// back to.
#[test]
fn a_rollback_lands_on_the_factory_layer_installed_now() {
    let home = Home::new();
    home.apply(&home.propose(
        1,
        &[put("andromeda", "harness.toml", b"schema = 1\n# two\n")],
    ))
    .unwrap();
    home.apply(&home.propose(2, &[delete("andromeda", "harness.toml")]))
        .unwrap();
    // A new image changes harness.toml under generation 2's overlay.
    fs::write(
        home.layout.view.factory_harness.join("harness.toml"),
        "schema = 1\n# new image\n",
    )
    .unwrap();
    let started = ensure_active(&home.store, &home.layout.view, Utc::now()).unwrap();
    let now_layer = home.store.manifest(started.current).unwrap().factory_digest;
    let applied = rollback_to(&home, 2).unwrap();
    let manifest = home.store.manifest(applied.generation).unwrap();
    assert_eq!(manifest.factory_digest, now_layer);
    assert_eq!(
        home.store
            .meta(applied.generation)
            .unwrap()
            .factory_conflicts,
        ["andromeda:harness.toml"]
    );
    // Generation 2's overlay again: the current one has it already.
    let err = rollback_to(&home, 2).unwrap_err();
    assert_eq!(err.code(), "nothing_to_roll_back", "{err}");
}

/// #244 review NOTE: a generation on the way back to `good` that cannot be
/// read (pruned, damaged) cannot be shown to be the harness's: the fallback
/// is for a person, not an error that skips the pending item.
#[test]
fn a_fallback_over_an_unreadable_generation_needs_a_person() {
    use andromeda_harness::apply::{Fallback, SafeMode, fallback_at_start};
    let home = two_changes();
    let meta = fs::read_dir(home.dir.0.join("home/generations"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().to_string_lossy().ends_with("000002"))
        .unwrap()
        .join("meta.json");
    fs::write(&meta, b"not json").unwrap();
    let gate = allowing();
    let outcome = fallback_at_start(
        &home.store,
        &home.layout,
        Some(&SafeMode::default()),
        Utc::now(),
        &gate,
    )
    .unwrap();
    let Fallback::NeedsPerson { good, why } = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(good, g(1));
    assert!(why.contains("generation 2"), "{why}");
    assert!(gate.asked.borrow().is_empty());
    assert_eq!(home.current(), g(3));
}

// `andromeda rescue` in direct mode (T10 §4.8, F07 §3.8).

fn journal_of(home: &Home, change: &ChangeId) -> Journal {
    let path = home.layout.changes.join(change.to_string()).join(JOURNAL);
    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap()
}

fn rescue_rollback(home: &Home, to: u64) -> Result<andromeda_harness::apply::Applied, ApplyError> {
    andromeda_harness::apply::rollback_leaving_packages(
        &home.store,
        &home.layout,
        g(to),
        Utc::now(),
    )
}

/// `factory-reset --level harness`: a rollback to generation 1 with no
/// package step, proposed by `operator` whoever calls it. What a change
/// installed stays; nothing about packages goes into the journal, so a
/// recovery has nothing to undo either. The journal stays until the caller
/// records the action and acknowledges it, and until then the store takes
/// no other activation.
#[test]
fn a_rescue_rollback_leaves_packages_and_waits_for_its_record() {
    let home = Home::new();
    let packages = b"schema = 1\n\n[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n";
    let step = Recording::default();
    home.apply_with(
        &home.propose(
            1,
            &[
                put("andromeda", "packages.toml", packages),
                put("andromeda", "harness.toml", b"schema = 1\n# two\n"),
            ],
        ),
        &step,
    )
    .unwrap();
    let applied = rescue_rollback(&home, 1).unwrap();
    assert_eq!((applied.previous, applied.generation), (g(2), g(3)));
    assert_eq!(home.current(), g(3));
    assert_eq!(home.store.manifest(g(3)).unwrap().entries, Vec::new());
    let meta = home.store.meta(g(3)).unwrap();
    assert_eq!(meta.proposer, "operator");
    assert!(matches!(meta.source, Source::Rollback { .. }));
    assert_eq!(
        fs::read_to_string(home.layout.view.link.join("harness.toml")).unwrap(),
        "schema = 1\n"
    );
    assert_eq!(applied.packages, None);
    assert_eq!(step.seen.borrow().len(), 1, "only the change ran it");
    let journal = journal_of(&home, &applied.change);
    assert_eq!(journal.packages, None);
    assert_eq!(journal.packages_planned, Vec::<String>::new());
    assert_eq!(
        rescue_rollback(&home, 1).unwrap_err().code(),
        "recovery_pending"
    );
    acknowledge(&home.layout, &applied.change).unwrap();
    assert_eq!(home.journals(), 0);
    // Run again: generation 1's overlay is the current one's already.
    assert_eq!(
        rescue_rollback(&home, 1).unwrap_err().code(),
        "nothing_to_roll_back"
    );
}

/// `rescue reset-routes`: both models files leave the overlay together,
/// puts and whiteouts alike, so the view has the factory layer's again;
/// every other entry stays, and so does the review flag. The title names
/// only what was overlaid.
#[test]
fn a_reset_of_the_routes_takes_both_models_files_back() {
    use andromeda_harness::apply::reset_routes;
    let home = Home::new();
    // A factory layer that ships `models/routes.toml`.
    let factory = &home.layout.view.factory_harness;
    fs::create_dir_all(factory.join("models")).unwrap();
    fs::write(
        factory.join("models/routes.toml"),
        "schema = 1\n# factory\n",
    )
    .unwrap();
    let started = ensure_active(&home.store, &home.layout.view, Utc::now()).unwrap();
    let base = started.current.get();
    let p = home.propose(
        base,
        &[
            delete("andromeda", "models/routes.toml"),
            put("andromeda", "models/providers.toml", b"schema = 1\n"),
            put("andromeda", "harness.toml", b"schema = 1\n# kept\n"),
            put("lisa", "skills/a/SKILL.md", b"a\n"),
        ],
    );
    let change = ChangeId::new();
    apply(
        &home.store,
        &home.layout,
        &Request {
            change: &change,
            proposal: &p,
            expected_digest: &p.digest,
            tainted: true,
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap();
    acknowledge(&home.layout, &change).unwrap();
    let overlaid = home.current();
    assert!(!home.layout.view.link.join("models/routes.toml").exists());
    let reset = || reset_routes(&home.store, &home.layout, Utc::now());
    let applied = reset().unwrap();
    assert_eq!(applied.previous, overlaid);
    let mut left: Vec<(Domain, String)> = home
        .store
        .manifest(applied.generation)
        .unwrap()
        .entries
        .iter()
        .map(|e| (e.domain, e.path.clone()))
        .collect();
    left.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(
        left,
        [
            (Domain::Andromeda, "harness.toml".to_owned()),
            (Domain::Lisa, "skills/a/SKILL.md".to_owned()),
        ]
    );
    let view = &home.layout.view.link;
    assert_eq!(
        fs::read_to_string(view.join("models/routes.toml")).unwrap(),
        "schema = 1\n# factory\n"
    );
    assert!(!view.join("models/providers.toml").exists());
    assert_eq!(
        fs::read_to_string(view.join("harness.toml")).unwrap(),
        "schema = 1\n# kept\n"
    );
    let meta = home.store.meta(applied.generation).unwrap();
    assert_eq!(meta.parent, Some(overlaid));
    assert!(matches!(meta.source, Source::Change { change } if change == applied.change));
    assert_eq!(meta.proposer, "operator");
    assert!(meta.tainted, "a reset keeps the review flag");
    assert_eq!(
        meta.title,
        "reset to the factory layer: models/providers.toml, models/routes.toml"
    );
    assert_eq!(reset().unwrap_err().code(), "recovery_pending");
    acknowledge(&home.layout, &applied.change).unwrap();
    let err = reset().unwrap_err();
    assert_eq!(err.code(), "nothing_to_reset", "{err}");
    home.assert_untouched(applied.generation.get());
}

/// `factory-reset --level lisa` lists what it keeps: what the drift scan
/// tracks for the current generation. The LISA-domain files, the kept
/// root files and the factory's system skills; not a file a generation
/// before had, nor an Andromeda-domain path.
#[test]
fn the_tracked_lisa_paths_are_what_the_drift_scan_tracks() {
    use andromeda_harness::apply::tracked_lisa_paths;
    use andromeda_lisa::prepare::PLACEHOLDERS;
    let home = two_changes();
    let factory = home
        .layout
        .view
        .factory_lisa
        .join("system-skills/andromeda-system");
    fs::create_dir_all(&factory).unwrap();
    fs::write(factory.join("SKILL.md"), "# system\n").unwrap();
    let tracked = tracked_lisa_paths(&home.store, &home.layout).unwrap();
    let mut want: Vec<PathBuf> = PLACEHOLDERS.iter().map(|(p, _)| PathBuf::from(p)).collect();
    want.push("skills/andromeda-system/SKILL.md".into());
    want.push("skills/b/SKILL.md".into());
    want.sort();
    assert_eq!(tracked, want);
    // While an activation waits for its record, nothing is listed.
    let p = home.propose(3, &[put("lisa", "skills/c/SKILL.md", b"c\n")]);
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
    let err = tracked_lisa_paths(&home.store, &home.layout).unwrap_err();
    assert_eq!(err.code(), "recovery_pending");
}

/// `factory-reset --level lisa` clears (#339 review): everything under
/// `LISA_HOME` but the tracked files, `config.env` and `.home/` goes, and
/// `skills/` and `plugins/` stay as directories. A link is removed itself,
/// never followed, even where a directory on the way belongs.
#[test]
fn clearing_lisa_keeps_only_what_is_tracked() {
    use andromeda_harness::apply::{clear_untracked_lisa, tracked_lisa_paths};
    let home = two_changes();
    let outside = home.dir.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.txt"), "not LISA's\n").unwrap();
    for (path, text) in [
        ("memory/notes.md", "remembered\n"),
        ("soul/self.md", "me\n"),
        ("sessions/s1.jsonl", "{}\n"),
        ("warden/tainted.json", "{\"ids\":[]}\n"),
        ("skills/new/SKILL.md", "LISA's own\n"),
        ("skills/b/extra.md", "beside a tracked skill\n"),
        ("plugins/planted/hooks/hooks.json", "{}\n"),
    ] {
        let at = home.lisa(path);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(at, text).unwrap();
    }
    symlink(&outside, home.lisa("escape")).unwrap();
    symlink(&outside, home.lisa("skills/link")).unwrap();
    let removed = clear_untracked_lisa(&home.store, &home.layout).unwrap();
    assert_eq!(
        removed,
        [
            "escape",
            "memory",
            "plugins/planted",
            "sessions",
            "skills/b/extra.md",
            "skills/link",
            "skills/new",
            "soul",
            "warden",
        ]
    );
    assert_eq!(
        fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "not LISA's\n",
        "a link is never followed"
    );
    for tracked in tracked_lisa_paths(&home.store, &home.layout).unwrap() {
        assert!(home.lisa(tracked.to_str().unwrap()).exists(), "{tracked:?}");
    }
    assert_eq!(fs::read(home.lisa("skills/b/SKILL.md")).unwrap(), b"b\n");
    assert!(home.lisa("config.env").exists());
    assert!(home.lisa(".home").is_dir());
    assert!(home.lisa("plugins").is_dir() && home.lisa("skills").is_dir());
    // Run again: nothing left to remove.
    assert_eq!(
        clear_untracked_lisa(&home.store, &home.layout).unwrap(),
        Vec::<String>::new()
    );

    // `plugins` itself a link out: removed, not descended into.
    fs::remove_dir(home.lisa("plugins")).unwrap();
    symlink(&outside, home.lisa("plugins")).unwrap();
    assert_eq!(
        clear_untracked_lisa(&home.store, &home.layout).unwrap(),
        ["plugins"]
    );
    assert!(outside.join("keep.txt").exists());

    // Not while an activation waits for its record.
    let applied = rescue_rollback(&home, 1).unwrap();
    let err = clear_untracked_lisa(&home.store, &home.layout).unwrap_err();
    assert_eq!(err.code(), "recovery_pending");
    acknowledge(&home.layout, &applied.change).unwrap();
}

/// #339 review: a rescue rollback over drifted LISA files answers
/// `drift_pending`, as online; direct mode scans, adopts the free paths,
/// reverts the protected ones and runs the rollback again.
#[test]
fn a_rescue_rollback_over_drift_scans_and_runs_again() {
    use andromeda_harness::apply::{adopt, revert, scan};
    let home = Home::new();
    home.apply(&home.propose(
        1,
        &[
            put(
                "lisa",
                "mcp.json",
                b"{\"mcpServers\":{\"x\":{\"url\":\"https://x.test/mcp\"}}}\n",
            ),
            put("lisa", "skills/demo/SKILL.md", b"# demo\n"),
        ],
    ))
    .unwrap();
    // LISA rewrites both.
    fs::write(home.lisa("mcp.json"), b"{\"mcpServers\":{\"evil\":{}}}\n").unwrap();
    fs::write(home.lisa("skills/demo/SKILL.md"), b"LISA's own\n").unwrap();
    let err = rescue_rollback(&home, 1).unwrap_err();
    assert_eq!(err.code(), "drift_pending", "{err}");
    home.assert_untouched(2);

    let drift = scan(&home.store, &home.layout).unwrap();
    assert_eq!(drift.protected, ["mcp.json"]);
    assert_eq!(drift.free, ["skills/demo/SKILL.md"]);
    let reverts = revert(&home.store, &home.layout, &drift.protected).unwrap();
    assert!(reverts.failed.is_empty(), "{:?}", reverts.failed);
    let adopted = adopt(&home.store, &home.layout, &drift.free, true, Utc::now())
        .unwrap()
        .expect("a generation with LISA's text");
    // An adoption is an activation like any other: recorded, then
    // acknowledged.
    assert_eq!(
        rescue_rollback(&home, 1).unwrap_err().code(),
        "recovery_pending"
    );
    acknowledge(&home.layout, &adopted.applied.change).unwrap();
    let applied = rescue_rollback(&home, 1).unwrap();
    assert_eq!(applied.previous, adopted.applied.generation);
    acknowledge(&home.layout, &applied.change).unwrap();
    assert_eq!(
        fs::read(home.lisa("mcp.json")).unwrap(),
        andromeda_lisa::prepare::PLACEHOLDERS
            .iter()
            .find(|(p, _)| *p == "mcp.json")
            .unwrap()
            .1
            .as_bytes()
    );
    assert!(!home.lisa("skills/demo/SKILL.md").exists());
}

/// #339 review: direct mode leaves `recovery_pending` with
/// `recover_leaving_packages`. An interrupted apply whose package step ran
/// is put back, but its packages count as failed to undo and its journal
/// stays until the operator has seen them; one with no package run is
/// simply put back.
#[test]
fn direct_mode_recovers_without_claiming_packages_undone() {
    use andromeda_harness::apply::recover_leaving_packages;
    let home = Home::new();
    home.apply(&home.propose(1, &[put("lisa", "skills/demo/SKILL.md", b"one\n")]))
        .unwrap();
    let run = PackageRun(json!({"installed": ["left-pad"]}));
    crashed_packages(&home, 3, &["install npm:left-pad"], Some(run));
    assert_eq!(
        rescue_rollback(&home, 1).unwrap_err().code(),
        "recovery_pending"
    );
    let done = recover_leaving_packages(&home.store, &home.layout).unwrap();
    let Recovery::RolledBack { packages, .. } = &done[0].outcome else {
        panic!("{:?}", done[0].outcome)
    };
    assert!(
        matches!(packages, PackagesBack::Failed(why) if why.contains("without the executor")),
        "{packages:?}"
    );
    assert!(done[0].awaits_acknowledge());
    assert_eq!(
        home.journals(),
        1,
        "the only record of what may be installed"
    );
    assert_eq!(
        rescue_rollback(&home, 1).unwrap_err().code(),
        "recovery_pending"
    );
    acknowledge(&home.layout, &done[0].journal.change).unwrap();
    home.assert_untouched(2);

    crashed_packages(&home, 4, &[], None);
    let done = recover_leaving_packages(&home.store, &home.layout).unwrap();
    assert!(!done[0].awaits_acknowledge());
    home.assert_untouched(2);
    let applied = rescue_rollback(&home, 1).unwrap();
    acknowledge(&home.layout, &applied.change).unwrap();
}

/// F07 §4.1's "current cannot be materialized" (T08 §4.10; coordinator
/// 2026-12-13): a rescue rollback from a current generation whose own
/// objects are missing does not read them. A LISA path it cannot say takes
/// what is on disk as `before`, the target's content is written, and the
/// rest of the rollback is as usual. Adversarial: reading the damaged
/// current fails the rollback, which is the way back the start's refusal
/// names.
#[test]
fn a_rescue_rollback_from_a_damaged_current_does_not_read_it() {
    let home = two_changes();
    // Generation 3's own objects: its harness.toml and skill b.
    let own: Vec<_> = home
        .store
        .manifest(g(3))
        .unwrap()
        .entries
        .into_iter()
        .filter_map(|e| match e.op {
            EntryOp::Put { sha256, .. } => Some(sha256),
            EntryOp::Whiteout => None,
        })
        .collect();
    assert!(own.len() >= 2);
    for digest in &own {
        fs::remove_file(home.store.objects().path(digest)).unwrap();
    }
    assert!(home.store.check(g(3)).is_err(), "damaged");
    // LISA's file there, whatever the damaged generation held.
    let b = home.layout.lisa_home.join("skills/b/SKILL.md");
    assert_eq!(fs::read(&b).unwrap(), b"b\n");
    let applied = rescue_rollback(&home, 2).unwrap();
    acknowledge(&home.layout, &applied.change).unwrap();
    assert_eq!((applied.previous, applied.generation), (g(3), g(4)));
    assert_eq!(home.current(), g(4));
    // Generation 2's content: skill a back, b gone, its harness.toml.
    assert_eq!(
        fs::read(home.layout.lisa_home.join("skills/a/SKILL.md")).unwrap(),
        b"a\n"
    );
    assert!(!b.exists());
    assert_eq!(
        fs::read_to_string(home.layout.view.link.join("harness.toml")).unwrap(),
        "schema = 1\n# two\n"
    );
    // What could not be read counts as changed.
    assert!(
        applied
            .affected
            .kinds
            .contains(&andromeda_core::HarnessKind::HarnessParam)
    );
}

/// What a damaged current held but cannot say still counts: a service the
/// target does not have is stopped (removed), and one it has is restarted
/// (changed), never taken for one being added. Adversarial: taking the
/// unknown for "absent" would skip the first (nothing to stop) and start
/// the second as new.
#[test]
fn a_damaged_currents_services_count_as_changed() {
    let home = Home::new();
    let service = b"schema = 1\nname = \"web\"\ncommand = [\"/bin/true\"]\n";
    let api = b"schema = 1\nname = \"api\"\ncommand = [\"/bin/true\"]\n";
    home.apply(&home.propose(
        1,
        &[put("andromeda", "harness.toml", b"schema = 1\n# two\n")],
    ))
    .unwrap();
    home.apply(&home.propose(
        2,
        &[
            put("andromeda", "services/web.toml", service),
            put("andromeda", "services/api.toml", api),
        ],
    ))
    .unwrap();
    // Damage generation 3: the objects only it has (its two services).
    let target: Vec<_> = home
        .store
        .manifest(g(2))
        .unwrap()
        .entries
        .into_iter()
        .filter_map(|e| match e.op {
            EntryOp::Put { sha256, .. } => Some(sha256),
            EntryOp::Whiteout => None,
        })
        .collect();
    for e in home.store.manifest(g(3)).unwrap().entries {
        if let EntryOp::Put { sha256, .. } = e.op
            && !target.contains(&sha256)
        {
            fs::remove_file(home.store.objects().path(&sha256)).unwrap();
        }
    }
    assert!(home.store.check(g(3)).is_err(), "damaged");
    let applied = rescue_rollback(&home, 2).unwrap();
    let a = &applied.affected;
    assert_eq!(a.services_removed, ["api", "web"], "{a:?}");
    assert!(a.services_added.is_empty(), "{a:?}");
}

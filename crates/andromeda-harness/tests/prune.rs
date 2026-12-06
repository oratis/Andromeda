//! Cleanup (T08 §4.10, T08-15).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use andromeda_core::GenerationId;
use andromeda_harness::store::{
    Digest, Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, OBJECT_GRACE, Retention,
    Source, StoreError, tree_digest,
};
use chrono::{DateTime, TimeZone, Utc};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-prune-{}-{}",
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
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

fn day(d: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + chrono::Duration::days(i64::from(d))
}

/// Generations 1..=n, generation k created on day k, each putting a file
/// of its own content plus one shared object.
fn store_with(dir: &Dir, n: u64) -> GenerationStore {
    let store = GenerationStore::open(&dir.0.join("generations")).unwrap();
    let lock = store.lock().unwrap();
    let factory = tree_digest(&[]).unwrap();
    store.init_factory(&lock, &factory, day(1)).unwrap();
    for k in 2..=n {
        let own = format!("generation {k}");
        let entries = vec![
            Entry {
                domain: Domain::Andromeda,
                path: "own.txt".into(),
                op: EntryOp::Put {
                    sha256: store.objects().put(own.as_bytes()).unwrap(),
                    mode: 0o644,
                    size: own.len() as u64,
                },
            },
            Entry {
                domain: Domain::Andromeda,
                path: "shared.txt".into(),
                op: EntryOp::Put {
                    sha256: store.objects().put(b"shared").unwrap(),
                    mode: 0o644,
                    size: 6,
                },
            },
        ];
        let manifest = Manifest {
            generation: g(k),
            factory_digest: factory.clone(),
            entries,
        };
        let meta = Meta {
            generation: g(k),
            parent: Some(g(k - 1)),
            created_at: day(u32::try_from(k).unwrap()),
            source: Source::Drift {},
            proposer: "harness".into(),
            session: None,
            tainted: false,
            classification: None,
            title: String::new(),
            verify: None,
            factory_conflicts: Vec::new(),
            marked_good_at: None,
        };
        store.write(&lock, &manifest, &meta).unwrap();
    }
    store.set_current(&lock, g(n)).unwrap();
    store
}

/// Make every object look older than the grace at `now`.
fn age_objects(store: &GenerationStore, now: DateTime<Utc>) {
    let old = SystemTime::from(now) - OBJECT_GRACE - Duration::from_secs(60);
    for digest in store.objects().list().unwrap() {
        File::open(store.objects().path(&digest))
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
}

/// Beyond `keep`, or older than `keep_days`, a generation goes; `current`,
/// `good` and the pinned ones never do.
#[test]
fn old_generations_go_except_current_good_and_pinned() {
    let dir = Dir::new();
    let store = store_with(&dir, 8);
    let lock = store.lock().unwrap();
    store.set_pinned(&lock, &BTreeSet::from([g(3)])).unwrap();
    // good is 1 (the factory generation), current is 8.
    let pruned = store
        .prune(
            &lock,
            Retention {
                keep: 3,
                keep_days: 365,
            },
            day(10),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(pruned.generations, vec![g(2), g(4), g(5)]);
    assert_eq!(store.list().unwrap(), vec![g(1), g(3), g(6), g(7), g(8)]);
    // By age: on day 10, keep_days = 3 leaves days 7 and later.
    let pruned = store
        .prune(
            &lock,
            Retention {
                keep: 50,
                keep_days: 3,
            },
            day(10),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(pruned.generations, vec![g(6)]);
    assert_eq!(store.list().unwrap(), vec![g(1), g(3), g(7), g(8)]);
    // Numbers are still never reused.
    assert_eq!(store.next_id().unwrap(), g(9));
    // What is left still materializes.
    for generation in store.list().unwrap() {
        store.check(generation).unwrap();
    }
}

/// Objects nobody refers to any more go once older than the grace; shared
/// ones and fresh ones stay.
#[test]
fn unreferenced_objects_go_after_the_grace() {
    let dir = Dir::new();
    let store = store_with(&dir, 5);
    let lock = store.lock().unwrap();
    let fresh = store
        .objects()
        .put(b"staged by a change in flight")
        .unwrap();
    let pruned = store
        .prune(
            &lock,
            Retention {
                keep: 2,
                keep_days: 365,
            },
            day(6),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(pruned.generations, vec![g(2), g(3)]);
    assert_eq!(
        pruned.objects, 0,
        "every unreferenced object is still young"
    );
    age_objects(&store, day(6));
    let fresh_path = store.objects().path(&fresh);
    File::open(&fresh_path)
        .unwrap()
        .set_modified(SystemTime::from(day(6)))
        .unwrap();
    let pruned = store
        .prune(
            &lock,
            Retention {
                keep: 2,
                keep_days: 365,
            },
            day(6),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    // "generation 2" and "generation 3" were only in the pruned ones.
    assert_eq!(pruned.objects, 2);
    assert_eq!(pruned.bytes, 2 * "generation 2".len() as u64);
    let left: BTreeSet<Digest> = store.objects().list().unwrap().into_iter().collect();
    for kept in [
        Digest::of(b"shared"),
        Digest::of(b"generation 4"),
        Digest::of(b"generation 5"),
        fresh,
    ] {
        assert!(left.contains(&kept), "{kept}");
    }
    assert!(!left.contains(&Digest::of(b"generation 2")));
}

/// A crash leaves `.<n>.tmp` or `.<n>.pruned`; cleanup removes them.
#[test]
fn leftovers_of_interrupted_writes_go() {
    let dir = Dir::new();
    let store = store_with(&dir, 2);
    let root = dir.0.join("generations");
    fs::create_dir(root.join(".000003.tmp")).unwrap();
    // A generation renamed away by a cleanup that stopped there, and a
    // stray name of one that still exists.
    fs::create_dir(root.join(".000005.pruned")).unwrap();
    fs::create_dir(root.join(".000002.pruned")).unwrap();
    let lock = store.lock().unwrap();
    let pruned = store
        .prune(
            &lock,
            Retention {
                keep: 50,
                keep_days: 365,
            },
            day(3),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    // Generation 5 was on its way out: reported now, for its audit record.
    assert_eq!(pruned.generations, vec![g(5)]);
    assert!(!root.join(".000003.tmp").exists());
    assert!(!root.join(".000002.pruned").exists());
    assert!(!root.join(".000005.pruned").exists());
    assert!(matches!(store.meta(g(3)), Err(StoreError::NotFound(_))));
}

fn retention(keep: u32, keep_days: u32) -> Retention {
    Retention { keep, keep_days }
}

/// #217 review, blocker 1: the factory generation is never pruned, also
/// once `good` has moved past it (F07: `factory-reset --level harness`).
#[test]
fn the_factory_generation_is_never_pruned() {
    let dir = Dir::new();
    let store = store_with(&dir, 5);
    let lock = store.lock().unwrap();
    store.set_good(&lock, g(4)).unwrap();
    let pruned = store
        .prune(&lock, retention(1, 0), day(400), &BTreeSet::new())
        .unwrap();
    assert_eq!(pruned.generations, vec![g(2), g(3)]);
    assert_eq!(store.list().unwrap(), vec![g(1), g(4), g(5)]);
}

/// #217 review, blocker 2: content staged for a change that waits
/// (approval overnight, finished changes kept seven days) is a root; and
/// storing an old unreferenced object again starts its grace over.
#[test]
fn live_changes_and_restaged_objects_keep_their_content() {
    let dir = Dir::new();
    let store = store_with(&dir, 2);
    let lock = store.lock().unwrap();
    let pending = store.objects().put(b"staged for a pending change").unwrap();
    let restaged = store.objects().put(b"staged again").unwrap();
    let orphan = store.objects().put(b"nobody wants this").unwrap();
    let now = day(30);
    age_objects(&store, now);
    // The same content proposed again by a new change.
    let old = SystemTime::from(now) - OBJECT_GRACE - Duration::from_secs(60);
    File::open(store.objects().path(&restaged))
        .unwrap()
        .set_modified(old)
        .unwrap();
    assert_eq!(store.objects().put(b"staged again").unwrap(), restaged);
    // `put` renews the time with the wall clock: make `now` agree.
    let now = Utc::now();
    let pruned = store
        .prune(
            &lock,
            retention(50, 3650),
            now,
            &BTreeSet::from([pending.clone()]),
        )
        .unwrap();
    let left: BTreeSet<Digest> = store.objects().list().unwrap().into_iter().collect();
    assert!(left.contains(&pending));
    assert!(left.contains(&restaged));
    assert!(!left.contains(&orphan));
    assert_eq!(pruned.objects, 1);
}

/// #217 review, minor 3: pruning the highest generation does not hand its
/// number out again (T08-3's high-water mark).
#[test]
fn a_pruned_highest_generation_keeps_its_number() {
    let dir = Dir::new();
    let store = store_with(&dir, 4);
    let lock = store.lock().unwrap();
    store.set_current(&lock, g(3)).unwrap();
    let pruned = store
        .prune(&lock, retention(1, 1), day(10), &BTreeSet::new())
        .unwrap();
    assert!(pruned.generations.contains(&g(4)), "{pruned:?}");
    assert_eq!(store.next_id().unwrap(), g(5));
}

/// #217 review: `keep = 0` would remove every unprotected generation.
#[test]
fn keep_must_be_at_least_one() {
    let dir = Dir::new();
    let store = store_with(&dir, 3);
    let lock = store.lock().unwrap();
    assert!(matches!(
        store.prune(&lock, retention(0, 365), day(3), &BTreeSet::new()),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(store.list().unwrap(), vec![g(1), g(2), g(3)]);
}

/// #217 review, minor 4: a removal that fails does not hide the ones that
/// worked, and the next cleanup reports the generation it finishes.
#[test]
fn failures_are_reported_and_do_not_hide_removals() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root removes what the test protects");
        return;
    }
    let dir = Dir::new();
    let store = store_with(&dir, 5);
    let lock = store.lock().unwrap();
    let root = dir.0.join("generations");
    let stuck = root.join("000002");
    fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();
    let pruned = store
        .prune(&lock, retention(1, 0), day(400), &BTreeSet::new())
        .unwrap();
    assert_eq!(pruned.failures.len(), 1, "{pruned:?}");
    assert!(pruned.generations.contains(&g(3)) && pruned.generations.contains(&g(4)));
    for left in [stuck.clone(), root.join(".000002.pruned")] {
        if left.exists() {
            fs::set_permissions(&left, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let again = store
        .prune(&lock, retention(1, 0), day(400), &BTreeSet::new())
        .unwrap();
    assert_eq!(again.generations, vec![g(2)], "{again:?}");
    assert!(again.failures.is_empty(), "{again:?}");
}

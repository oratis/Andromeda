//! Cleanup (T08 §4.10, T08-15).

use std::collections::BTreeSet;
use std::fs::{self, File};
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

/// Make every object look older than the grace.
fn age_objects(store: &GenerationStore) {
    let old = SystemTime::now() - OBJECT_GRACE - Duration::from_secs(60);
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
        )
        .unwrap();
    assert_eq!(pruned.generations, vec![g(2), g(3)]);
    assert_eq!(
        pruned.objects, 0,
        "every unreferenced object is still young"
    );
    age_objects(&store);
    let fresh_path = store.objects().path(&fresh);
    File::open(&fresh_path)
        .unwrap()
        .set_modified(SystemTime::now())
        .unwrap();
    let pruned = store
        .prune(
            &lock,
            Retention {
                keep: 2,
                keep_days: 365,
            },
            day(6),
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
        )
        .unwrap();
    assert_eq!(pruned.generations, Vec::<GenerationId>::new());
    assert!(!root.join(".000003.tmp").exists());
    assert!(!root.join(".000002.pruned").exists());
    assert!(matches!(store.meta(g(3)), Err(StoreError::NotFound(_))));
}

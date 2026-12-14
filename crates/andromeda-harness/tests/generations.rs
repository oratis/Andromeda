//! The generation store (T08 §4.4, T08-3): digests, the object library,
//! the two generation files and the store's rules.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use andromeda_core::GenerationId;
use andromeda_harness::store::{
    Digest, Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source, StoreError,
    VerifyCheck, VerifyResult, check_path, tree_digest,
};
use chrono::{DateTime, TimeZone, Utc};

/// A fresh directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-gen-{}-{}",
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

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 3, 15, 4, 5).unwrap()
}

fn store(dir: &Dir) -> GenerationStore {
    GenerationStore::open(&dir.0.join("generations")).unwrap()
}

fn put(store: &GenerationStore, path: &str, content: &[u8], mode: u32) -> Entry {
    let sha256 = store.objects().put(content).unwrap();
    Entry {
        domain: Domain::Andromeda,
        path: path.into(),
        op: EntryOp::Put {
            sha256,
            mode,
            size: content.len() as u64,
        },
    }
}

fn meta(generation: u64, parent: u64) -> Meta {
    Meta {
        generation: g(generation),
        parent: Some(g(parent)),
        created_at: now(),
        source: Source::Drift {},
        proposer: "harness".into(),
        session: None,
        tainted: false,
        classification: None,
        title: format!("generation {generation}"),
        verify: None,
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    }
}

/// Generation 1 (the factory) in a fresh store.
fn started(dir: &Dir) -> GenerationStore {
    let store = store(dir);
    let lock = store.lock().unwrap();
    let factory = tree_digest(&[]).unwrap();
    assert_eq!(store.init_factory(&lock, &factory, now()).unwrap(), g(1));
    store
}

#[test]
fn digests_are_lowercase_sha256() {
    assert_eq!(
        Digest::of(b"").as_str(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(Digest::parse(&"a".repeat(64)).is_ok());
    for bad in ["", "abc", &"A".repeat(64), &"g".repeat(64), &"a".repeat(65)] {
        assert!(Digest::parse(bad).is_err(), "{bad}");
    }
    assert!(serde_json::from_str::<Digest>("\"xyz\"").is_err());
}

/// The factory digest depends on what is in the trees, not on the order
/// they are listed in; a missing root is empty.
#[test]
fn tree_digests_follow_content_mode_names_and_links() {
    let dir = Dir::new();
    let empty = tree_digest(&[("andromeda", &dir.0.join("missing"))]).unwrap();
    assert_eq!(empty, tree_digest(&[]).unwrap());
    let make = |name: &str, order: &[&str]| {
        let root = dir.0.join(name);
        fs::create_dir_all(root.join("tools/x")).unwrap();
        for file in order {
            fs::write(root.join(file), file.as_bytes()).unwrap();
            fs::set_permissions(root.join(file), fs::Permissions::from_mode(0o644)).unwrap();
        }
        std::os::unix::fs::symlink("tools/x", root.join("link")).unwrap();
        root
    };
    let a = make("a", &["harness.toml", "tools/x/tool.toml"]);
    let b = make("b", &["tools/x/tool.toml", "harness.toml"]);
    let digest = |root: &Path| tree_digest(&[("andromeda", root)]).unwrap();
    assert_eq!(digest(&a), digest(&b));
    assert_ne!(digest(&a), empty);
    // The label (domain) counts.
    assert_ne!(digest(&a), tree_digest(&[("lisa", a.as_path())]).unwrap());
    fs::set_permissions(b.join("harness.toml"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(digest(&a), digest(&b));
    fs::set_permissions(b.join("harness.toml"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(b.join("harness.toml"), "changed").unwrap();
    assert_ne!(digest(&a), digest(&b));
    fs::write(b.join("harness.toml"), "harness.toml").unwrap();
    assert_eq!(digest(&a), digest(&b));
    fs::remove_file(b.join("link")).unwrap();
    std::os::unix::fs::symlink("tools", b.join("link")).unwrap();
    assert_ne!(digest(&a), digest(&b));
}

/// T08 §4.4's entry format, both ways.
#[test]
fn entries_have_the_documented_shape() {
    let sha = "ab".repeat(32);
    let text = format!(
        r#"[{{"domain":"andromeda","path":"tools/repo_digest/tool.toml","op":"put","sha256":"{sha}","mode":"0644","size":612}},{{"domain":"lisa","path":"skills/old/SKILL.md","op":"whiteout"}}]"#
    );
    let entries: Vec<Entry> = serde_json::from_str(&text).unwrap();
    assert_eq!(
        entries[0].op,
        EntryOp::Put {
            sha256: Digest::parse(&sha).unwrap(),
            mode: 0o644,
            size: 612
        }
    );
    assert_eq!(entries[1].op, EntryOp::Whiteout);
    assert_eq!(serde_json::to_string(&entries).unwrap(), text);
    for bad in [
        // A put without its content, a whiteout with one.
        r#"{"domain":"andromeda","path":"a","op":"put","mode":"0644","size":1}"#.to_owned(),
        format!(r#"{{"domain":"lisa","path":"a","op":"whiteout","sha256":"{sha}"}}"#),
        // Setuid, setgid and sticky never come out of the store.
        format!(
            r#"{{"domain":"andromeda","path":"a","op":"put","sha256":"{sha}","mode":"4755","size":1}}"#
        ),
        format!(
            r#"{{"domain":"andromeda","path":"a","op":"put","sha256":"{sha}","mode":"1777","size":1}}"#
        ),
        format!(
            r#"{{"domain":"andromeda","path":"a","op":"put","sha256":"{sha}","mode":"755","size":1}}"#
        ),
        format!(
            r#"{{"domain":"andromeda","path":"../a","op":"put","sha256":"{sha}","mode":"0644","size":1}}"#
        ),
        r#"{"domain":"kernel","path":"a","op":"whiteout"}"#.to_owned(),
        r#"{"domain":"lisa","path":"a","op":"whiteout","extra":1}"#.to_owned(),
    ] {
        assert!(serde_json::from_str::<Entry>(&bad).is_err(), "{bad}");
    }
}

#[test]
fn paths_are_plain_and_relative() {
    for good in [
        "harness.toml",
        "tools/x/tool.toml",
        "skills/a b/SKILL.md",
        ".hidden",
    ] {
        assert!(check_path(good).is_ok(), "{good}");
    }
    let long = "a/".repeat(2048) + "b";
    for bad in [
        "",
        "/etc/passwd",
        "a//b",
        "a/",
        "./a",
        "a/./b",
        "a/../b",
        "..",
        "a\\b",
        "a\0b",
        &long,
    ] {
        assert!(check_path(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn manifests_are_sorted_unique_and_never_a_file_and_a_directory() {
    let dir = Dir::new();
    let store = store(&dir);
    let a = put(&store, "a", b"a", 0o644);
    let b = put(&store, "b", b"b", 0o644);
    let lisa = Entry {
        domain: Domain::Lisa,
        path: "a".into(),
        op: EntryOp::Whiteout,
    };
    let manifest = |entries: Vec<Entry>| Manifest {
        generation: g(2),
        factory_digest: Digest::of(b""),
        entries,
    };
    assert!(
        manifest(vec![a.clone(), b.clone(), lisa.clone()])
            .check()
            .is_ok()
    );
    assert!(manifest(vec![b.clone(), a.clone()]).check().is_err());
    assert!(manifest(vec![a.clone(), a.clone()]).check().is_err());
    assert!(manifest(vec![lisa, a.clone()]).check().is_err());
    let below = put(&store, "a/x", b"x", 0o644);
    assert!(manifest(vec![a, below]).check().is_err());
}

/// T08 §4.4's `meta.json`, both ways.
#[test]
fn meta_has_the_documented_shape() {
    let text = r#"{
      "generation": 17, "parent": 16, "created_at": "2026-12-03T15:04:05Z",
      "source": {"type":"change","change":"00000000-0000-4000-8000-000000000001"},
      "proposer": "harness", "session": null, "tainted": false,
      "classification": {"ring":"ring2","direction":"neutral","kinds":["tool"],"executable":true,
                         "adds_egress":[],"adds_secret_refs":[],"packages":[]},
      "title": "新增 repo_digest 工具",
      "verify": {"ok":true,"checks":[{"name":"tool.selftest:repo_digest","ok":true,"ms":412}]},
      "factory_conflicts": [], "marked_good_at": null
    }"#;
    let meta: Meta = serde_json::from_str(text).unwrap();
    assert_eq!(meta.generation, g(17));
    assert!(matches!(meta.source, Source::Change { .. }));
    assert_eq!(
        meta.verify,
        Some(VerifyResult {
            ok: true,
            checks: vec![VerifyCheck {
                name: "tool.selftest:repo_digest".into(),
                ok: true,
                ms: 412,
                skipped: None,
            }]
        })
    );
    let again: Meta = serde_json::from_str(&serde_json::to_string(&meta).unwrap()).unwrap();
    assert_eq!(again, meta);
    for source in [
        r#"{"type":"factory"}"#,
        r#"{"type":"rollback","to":15}"#,
        r#"{"type":"drift"}"#,
        r#"{"type":"factory_update"}"#,
    ] {
        serde_json::from_str::<Source>(source).unwrap();
    }
    assert!(serde_json::from_str::<Source>(r#"{"type":"rollback"}"#).is_err());
}

#[test]
fn objects_are_stored_once_and_checked_on_read() {
    let dir = Dir::new();
    let store = store(&dir);
    let objects = store.objects();
    let digest = objects.put(b"hello").unwrap();
    assert_eq!(digest, Digest::of(b"hello"));
    assert_eq!(objects.get(&digest).unwrap(), b"hello");
    let path = objects.path(&digest);
    assert!(path.starts_with(dir.0.join("generations/objects")));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o400
    );
    let inode = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&path).unwrap());
    assert_eq!(objects.put(b"hello").unwrap(), digest);
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&fs::metadata(&path).unwrap()),
        inode,
        "an intact object is not written again"
    );
    // Tampered: refused on read, and a new put replaces it.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, b"HELLO").unwrap();
    assert!(matches!(
        objects.get(&digest),
        Err(StoreError::Corrupt { .. })
    ));
    objects.put(b"hello").unwrap();
    assert_eq!(objects.get(&digest).unwrap(), b"hello");
    assert_eq!(objects.list().unwrap(), vec![digest.clone()]);
    objects.remove(&digest).unwrap();
    objects.remove(&digest).unwrap();
    assert_eq!(objects.list().unwrap(), Vec::<Digest>::new());
}

#[test]
fn the_store_is_private_and_starts_with_the_factory_generation() {
    let dir = Dir::new();
    let store = started(&dir);
    let root = dir.0.join("generations");
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let pointers = store.pointers().unwrap();
    assert_eq!((pointers.current, pointers.good), (Some(g(1)), Some(g(1))));
    assert!(pointers.pinned.is_empty());
    let meta = store.meta(g(1)).unwrap();
    assert_eq!(meta.source, Source::Factory {});
    assert_eq!(meta.parent, None);
    assert!(meta.marked_good_at.is_some());
    assert_eq!(store.manifest(g(1)).unwrap().entries, Vec::<Entry>::new());
    for file in [
        "current",
        "good",
        "000001/manifest.json",
        "000001/meta.json",
    ] {
        assert_eq!(
            fs::metadata(root.join(file)).unwrap().permissions().mode() & 0o777,
            0o600,
            "{file}"
        );
    }
    // Idempotent: a second start keeps what there is.
    let lock = store.lock().unwrap();
    assert_eq!(
        store
            .init_factory(&lock, &Digest::of(b"other"), now())
            .unwrap(),
        g(1)
    );
    assert_eq!(store.list().unwrap(), vec![g(1)]);
    drop(lock);
    // A store someone else can read is refused.
    fs::set_permissions(&root, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        GenerationStore::open(&root),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn generations_are_written_whole_with_their_objects_and_parent() {
    let dir = Dir::new();
    let store = started(&dir);
    let lock = store.lock().unwrap();
    let manifest = Manifest {
        generation: g(2),
        factory_digest: Digest::of(b""),
        entries: vec![put(&store, "tools/x/tool.toml", b"name = \"x\"\n", 0o644)],
    };
    store.write(&lock, &manifest, &meta(2, 1)).unwrap();
    assert_eq!(store.manifest(g(2)).unwrap(), manifest);
    assert_eq!(store.meta(g(2)).unwrap(), meta(2, 1));
    assert!(matches!(
        store.write(&lock, &manifest, &meta(2, 1)),
        Err(StoreError::Exists(_))
    ));
    // A missing parent, a parent not older, a meta for another generation.
    let next = |n| Manifest {
        generation: g(n),
        ..manifest.clone()
    };
    assert!(store.write(&lock, &next(3), &meta(3, 9)).is_err());
    assert!(store.write(&lock, &next(3), &meta(3, 3)).is_err());
    assert!(store.write(&lock, &next(3), &meta(4, 2)).is_err());
    // An object that is not in the library, or not of the stated size.
    let mut missing = next(3);
    missing.entries = vec![Entry {
        domain: Domain::Andromeda,
        path: "x".into(),
        op: EntryOp::Put {
            sha256: Digest::of(b"never stored"),
            mode: 0o644,
            size: 12,
        },
    }];
    assert!(matches!(
        store.write(&lock, &missing, &meta(3, 2)),
        Err(StoreError::Corrupt { .. })
    ));
    let mut wrong_size = next(3);
    if let EntryOp::Put { size, .. } = &mut wrong_size.entries[0].op {
        *size += 1;
    }
    assert!(store.write(&lock, &wrong_size, &meta(3, 2)).is_err());
    // The factory generation has no parent; every other one has.
    let mut orphan = meta(3, 2);
    orphan.parent = None;
    assert!(store.write(&lock, &next(3), &orphan).is_err());
    let mut proposer = meta(3, 2);
    proposer.proposer = "lisa".into();
    assert!(store.write(&lock, &next(3), &proposer).is_err());
    assert_eq!(store.list().unwrap(), vec![g(1), g(2)]);
}

/// Numbers are never reused, and only complete generations are listed: a
/// crash leaves a temporary directory or an unreferenced one, never a half
/// generation.
#[test]
fn numbers_are_never_reused_and_half_written_generations_are_ignored() {
    let dir = Dir::new();
    let store = started(&dir);
    let root = dir.0.join("generations");
    fs::create_dir(root.join("000005")).unwrap();
    fs::create_dir(root.join(".000006.tmp")).unwrap();
    fs::create_dir(root.join("7")).unwrap();
    assert_eq!(store.next_id().unwrap(), g(6));
    assert_eq!(store.list().unwrap(), vec![g(1)]);
    assert!(matches!(store.meta(g(4)), Err(StoreError::NotFound(_))));
    let lock = store.lock().unwrap();
    assert!(matches!(
        store.set_current(&lock, g(5)),
        Err(StoreError::Io { .. })
    ));
    let manifest = Manifest {
        generation: g(6),
        factory_digest: Digest::of(b""),
        entries: Vec::new(),
    };
    store.write(&lock, &manifest, &meta(6, 1)).unwrap();
    assert!(!root.join(".000006.tmp").exists());
    assert_eq!(store.list().unwrap(), vec![g(1), g(6)]);
}

#[test]
fn pointers_name_only_intact_generations() {
    let dir = Dir::new();
    let store = started(&dir);
    let lock = store.lock().unwrap();
    let entry = put(&store, "a", b"content", 0o755);
    let manifest = Manifest {
        generation: g(2),
        factory_digest: Digest::of(b""),
        entries: vec![entry.clone()],
    };
    store.write(&lock, &manifest, &meta(2, 1)).unwrap();
    assert!(matches!(
        store.set_current(&lock, g(9)),
        Err(StoreError::NotFound(_))
    ));
    // A tampered object makes the generation unusable (§4.12).
    let EntryOp::Put { sha256, .. } = &entry.op else {
        unreachable!()
    };
    let path = store.objects().path(sha256);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, b"CONTENT").unwrap();
    assert!(matches!(
        store.set_current(&lock, g(2)),
        Err(StoreError::Corrupt { .. })
    ));
    store.objects().put(b"content").unwrap();
    store.set_current(&lock, g(2)).unwrap();
    store.set_good(&lock, g(2)).unwrap();
    let pinned: BTreeSet<_> = [g(1)].into();
    store.set_pinned(&lock, &pinned).unwrap();
    assert!(store.set_pinned(&lock, &[g(3)].into()).is_err());
    let pointers = store.pointers().unwrap();
    assert_eq!(
        (pointers.current, pointers.good, pointers.pinned),
        (Some(g(2)), Some(g(2)), pinned)
    );
    // A malformed pointer is corrupt, not "none".
    fs::write(dir.0.join("generations/current"), "two\n").unwrap();
    assert!(matches!(store.pointers(), Err(StoreError::Corrupt { .. })));
}

#[test]
fn only_verify_tainted_and_good_change_after_writing() {
    let dir = Dir::new();
    let store = started(&dir);
    let lock = store.lock().unwrap();
    let manifest = Manifest {
        generation: g(2),
        factory_digest: Digest::of(b""),
        entries: Vec::new(),
    };
    store.write(&lock, &manifest, &meta(2, 1)).unwrap();
    let mut updated = meta(2, 1);
    updated.verify = Some(VerifyResult {
        ok: false,
        checks: Vec::new(),
    });
    updated.tainted = true;
    updated.marked_good_at = Some(now());
    store.update_meta(&lock, &updated).unwrap();
    assert_eq!(store.meta(g(2)).unwrap(), updated);
    let mut retitled = updated.clone();
    retitled.title = "something else".into();
    assert!(store.update_meta(&lock, &retitled).is_err());
    let mut reparented = updated;
    reparented.parent = None;
    assert!(store.update_meta(&lock, &reparented).is_err());
}

/// A generation directory whose files name another generation is corrupt.
#[test]
fn files_that_name_another_generation_are_corrupt() {
    let dir = Dir::new();
    let store = started(&dir);
    let root = dir.0.join("generations");
    fs::create_dir(root.join("000002")).unwrap();
    fs::copy(
        root.join("000001/manifest.json"),
        root.join("000002/manifest.json"),
    )
    .unwrap();
    fs::copy(root.join("000001/meta.json"), root.join("000002/meta.json")).unwrap();
    assert!(matches!(
        store.manifest(g(2)),
        Err(StoreError::Corrupt { .. })
    ));
    assert!(matches!(store.meta(g(2)), Err(StoreError::Corrupt { .. })));
}

/// The lock is exclusive: a second holder waits for the first.
#[test]
fn the_lock_is_exclusive() {
    let dir = Dir::new();
    let store = started(&dir);
    let first = store.lock().unwrap();
    let other = store.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _second = other.lock().unwrap();
        tx.send(()).unwrap();
    });
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "the second lock did not wait"
    );
    drop(first);
    rx.recv_timeout(Duration::from_secs(5))
        .expect("the second lock never came");
    waiter.join().unwrap();
}

/// #211 review: a manifest made in Rust is held to what parsing checks.
#[test]
fn written_manifests_have_plain_paths_and_permission_bits_only() {
    let dir = Dir::new();
    let store = started(&dir);
    let lock = store.lock().unwrap();
    for entry in [
        put(&store, "../x", b"x", 0o644),
        put(&store, "a/./b", b"x", 0o644),
        put(&store, "x", b"x", 0o4755),
        put(&store, "x", b"x", 0o2755),
        put(&store, "x", b"x", 0o1777),
    ] {
        let manifest = Manifest {
            generation: g(2),
            factory_digest: Digest::of(b""),
            entries: vec![entry.clone()],
        };
        assert!(manifest.check().is_err(), "{entry:?}");
        assert!(
            matches!(
                store.write(&lock, &manifest, &meta(2, 1)),
                Err(StoreError::Invalid(_))
            ),
            "{entry:?}"
        );
    }
    assert_eq!(store.list().unwrap(), vec![g(1)]);
}

/// #211 review: data-less sources refuse extra keys too.
#[test]
fn sources_refuse_unknown_fields() {
    for good in [
        r#"{"type":"factory"}"#,
        r#"{"type":"drift"}"#,
        r#"{"type":"factory_update"}"#,
        r#"{"type":"rollback","to":15}"#,
    ] {
        serde_json::from_str::<Source>(good).unwrap();
    }
    for bad in [
        r#"{"type":"factory","to":15}"#,
        r#"{"type":"drift","change":"x"}"#,
        r#"{"type":"factory_update","extra":1}"#,
        r#"{"type":"rollback","to":15,"extra":1}"#,
    ] {
        assert!(serde_json::from_str::<Source>(bad).is_err(), "{bad}");
    }
    assert_eq!(
        serde_json::to_string(&Source::Factory {}).unwrap(),
        r#"{"type":"factory"}"#
    );
}

/// #211 review: a number is given out once, also after the highest
/// generation is gone (discarded or pruned), and `write` takes only the
/// next one.
#[test]
fn the_highest_number_is_remembered() {
    let dir = Dir::new();
    let store = started(&dir);
    let lock = store.lock().unwrap();
    let empty = |n| Manifest {
        generation: g(n),
        factory_digest: Digest::of(b""),
        entries: Vec::new(),
    };
    for (n, parent) in [(2, 1), (3, 2)] {
        store.write(&lock, &empty(n), &meta(n, parent)).unwrap();
    }
    fs::remove_dir_all(dir.0.join("generations/000003")).unwrap();
    assert_eq!(store.next_id().unwrap(), g(4));
    for n in [3, 5] {
        assert!(
            matches!(
                store.write(&lock, &empty(n), &meta(n, 2)),
                Err(StoreError::Invalid(_))
            ),
            "{n}"
        );
    }
    store.write(&lock, &empty(4), &meta(4, 2)).unwrap();
    assert_eq!(store.next_id().unwrap(), g(5));
}

/// #211 review: a start that stopped between the steps of the first
/// generation finishes it instead of writing another, and a store whose
/// generations have no `current` is refused, not started over.
#[test]
fn the_first_start_finishes_after_a_crash() {
    let factory = tree_digest(&[]).unwrap();
    let open = |dir: &Dir| GenerationStore::open(&dir.0.join("generations")).unwrap();
    let first = |store: &GenerationStore, lock| {
        let manifest = Manifest {
            generation: g(1),
            factory_digest: factory.clone(),
            entries: Vec::new(),
        };
        let mut meta = meta(1, 1);
        meta.parent = None;
        meta.source = Source::Factory {};
        meta.proposer = "system".into();
        store.write(lock, &manifest, &meta).unwrap();
    };
    // Generation 1 written, no pointer.
    let dir = Dir::new();
    let store = open(&dir);
    let lock = store.lock().unwrap();
    first(&store, &lock);
    assert_eq!(store.init_factory(&lock, &factory, now()).unwrap(), g(1));
    let pointers = store.pointers().unwrap();
    assert_eq!((pointers.current, pointers.good), (Some(g(1)), Some(g(1))));
    assert_eq!(store.list().unwrap(), vec![g(1)]);
    // `current` written by the old order, `good` not.
    let dir = Dir::new();
    let store = open(&dir);
    let lock = store.lock().unwrap();
    first(&store, &lock);
    store.set_current(&lock, g(1)).unwrap();
    assert_eq!(store.init_factory(&lock, &factory, now()).unwrap(), g(1));
    assert_eq!(store.pointers().unwrap().good, Some(g(1)));
    // Generations but no `current`, and more than the factory one.
    let dir = Dir::new();
    let store = open(&dir);
    let lock = store.lock().unwrap();
    first(&store, &lock);
    let manifest = Manifest {
        generation: g(2),
        factory_digest: factory.clone(),
        entries: Vec::new(),
    };
    store.write(&lock, &manifest, &meta(2, 1)).unwrap();
    assert!(matches!(
        store.init_factory(&lock, &factory, now()),
        Err(StoreError::Corrupt { .. })
    ));
    assert_eq!(store.pointers().unwrap().current, None);
}

/// #211 review: writers of the same object do not share a temporary file.
#[test]
fn concurrent_puts_of_one_object_all_succeed() {
    let dir = Dir::new();
    let store = store(&dir);
    let bytes = vec![7_u8; 256 * 1024];
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| store.objects().put(&bytes).unwrap());
        }
    });
    assert_eq!(store.objects().get(&Digest::of(&bytes)).unwrap(), bytes);
}

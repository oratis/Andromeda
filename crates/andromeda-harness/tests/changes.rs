//! Change submission (T08 §4.5, §4.7 V1–V4, T08-5).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{ChangeDirection, ChangeId, GenerationId, HarnessKind, Ring, SessionId};
use andromeda_harness::change::{
    Category, ChangeError, ChangeRequest, Operation, PathError, Submitter, classify_path, propose,
};
use andromeda_harness::store::{Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source};
use andromeda_harness::view::{Layout, ensure_active};
use chrono::Utc;
use serde_json::{Value, json};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-change-{}-{}",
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

/// A started home whose factory layer has `harness.toml`.
fn home() -> (Dir, Layout, GenerationStore) {
    let dir = Dir::new();
    let factory = dir.0.join("lib/defaults/harness");
    fs::create_dir_all(&factory).unwrap();
    fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
    let layout = Layout {
        factory_harness: factory,
        factory_lisa: dir.0.join("lib/defaults/lisa-plugin"),
        views: dir.0.join("home/harness.d"),
        link: dir.0.join("home/harness"),
    };
    fs::create_dir_all(dir.0.join("home")).unwrap();
    let store = GenerationStore::open(&dir.0.join("home/generations")).unwrap();
    ensure_active(&store, &layout, Utc::now()).unwrap();
    (dir, layout, store)
}

fn request(value: Value) -> ChangeRequest {
    serde_json::from_value(value).unwrap()
}

fn put(domain: &str, path: &str, mode: &str, content: &[u8]) -> Value {
    json!({"op": "put", "domain": domain, "path": path, "mode": mode, "content_b64": b64(content)})
}

#[allow(clippy::needless_pass_by_value)]
fn harness_change(base: u64, operations: Vec<Value>) -> ChangeRequest {
    request(json!({
        "base_generation": base,
        "title": "add a tool",
        "rationale": "asked for",
        "session": SessionId::new(),
        "operations": operations,
    }))
}

/// Every row of §4.2, and what is refused.
#[test]
#[allow(clippy::too_many_lines)]
fn the_table_maps_paths_to_kinds_rings_and_categories() {
    use HarnessKind as K;
    for (domain, path, kind, ring, executable, category) in [
        (
            Domain::Andromeda,
            "harness.toml",
            K::HarnessParam,
            Ring::Ring1,
            false,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "models/providers.toml",
            K::ModelProvider,
            Ring::Ring1,
            false,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "models/routes.toml",
            K::ModelRoute,
            Ring::Ring1,
            false,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "policy/extra.toml",
            K::PolicyRule,
            Ring::Ring1,
            false,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "tools/x/tool.toml",
            K::Tool,
            Ring::Ring2,
            true,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "tools/x/bin/run",
            K::Tool,
            Ring::Ring2,
            true,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "services/web.toml",
            K::Service,
            Ring::Ring2,
            true,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "schedules/daily.toml",
            K::Schedule,
            Ring::Ring2,
            false,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "ui/panel/index.html",
            K::UiPanel,
            Ring::Ring2,
            false,
            Category::Protected,
        ),
        (
            Domain::Andromeda,
            "packages.toml",
            K::Package,
            Ring::Ring2,
            true,
            Category::Protected,
        ),
        (
            Domain::Lisa,
            "plugins/notes/index.js",
            K::Hook,
            Ring::Ring2,
            true,
            Category::Protected,
        ),
        (
            Domain::Lisa,
            "mcp.json",
            K::LisaConfig,
            Ring::Ring2,
            true,
            Category::Protected,
        ),
        (
            Domain::Lisa,
            "channels.json",
            K::Channel,
            Ring::Ring2,
            false,
            Category::Protected,
        ),
        (
            Domain::Lisa,
            "heartbeat.json",
            K::Schedule,
            Ring::Ring2,
            false,
            Category::Protected,
        ),
        (
            Domain::Lisa,
            "skills/notes/SKILL.md",
            K::Skill,
            Ring::Ring2,
            false,
            Category::Free,
        ),
        (
            Domain::Lisa,
            "skills/notes/helper.py",
            K::Skill,
            Ring::Ring2,
            true,
            Category::Protected,
        ),
    ] {
        let class = classify_path(domain, path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(
            (class.kind, class.ring, class.executable, class.category),
            (kind, ring, executable, category),
            "{path}"
        );
    }
    for path in [
        "kernel/audit.log",
        "policy/sub/x.toml",
        "policy/.toml",
        "policy/x.TOML",
        "tools/x",
        "models/other.toml",
    ] {
        assert!(
            matches!(
                classify_path(Domain::Andromeda, path),
                Err(PathError::Unmapped(_))
            ),
            "{path}"
        );
    }
    // The LISA domain is T11's table (andromeda-lisa): anything it does
    // not track, a structural directory, or a denied path is refused.
    for path in [
        "skills/notes",
        "config.json",
        "harness.toml",
        "skills/notes/tool.js",
    ] {
        let err = classify_path(Domain::Lisa, path).unwrap_err();
        assert_eq!(err.code(), "path_unmapped", "{path}: {err}");
    }
    assert!(matches!(
        classify_path(Domain::Lisa, "skills/notes/tool.js"),
        Err(PathError::Denied(..))
    ));
    for path in [
        ".home/.bashrc",
        "config.env",
        "skills/andromeda-change/SKILL.md",
    ] {
        let err = classify_path(Domain::Lisa, path).unwrap_err();
        assert_eq!(err.code(), "ring0_immutable", "{path}");
    }
    for path in ["plugins/andromeda", "plugins/andromeda/index.js"] {
        let err = classify_path(Domain::Lisa, path).unwrap_err();
        assert_eq!(err.code(), "ring0_immutable", "{path}");
    }
    for path in [
        "memory/today.md",
        "soul/core.md",
        "sessions/a.json",
        "tasks/b.json",
    ] {
        let err = classify_path(Domain::Lisa, path).unwrap_err();
        assert!(matches!(err, PathError::Untracked(_)), "{path}");
        assert_eq!(err.code(), "path_unmapped");
    }
}

/// §4.5's request becomes a staged, classified proposal; its digest
/// follows every field the approval binds to.
#[test]
fn a_request_becomes_a_classified_staged_proposal() {
    let (_dir, layout, store) = home();
    let req = harness_change(
        1,
        vec![
            put(
                "andromeda",
                "tools/repo_digest/tool.toml",
                "0644",
                b"name = \"x\"\n",
            ),
            put(
                "andromeda",
                "tools/repo_digest/repo-digest",
                "0755",
                b"\x7fELF",
            ),
            json!({"op": "delete", "domain": "lisa", "path": "skills/old/SKILL.md"}),
        ],
    );
    let proposal = propose(&store, &layout, &req, Submitter::Harness).unwrap();
    assert_eq!(proposal.base_generation, g(1));
    let c = &proposal.classification;
    assert_eq!(c.ring, Ring::Ring2);
    assert_eq!(c.kinds, [HarnessKind::Tool, HarnessKind::Skill].into());
    assert!(c.executable);
    let paths: Vec<&str> = proposal.operations.iter().map(Operation::path).collect();
    assert_eq!(
        paths,
        [
            "tools/repo_digest/repo-digest",
            "tools/repo_digest/tool.toml",
            "skills/old/SKILL.md"
        ]
    );
    let Operation::Put {
        sha256, size, mode, ..
    } = &proposal.operations[1]
    else {
        panic!("a put");
    };
    assert_eq!((mode.as_str(), *size), ("0644", 11));
    assert_eq!(store.objects().get(sha256).unwrap(), b"name = \"x\"\n");
    // The same request gives the same digest; any bound field changes it.
    let again = propose(&store, &layout, &req, Submitter::Harness).unwrap();
    assert_eq!(again.digest, proposal.digest);
    assert_eq!(proposal.digest, proposal.content_digest());
    let mut other = proposal.clone();
    for change in 0..4 {
        other.clone_from(&proposal);
        match change {
            0 => {
                if let Operation::Put { mode, .. } = &mut other.operations[1] {
                    *mode = "0755".into();
                }
            }
            1 => other.classification.executable = false,
            2 => other.base_generation = g(2),
            _ => other.operations.pop().map(|_| ()).unwrap(),
        }
        assert_ne!(other.content_digest(), proposal.digest, "change {change}");
    }
    // The wire shape round-trips.
    let json = serde_json::to_value(&proposal).unwrap();
    assert_eq!(
        json["operations"][2],
        json!({"op": "delete", "domain": "lisa", "path": "skills/old/SKILL.md"})
    );
}

#[test]
fn the_ring_is_the_innermost_and_content_can_make_it_executable() {
    let (_dir, layout, store) = home();
    let p = propose(
        &store,
        &layout,
        &harness_change(
            1,
            vec![
                put("andromeda", "policy/extra.toml", "0644", b"schema = 1\n"),
                put("andromeda", "schedules/daily.toml", "0644", b"schema = 1\n"),
            ],
        ),
        Submitter::Harness,
    )
    .unwrap();
    assert_eq!(
        (p.classification.ring, p.classification.executable),
        (Ring::Ring1, false)
    );
    for op in [
        put("andromeda", "schedules/daily.toml", "0644", b"#!/bin/sh\n"),
        put("andromeda", "ui/panel/start", "0755", b"x"),
    ] {
        let p = propose(
            &store,
            &layout,
            &harness_change(1, vec![op]),
            Submitter::Harness,
        )
        .unwrap();
        assert!(p.classification.executable);
    }
}

/// V1, V2 and the submission rules, each with its code.
#[test]
#[allow(clippy::too_many_lines)]
fn limits_paths_and_submission_rules_are_enforced() {
    let (_dir, layout, store) = home();
    let ok = put("andromeda", "harness.toml", "0644", b"schema = 1\n");
    let code = |req: ChangeRequest, who: Submitter| {
        propose(&store, &layout, &req, who)
            .map(|_| ())
            .unwrap_err()
            .code()
    };
    let with = |patch: Value| {
        let mut value = json!({"base_generation": 1, "title": "t", "session": SessionId::new(), "operations": [ok.clone()]});
        for (k, v) in patch.as_object().unwrap() {
            if v.is_null() {
                value.as_object_mut().unwrap().remove(k);
            } else {
                value[k] = v.clone();
            }
        }
        request(value)
    };
    assert_eq!(
        code(with(json!({"operations": []})), Submitter::Harness),
        "invalid_change"
    );
    let many: Vec<Value> = (0..257)
        .map(|i| put("lisa", &format!("skills/s{i}/SKILL.md"), "0644", b"x"))
        .collect();
    assert_eq!(
        code(with(json!({"operations": many})), Submitter::Harness),
        "invalid_change"
    );
    assert_eq!(
        code(with(json!({"title": ""})), Submitter::Harness),
        "invalid_change"
    );
    assert_eq!(
        code(with(json!({"title": "x".repeat(121)})), Submitter::Harness),
        "invalid_change"
    );
    assert_eq!(
        code(
            with(json!({"rationale": "x".repeat(2001)})),
            Submitter::Harness
        ),
        "invalid_change"
    );
    let big = vec![0_u8; (2 << 20) + 1];
    assert_eq!(
        code(
            with(json!({"operations": [put("lisa", "skills/a/SKILL.md", "0644", &big)]})),
            Submitter::Harness
        ),
        "invalid_change"
    );
    let two_mib = vec![0_u8; 2 << 20];
    let five: Vec<Value> = (0..5)
        .map(|i| put("lisa", &format!("skills/s{i}/SKILL.md"), "0644", &two_mib))
        .collect();
    assert_eq!(
        code(with(json!({"operations": five})), Submitter::Harness),
        "invalid_change"
    );
    assert_eq!(
        code(
            with(json!({"operations": [ok.clone(), ok.clone()]})),
            Submitter::Harness
        ),
        "invalid_change"
    );
    assert_eq!(
        code(
            with(json!({"operations": [
                put("andromeda", "tools/x/bin", "0644", b"a"),
                put("andromeda", "tools/x/bin/run", "0755", b"b")
            ]})),
            Submitter::Harness
        ),
        "invalid_change"
    );
    assert_eq!(
        code(
            with(json!({"operations": [put("andromeda", "harness.toml", "0600", b"x")]})),
            Submitter::Harness
        ),
        "invalid_change"
    );
    let bad_b64 = json!({"op": "put", "domain": "andromeda", "path": "harness.toml", "mode": "0644", "content_b64": "%%%"});
    assert_eq!(
        code(with(json!({"operations": [bad_b64]})), Submitter::Harness),
        "bad_request"
    );
    for path in [
        "../kernel/x",
        "/etc/passwd",
        "a//b",
        "tools/./x/tool.toml",
        &format!("skills/{}/SKILL.md", "a".repeat(510)),
    ] {
        assert_eq!(
            code(
                with(json!({"operations": [put("lisa", path, "0644", b"x")]})),
                Submitter::Harness
            ),
            "path_invalid",
            "{path}"
        );
    }
    assert_eq!(
        code(
            with(json!({"operations": [put("andromeda", "kernel/x", "0644", b"x")]})),
            Submitter::Harness
        ),
        "path_unmapped"
    );
    assert_eq!(
        code(
            with(json!({"operations": [put("lisa", "plugins/andromeda/x.js", "0644", b"x")]})),
            Submitter::Harness
        ),
        "ring0_immutable"
    );
    assert_eq!(
        code(with(json!({"session": null})), Submitter::Harness),
        "bad_request"
    );
    assert_eq!(code(with(json!({})), Submitter::Operator), "bad_request");
    assert!(
        propose(
            &store,
            &layout,
            &with(json!({"session": null})),
            Submitter::Operator
        )
        .is_ok()
    );
    assert_eq!(
        code(with(json!({"base_generation": 2})), Submitter::Harness),
        "generation_conflict"
    );
    assert_eq!(
        code(with(json!({"rollback_to": 1})), Submitter::Harness),
        "bad_request"
    );
    assert_eq!(
        code(with(json!({"operations": null})), Submitter::Harness),
        "bad_request"
    );
    assert!(
        serde_json::from_value::<ChangeRequest>(
            json!({"base_generation": 1, "title": "t", "extra": 1})
        )
        .is_err()
    );
}

/// `rollback_to` becomes the operations from the current effective content
/// to the target's: overlay content, factory content, or a delete.
#[test]
#[allow(clippy::too_many_lines)]
fn a_rollback_request_becomes_the_effective_difference() {
    let (_dir, layout, store) = home();
    let write = |n: u64, entries: Vec<Entry>| {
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
                    created_at: Utc::now(),
                    source: Source::Change {
                        change: ChangeId::new(),
                    },
                    proposer: "harness".into(),
                    session: None,
                    tainted: false,
                    classification: None,
                    title: String::new(),
                    verify: None,
                    factory_conflicts: Vec::new(),
                    marked_good_at: None,
                },
            )
            .unwrap();
        store.set_current(&lock, g(n)).unwrap();
    };
    let entry = |path: &str, content: &[u8]| Entry {
        domain: Domain::Andromeda,
        path: path.into(),
        op: EntryOp::Put {
            sha256: store.objects().put(content).unwrap(),
            mode: 0o644,
            size: content.len() as u64,
        },
    };
    let whiteout = Entry {
        domain: Domain::Andromeda,
        path: "harness.toml".into(),
        op: EntryOp::Whiteout,
    };
    write(
        2,
        vec![whiteout.clone(), entry("schedules/daily.toml", b"v2")],
    );
    write(
        3,
        vec![
            whiteout,
            entry("schedules/daily.toml", b"v3"),
            entry("schedules/new.toml", b"new"),
        ],
    );
    let rollback = |to: u64| {
        propose(
            &store,
            &layout,
            &request(json!({"base_generation": 3, "title": "back", "session": SessionId::new(), "rollback_to": to})),
            Submitter::Harness,
        )
        .unwrap()
    };
    let to2 = rollback(2);
    let ops: Vec<(&str, bool)> = to2
        .operations
        .iter()
        .map(|o| (o.path(), matches!(o, Operation::Put { .. })))
        .collect();
    assert_eq!(
        ops,
        [
            ("schedules/daily.toml", true),
            ("schedules/new.toml", false)
        ]
    );
    assert_eq!(to2.rollback_to, Some(g(2)));
    // Back to the factory layer: harness.toml returns with factory content.
    let to1 = rollback(1);
    let Operation::Put { sha256, mode, .. } = &to1.operations[0] else {
        panic!("{:?}", to1.operations);
    };
    assert_eq!(to1.operations[0].path(), "harness.toml");
    assert_eq!(
        (store.objects().get(sha256).unwrap(), mode.as_str()),
        (b"schema = 1\n".to_vec(), "0644")
    );
    assert_eq!(to1.operations.len(), 3);
    // Ring 1 is touched (harness.toml): rolling back is classified too,
    // and as loosening until V12 shows otherwise (#221 review).
    assert_eq!(to1.classification.ring, Ring::Ring1);
    assert_eq!(to1.classification.direction, ChangeDirection::Loosen);
    assert_eq!(to2.classification.direction, ChangeDirection::Neutral);
    // Nothing to change is refused.
    let err = propose(
        &store,
        &layout,
        &request(json!({"base_generation": 3, "title": "back", "session": SessionId::new(), "rollback_to": 3})),
        Submitter::Harness,
    )
    .unwrap_err();
    assert!(matches!(err, ChangeError::Invalid(_)));
}

/// #221 review, blocker: Ring 1 changes are loosening until V12 (T08-6)
/// proves otherwise: a put, a delete (here of the factory's
/// `harness.toml`) and a rollback alike. Ring 2 stays neutral.
#[test]
fn ring_1_changes_start_as_loosening() {
    let (_dir, layout, store) = home();
    for (operations, direction) in [
        (
            vec![put(
                "andromeda",
                "policy/extra.toml",
                "0644",
                b"schema = 1\n",
            )],
            ChangeDirection::Loosen,
        ),
        (
            vec![json!({"op": "delete", "domain": "andromeda", "path": "harness.toml"})],
            ChangeDirection::Loosen,
        ),
        (
            vec![put("andromeda", "schedules/daily.toml", "0644", b"x")],
            ChangeDirection::Neutral,
        ),
    ] {
        let p = propose(
            &store,
            &layout,
            &harness_change(1, operations.clone()),
            Submitter::Harness,
        )
        .unwrap();
        assert_eq!(p.classification.direction, direction, "{operations:?}");
    }
}

/// #221 review: `classify_path` checks its own input, so a path that only
/// looks like a tool or a panel is never classified as one.
#[test]
fn classify_path_refuses_paths_that_are_not_plain() {
    for path in [
        "tools/x/../../policy/a.toml",
        "ui/../policy/a.toml",
        "tools/./x/tool.toml",
        "/policy/a.toml",
    ] {
        let err = classify_path(Domain::Andromeda, path).unwrap_err();
        assert_eq!(err.code(), "path_invalid", "{path}");
    }
}

/// #221 review: the proposer is recorded and covered by the digest; only
/// the harness names a session, the operator and the kernel never do.
#[test]
fn the_proposer_is_recorded_and_sealed() {
    let (_dir, layout, store) = home();
    let mut p = propose(
        &store,
        &layout,
        &harness_change(1, vec![put("andromeda", "schedules/a.toml", "0644", b"x")]),
        Submitter::Harness,
    )
    .unwrap();
    assert_eq!(p.proposer, Submitter::Harness);
    let sealed = p.digest.clone();
    p.proposer = Submitter::Operator;
    assert_ne!(p.content_digest(), sealed);
    let operator = request(json!({
        "base_generation": 1, "title": "t", "operations": [put("andromeda", "schedules/a.toml", "0644", b"x")]
    }));
    for submitter in [Submitter::Operator, Submitter::System] {
        assert_eq!(
            propose(&store, &layout, &operator, submitter)
                .unwrap()
                .proposer,
            submitter
        );
        let mut with_session = operator.clone();
        with_session.session = Some(SessionId::new());
        let err = propose(&store, &layout, &with_session, submitter).unwrap_err();
        assert_eq!(err.code(), "bad_request");
    }
}

/// #221 review: a rollback copies overlay modes as they are (the store
/// accepts any permission bits), so any execute bit counts, not only 0755.
#[test]
fn any_execute_bit_makes_content_executable() {
    let (_dir, layout, store) = home();
    for (n, mode) in [(2, 0o700), (3, 0o644)] {
        let lock = store.lock().unwrap();
        let bytes = format!("generation {n}");
        let factory = store.manifest(g(1)).unwrap().factory_digest;
        store
            .write(
                &lock,
                &Manifest {
                    generation: g(n),
                    factory_digest: factory,
                    entries: vec![Entry {
                        domain: Domain::Andromeda,
                        path: "schedules/a.toml".into(),
                        op: EntryOp::Put {
                            sha256: store.objects().put(bytes.as_bytes()).unwrap(),
                            mode,
                            size: bytes.len() as u64,
                        },
                    }],
                },
                &meta(n, n - 1),
            )
            .unwrap();
        store.set_current(&lock, g(n)).unwrap();
    }
    let back = propose(
        &store,
        &layout,
        &request(json!({"base_generation": 3, "title": "back", "session": SessionId::new(), "rollback_to": 2})),
        Submitter::Harness,
    )
    .unwrap();
    assert!(back.classification.executable);
}

/// #221 review: a factory file that cannot be read, or a link in the
/// factory layer, is an error, not an absent file a rollback would delete.
#[test]
fn a_rollback_never_deletes_what_it_could_not_read() {
    let (_dir, layout, store) = home();
    let p = propose(
        &store,
        &layout,
        &harness_change(
            1,
            vec![put(
                "andromeda",
                "policy/link.toml",
                "0644",
                b"schema = 1\n",
            )],
        ),
        Submitter::Harness,
    )
    .unwrap();
    let lock = store.lock().unwrap();
    let factory = store.manifest(g(1)).unwrap().factory_digest;
    let Operation::Put { sha256, size, .. } = &p.operations[0] else {
        unreachable!()
    };
    store
        .write(
            &lock,
            &Manifest {
                generation: g(2),
                factory_digest: factory,
                entries: vec![Entry {
                    domain: Domain::Andromeda,
                    path: "policy/link.toml".into(),
                    op: EntryOp::Put {
                        sha256: sha256.clone(),
                        mode: 0o644,
                        size: *size,
                    },
                }],
            },
            &meta(2, 1),
        )
        .unwrap();
    store.set_current(&lock, g(2)).unwrap();
    drop(lock);
    std::fs::create_dir_all(layout.factory_harness.join("policy")).unwrap();
    std::os::unix::fs::symlink(
        "/etc/passwd",
        layout.factory_harness.join("policy/link.toml"),
    )
    .unwrap();
    let err = propose(
        &store,
        &layout,
        &request(json!({"base_generation": 2, "title": "back", "session": SessionId::new(), "rollback_to": 1})),
        Submitter::Harness,
    )
    .unwrap_err();
    assert!(matches!(err, ChangeError::Invalid(_)), "{err}");
}

/// #221 review: unknown fields inside an operation are refused too.
#[test]
fn unknown_fields_inside_an_operation_are_refused() {
    let mut op = put("andromeda", "schedules/a.toml", "0644", b"x");
    op["extra"] = json!(1);
    let value = json!({"base_generation": 1, "title": "t", "session": SessionId::new(), "operations": [op]});
    assert!(serde_json::from_value::<ChangeRequest>(value).is_err());
    let value = json!({"base_generation": 1, "title": "t", "session": SessionId::new(),
                       "operations": [{"op": "delete", "domain": "lisa", "path": "skills/a/SKILL.md", "mode": "0644"}]});
    assert!(serde_json::from_value::<ChangeRequest>(value).is_err());
}

/// #221 review: the wire formats, pinned: the request as sent, and the
/// proposal T08-7 stores.
#[test]
fn requests_and_proposals_match_their_goldens() {
    let (_dir, layout, store) = home();
    let session: SessionId = "4f2a9c1e-8b3d-4e6f-9a0b-1c2d3e4f5a6b".parse().unwrap();
    let request_json = json!({
        "base_generation": 1,
        "title": "add a schedule",
        "rationale": "asked for",
        "session": session,
        "operations": [
            put("andromeda", "schedules/daily.toml", "0644", b"schema = 1\n"),
            {"op": "delete", "domain": "lisa", "path": "skills/old/SKILL.md"},
        ],
    });
    let parsed: ChangeRequest = serde_json::from_value(request_json.clone()).unwrap();
    let proposal = propose(&store, &layout, &parsed, Submitter::Harness).unwrap();
    for (name, value) in [
        ("change_request", request_json),
        ("proposal", serde_json::to_value(&proposal).unwrap()),
    ] {
        let path = format!("{}/tests/golden/{name}.json", env!("CARGO_MANIFEST_DIR"));
        if std::env::var_os("ANDROMEDA_UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
            std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap() + "\n").unwrap();
        }
        let golden: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value, golden, "{name}");
    }
    let back: andromeda_harness::change::Proposal =
        serde_json::from_value(serde_json::to_value(&proposal).unwrap()).unwrap();
    assert_eq!(back, proposal);
}

fn meta(n: u64, parent: u64) -> Meta {
    Meta {
        generation: g(n),
        parent: Some(g(parent)),
        created_at: Utc::now(),
        source: Source::Drift {},
        proposer: "harness".into(),
        session: None,
        tainted: false,
        classification: None,
        title: format!("generation {n}"),
        verify: None,
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    }
}

//! Change submission (T08 §4.5, §4.7 V1–V4, T08-5).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{ChangeId, GenerationId, HarnessKind, Ring, SessionId};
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
    // Ring 1 is touched (harness.toml): rolling back is classified too.
    assert_eq!(to1.classification.ring, Ring::Ring1);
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

//! Previews and generation diffs (T08 §4.11, T08-12).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{GenerationId, SessionId};
use andromeda_harness::change::{
    ChangeRequest, MAX_DIFF_BYTES, Submitter, generation_diff, preview, propose,
};
use andromeda_harness::store::{Digest, GenerationStore};
use andromeda_harness::view::{Layout, ensure_active};
use chrono::Utc;
use serde_json::{Value, json};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-preview-{}-{}",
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

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

fn home() -> (Dir, Layout, GenerationStore) {
    let dir = Dir::new();
    let factory = dir.0.join("lib/defaults/harness");
    fs::create_dir_all(&factory).unwrap();
    fs::write(
        factory.join("harness.toml"),
        "schema = 1\n[drift]\nscan_interval_seconds = 30\n",
    )
    .unwrap();
    fs::write(
        factory.join("packages.toml"),
        "schema = 1\n[[apt]]\nname = \"jq\"\n",
    )
    .unwrap();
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

fn put(domain: &str, path: &str, mode: &str, content: &[u8]) -> Value {
    json!({"op": "put", "domain": domain, "path": path, "mode": mode, "content_b64": b64(content)})
}

#[allow(clippy::needless_pass_by_value)]
fn proposed(
    store: &GenerationStore,
    layout: &Layout,
    ops: Vec<Value>,
) -> andromeda_harness::change::Proposal {
    let request: ChangeRequest = serde_json::from_value(json!({
        "base_generation": 1, "title": "t", "session": SessionId::new(), "operations": ops
    }))
    .unwrap();
    propose(store, layout, &request, Submitter::Harness).unwrap()
}

#[test]
fn text_files_get_unified_diffs_binaries_their_size_and_digest() {
    let (_dir, layout, store) = home();
    let p = proposed(
        &store,
        &layout,
        vec![
            put(
                "andromeda",
                "harness.toml",
                "0755",
                b"schema = 1\n[drift]\nscan_interval_seconds = 60\n",
            ),
            put("andromeda", "tools/t/tool.toml", "0644", b"name = \"t\"\n"),
            put("andromeda", "tools/t/bin", "0755", b"\x7fELF\x00\x01"),
            json!({"op": "delete", "domain": "lisa", "path": "skills/old/SKILL.md"}),
        ],
    );
    let pv = preview(&store, &layout, &p).unwrap();
    assert_eq!(pv.digest, p.digest);
    let file = |path: &str| pv.files.iter().find(|f| f.path == path).unwrap().clone();
    let harness = file("harness.toml");
    let diff = harness.diff.unwrap();
    assert!(
        diff.starts_with("old mode 0644\nnew mode 0755\n--- a/harness.toml\n+++ b/harness.toml\n"),
        "{diff}"
    );
    assert!(
        diff.contains("-scan_interval_seconds = 30\n+scan_interval_seconds = 60\n"),
        "{diff}"
    );
    let new = file("tools/t/tool.toml").diff.unwrap();
    assert!(
        new.starts_with("--- /dev/null\n+++ b/tools/t/tool.toml\n"),
        "{new}"
    );
    let bin = file("tools/t/bin");
    assert_eq!(
        (bin.is_text, bin.diff, bin.size, bin.sha256),
        (false, None, Some(6), Some(Digest::of(b"\x7fELF\x00\x01")))
    );
    let gone = file("skills/old/SKILL.md");
    assert_eq!((gone.op, gone.is_text), ("delete", true));
    assert!(gone.diff.unwrap().contains("+++ /dev/null"));
    // The wire shape: a text file has no size or digest, a binary no diff.
    let json = serde_json::to_value(&pv).unwrap();
    let text = json["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "harness.toml")
        .unwrap();
    assert!(
        text.get("size").is_none()
            && text.get("sha256").is_none()
            && text.get("truncated").is_none()
    );
    let binary = json["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "tools/t/bin")
        .unwrap();
    assert!(binary.get("diff").is_none());
}

#[test]
fn long_diffs_are_cut_at_a_line_and_marked() {
    let (_dir, layout, store) = home();
    let long: String = (0..20_000).fold(String::new(), |mut s, i| {
        use std::fmt::Write;
        let _ = writeln!(s, "line {i}");
        s
    });
    let p = proposed(
        &store,
        &layout,
        vec![put("lisa", "skills/big/SKILL.md", "0644", long.as_bytes())],
    );
    let file = &preview(&store, &layout, &p).unwrap().files[0];
    let diff = file.diff.as_deref().unwrap();
    assert!(file.truncated);
    assert!(diff.len() <= MAX_DIFF_BYTES + 64, "{}", diff.len());
    assert!(diff.ends_with("… (diff truncated at 64 KiB)\n"));
    let body = diff.trim_end_matches("… (diff truncated at 64 KiB)\n");
    assert!(body.ends_with('\n'), "cut at a line");
}

#[test]
fn effects_name_restarts_and_package_changes() {
    let (_dir, layout, store) = home();
    let p = proposed(
        &store,
        &layout,
        vec![
            put("lisa", "mcp.json", "0644", b"{}"),
            put("andromeda", "services/web.toml", "0644", b"x"),
            put(
                "andromeda",
                "packages.toml",
                "0644",
                b"schema = 1\n[[apt]]\nname = \"ripgrep\"\n",
            ),
        ],
    );
    let effects = preview(&store, &layout, &p).unwrap().effects;
    assert_eq!(effects.restarts, ["lisa", "service:web"]);
    assert_eq!(effects.packages.install, ["apt:ripgrep"]);
    assert_eq!(effects.packages.remove, ["apt:jq"]);
}

#[test]
fn generation_diffs_compare_effective_content() {
    let (_dir, layout, store) = home();
    let p = proposed(
        &store,
        &layout,
        vec![put("andromeda", "harness.toml", "0644", b"schema = 1\n")],
    );
    // Stand in for apply (T08-8): the proposal's operations as generation 2.
    let lock = store.lock().unwrap();
    let mut entries: Vec<andromeda_harness::store::Entry> = Vec::new();
    for op in &p.operations {
        if let andromeda_harness::change::Operation::Put {
            domain,
            path,
            sha256,
            size,
            ..
        } = op
        {
            entries.push(andromeda_harness::store::Entry {
                domain: *domain,
                path: path.clone(),
                op: andromeda_harness::store::EntryOp::Put {
                    sha256: sha256.clone(),
                    mode: 0o644,
                    size: *size,
                },
            });
        }
    }
    let factory = store
        .manifest(GenerationId::new(1).unwrap())
        .unwrap()
        .factory_digest;
    let g2 = GenerationId::new(2).unwrap();
    store
        .write(
            &lock,
            &andromeda_harness::store::Manifest {
                generation: g2,
                factory_digest: factory,
                entries,
            },
            &andromeda_harness::store::Meta {
                generation: g2,
                parent: Some(GenerationId::new(1).unwrap()),
                created_at: Utc::now(),
                source: andromeda_harness::store::Source::Drift {},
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
    drop(lock);
    let files = generation_diff(&store, &layout, GenerationId::new(1).unwrap(), g2).unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0].diff.as_deref().unwrap().contains("-[drift]\n"));
    assert_eq!(generation_diff(&store, &layout, g2, g2).unwrap().len(), 0);
}

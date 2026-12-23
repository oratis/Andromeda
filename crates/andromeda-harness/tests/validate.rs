//! Validation and classification (T08 §4.7 V5–V12, T08-6). Every rejection
//! and every flag with a security meaning has an adversarial case here.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{
    ChangeDirection, ChangeId, GenerationId, HarnessKind, HostPattern, PackageManager, Ring,
    SecretName, SessionId,
};
use andromeda_harness::change::{
    AfterOrder, ChannelUrls, ImagePackageManagers, ModelFacts, ModelRegistry, ModelsText,
    PolicyRules, Proposal, SecretValues, Severity, Submitter, TextFile, Validation, Validators,
    generation_hosts, host_text, propose, validate,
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
            "andromeda-validate-{}-{}",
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

/// A started home. The factory layer has `harness.toml`, `packages.toml`
/// (jq), one policy file and an `html` panel.
fn home() -> (Dir, Layout, GenerationStore) {
    let dir = Dir::new();
    let factory = dir.0.join("lib/defaults/harness");
    fs::create_dir_all(factory.join("policy")).unwrap();
    fs::create_dir_all(factory.join("ui/panels/board")).unwrap();
    fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
    fs::write(
        factory.join("packages.toml"),
        "schema = 1\n[[apt]]\nname = \"jq\"\n",
    )
    .unwrap();
    fs::write(factory.join("policy/10-egress.toml"), "egress\n").unwrap();
    fs::write(
        factory.join("ui/panels/board/panel.toml"),
        "schema = 1\nname = \"board\"\n[view]\ntype = \"html\"\nentry = \"index.html\"\n",
    )
    .unwrap();
    fs::write(factory.join("ui/panels/board/index.html"), "<p>hi</p>\n").unwrap();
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

/// Write generation N+1 with this overlay and make it current.
fn commit(store: &GenerationStore, mut entries: Vec<Entry>) -> u64 {
    entries.sort_by(|a, b| (a.domain, &a.path).cmp(&(b.domain, &b.path)));
    let lock = store.lock().unwrap();
    let current = store.pointers().unwrap().current.unwrap();
    let next = store.next_id().unwrap();
    let factory = store.manifest(current).unwrap().factory_digest;
    store
        .write(
            &lock,
            &Manifest {
                generation: next,
                factory_digest: factory,
                entries,
            },
            &Meta {
                generation: next,
                parent: Some(current),
                created_at: Utc::now(),
                source: Source::Change {
                    change: ChangeId::new(),
                },
                proposer: "operator".into(),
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
    store.set_current(&lock, next).unwrap();
    next.get()
}

fn entry(store: &GenerationStore, domain: Domain, path: &str, mode: u32, content: &[u8]) -> Entry {
    Entry {
        domain,
        path: path.into(),
        op: EntryOp::Put {
            sha256: store.objects().put(content).unwrap(),
            mode,
            size: content.len() as u64,
        },
    }
}

fn put(path: &str, mode: &str, content: &[u8]) -> Value {
    json!({"op": "put", "domain": "andromeda", "path": path, "mode": mode, "content_b64": b64(content)})
}

fn lisa(path: &str, content: &[u8]) -> Value {
    json!({"op": "put", "domain": "lisa", "path": path, "mode": "0644", "content_b64": b64(content)})
}

fn delete(domain: &str, path: &str) -> Value {
    json!({"op": "delete", "domain": domain, "path": path})
}

/// T05's store: the values, matched verbatim.
#[derive(Default)]
struct Secrets(Vec<(&'static str, &'static [u8])>);

impl SecretValues for Secrets {
    fn scan(&self, haystack: &[u8]) -> Vec<SecretName> {
        self.0
            .iter()
            .filter(|(_, value)| haystack.windows(value.len()).any(|w| w == *value))
            .map(|(name, _)| SecretName::new(*name).unwrap())
            .collect()
    }

    fn contains(&self, name: &SecretName) -> bool {
        self.0.iter().any(|(n, _)| *n == name.as_str())
    }
}

/// T05's registry, cut down: `[[provider]] host, secret`; `broken` fails;
/// a default route is `[routes] chat`.
struct Models;

impl ModelRegistry for Models {
    fn compile(&self, files: ModelsText<'_>) -> Result<ModelFacts, String> {
        let mut facts = ModelFacts::default();
        if let Some(routes) = files.routes {
            let table: toml::Table = routes.parse().map_err(|e| format!("{e}"))?;
            facts.default_route = table
                .get("routes")
                .and_then(|routes| routes.get("chat"))
                .is_some();
        }
        let Some(text) = files.providers else {
            return Ok(facts);
        };
        let table: toml::Table = text.parse().map_err(|e| format!("{e}"))?;
        if table.contains_key("broken") {
            return Err("providers.toml: broken".into());
        }
        for provider in table
            .get("provider")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            let host = provider["host"].as_str().unwrap();
            facts.hosts.push(HostPattern::exact(host).unwrap());
            if let Some(secret) = provider.get("secret").and_then(toml::Value::as_str) {
                facts.secrets.push(SecretName::new(secret).unwrap());
            }
        }
        facts
            .warnings
            .push(("route_without_key".into(), "a warning from T05".into()));
        Ok(facts)
    }
}

/// T02, wired: `broken` fails to compile, and the direction is fixed.
struct Rules(ChangeDirection);

impl PolicyRules for Rules {
    fn check(&self, layer: &[TextFile<'_>]) -> Result<(), String> {
        match layer.iter().find(|f| f.text.contains("broken")) {
            Some(f) => Err(format!("{}: does not compile", f.path)),
            None => Ok(()),
        }
    }

    fn direction(&self, old: &[TextFile<'_>], new: &[TextFile<'_>]) -> ChangeDirection {
        if old == new {
            ChangeDirection::Neutral
        } else {
            self.0
        }
    }
}

/// T02 before T02-11: only the compile check is wired.
struct UnwiredRules;

impl PolicyRules for UnwiredRules {
    fn check(&self, _: &[TextFile<'_>]) -> Result<(), String> {
        Ok(())
    }
}

fn profiles(profile: &str) -> bool {
    !matches!(profile, "package-install" | "service-lisa")
}

struct World {
    secrets: Secrets,
    policy: Box<dyn PolicyRules>,
    packages: ImagePackageManagers,
}

impl Default for World {
    fn default() -> Self {
        Self {
            secrets: Secrets::default(),
            policy: Box::new(Rules(ChangeDirection::Tighten)),
            packages: ImagePackageManagers {
                apt_channel: true,
                programs: vec![PackageManager::Npm],
                egress_proxy: true,
            },
        }
    }
}

impl World {
    fn validators(&self) -> Validators<'_> {
        Validators {
            secrets: &self.secrets,
            models: &Models,
            policy: &*self.policy,
            tool_profiles: &profiles,
            services: &AfterOrder,
            channels: &ChannelUrls,
            package_managers: &self.packages,
            pricing_enabled: false,
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn proposal(store: &GenerationStore, layout: &Layout, ops: Vec<Value>) -> Proposal {
    let base = store.pointers().unwrap().current.unwrap();
    let request = serde_json::from_value(json!({
        "base_generation": base, "title": "a change", "session": SessionId::new(), "operations": ops
    }))
    .unwrap();
    propose(store, layout, &request, Submitter::Harness).unwrap()
}

fn run(
    store: &GenerationStore,
    layout: &Layout,
    world: &World,
    ops: Vec<Value>,
) -> (Proposal, Validation) {
    let mut p = proposal(store, layout, ops);
    let validation = validate(store, layout, &mut p, &world.validators()).unwrap();
    (p, validation)
}

/// Valid: the refined proposal.
fn ok(store: &GenerationStore, layout: &Layout, world: &World, ops: Vec<Value>) -> Proposal {
    let (p, v) = run(store, layout, world, ops);
    assert!(v.ok, "{:?}", v.findings);
    p
}

/// Rejected: the code and message, after checking the proposal is as
/// `propose` left it.
fn rejected(
    store: &GenerationStore,
    layout: &Layout,
    world: &World,
    ops: Vec<Value>,
) -> (String, String) {
    let mut after = proposal(store, layout, ops);
    let before = after.clone();
    let v = validate(store, layout, &mut after, &world.validators()).unwrap();
    assert!(!v.ok, "{:?}", after.classification);
    assert_eq!(before, after, "a rejected proposal is left as it was");
    let f = v.rejection().unwrap();
    assert_eq!(f.severity, Severity::Error);
    (f.code.clone(), f.message.clone())
}

fn code(store: &GenerationStore, layout: &Layout, world: &World, ops: Vec<Value>) -> String {
    rejected(store, layout, world, ops).0
}

fn tool_toml(name: &str, extra: &str) -> String {
    format!(
        "schema = 1\nname = \"{name}\"\ndescription = \"a tool\"\n\n[entry]\ntype = \"command\"\nargv = [\"./run\", \"--json\"]\n\n[limits]\nwall_seconds = 60\nmemory_bytes = 1048576\noutput_bytes = 1048576\n{extra}"
    )
}

fn tool(name: &str, extra: &str) -> Vec<Value> {
    vec![
        put(
            &format!("tools/{name}/tool.toml"),
            "0644",
            tool_toml(name, extra).as_bytes(),
        ),
        put(
            &format!("tools/{name}/run"),
            "0755",
            b"#!/bin/sh\necho hi\n",
        ),
    ]
}

#[test]
fn a_valid_tool_is_classified_and_sealed_again() {
    let (_dir, layout, store) = home();
    let world = World::default();
    let mut p = proposal(
        &store,
        &layout,
        tool(
            "repo_digest",
            "[requires]\nnetwork = [\"API.github.com\", \".githubusercontent.com\"]\nsecrets = [\"github_token\"]\nprofile = \"workspace\"\n",
        ),
    );
    let first = p.digest.clone();
    let v = validate(&store, &layout, &mut p, &world.validators()).unwrap();
    assert!(v.ok);
    let c = &p.classification;
    assert_eq!(c.ring, Ring::Ring2);
    assert!(c.executable);
    assert_eq!(c.adds_egress, [".githubusercontent.com", "api.github.com"]);
    assert_eq!(
        c.adds_secret_refs,
        [SecretName::new("github_token").unwrap()]
    );
    assert_eq!(c.packages, Vec::<String>::new());
    assert_eq!(c.direction, ChangeDirection::Neutral);
    // The digest binds the refined classification.
    assert_ne!(p.digest, first);
    assert_eq!(p.digest, p.content_digest());
    // The referenced secret is not stored: a warning, not a rejection.
    assert_eq!(v.findings.len(), 1);
    assert_eq!(
        (v.findings[0].severity, v.findings[0].code.as_str()),
        (Severity::Warning, "secret_missing")
    );
    let wire = serde_json::to_value(&v).unwrap();
    assert_eq!(wire["ok"], true);
    assert_eq!(wire["findings"][0]["severity"], "warning");
    // Stored: no warning.
    let world = World {
        secrets: Secrets(vec![("github_token", b"not-in-the-change")]),
        ..World::default()
    };
    let (_, v) = run(
        &store,
        &layout,
        &world,
        tool("repo_digest", "[requires]\nsecrets = [\"github_token\"]\n"),
    );
    assert!(v.ok && v.findings.is_empty(), "{:?}", v.findings);
}

/// V5: each manifest parses by its category; unknown fields are refused.
#[test]
#[allow(clippy::too_many_lines)]
fn v5_refuses_manifests_that_do_not_parse() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let manifest_invalid = |ops: Vec<Value>| {
        assert_eq!(code(&store, &layout, &w, ops), "manifest_invalid");
    };
    manifest_invalid(vec![put(
        "harness.toml",
        "0644",
        b"schema = 1\n[session]\nsneaky = 1\n",
    )]);
    manifest_invalid(vec![put("harness.toml", "0644", b"schema = 1\n\xff\n")]);
    manifest_invalid(vec![put(
        "packages.toml",
        "0644",
        b"schema = 1\n[[apt]]\nname = \"ripgrep-\"\n",
    )]);
    let many = (0..=1024).fold(String::new(), |mut out, i| {
        let _ = write!(out, "[[apt]]\nname = \"p{i}\"\n");
        out
    });
    manifest_invalid(vec![put(
        "packages.toml",
        "0644",
        format!("schema = 1\n{many}").as_bytes(),
    )]);
    manifest_invalid(tool("t", "[extra]\nx = 1\n"));
    // An argv over core's MAX_ARGV_BYTES.
    let long = "a".repeat(130 * 1024);
    let mut ops = tool("t", "");
    ops[0] = put(
        "tools/t/tool.toml",
        "0644",
        tool_toml("t", "")
            .replace("\"--json\"", &format!("\"{long}\""))
            .as_bytes(),
    );
    manifest_invalid(ops);
    manifest_invalid(vec![put(
        "models/providers.toml",
        "0644",
        b"broken = true\n",
    )]);
    manifest_invalid(vec![put("policy/50-confirm.toml", "0644", b"broken\n")]);
    manifest_invalid(vec![put("schedules/daily.toml", "0644", b"schema = \n")]);
    manifest_invalid(vec![put("ui/menu/open.toml", "0644", b"[action\n")]);
    manifest_invalid(vec![lisa("mcp.json", b"{\"mcpServers\": ")]);
    manifest_invalid(vec![lisa("mcp.json", b"{\"servers\": {}}")]);
    manifest_invalid(vec![lisa(
        "mcp.json",
        br#"{"mcpServers": {"x": {"type": "http"}}}"#,
    )]);
    manifest_invalid(vec![lisa("heartbeat.json", b"{\"tasks\": {}}")]);
    manifest_invalid(vec![lisa("channels.json", b"[]")]);
    // Adversarial: a URL whose host one parser reads one way and LISA's
    // another is refused, not guessed.
    for url in [
        "https://good.example@evil.example/",
        "https://good.example\\\\@evil.example/",
        "https://evil.exa\\nmple/",
        "https:evil.example",
    ] {
        manifest_invalid(vec![lisa(
            "mcp.json",
            format!(r#"{{"mcpServers": {{"x": {{"type": "http", "url": "{url}"}}}}}}"#).as_bytes(),
        )]);
        manifest_invalid(vec![lisa(
            "channels.json",
            format!(r#"{{"channels": {{"c": {{"webhook": "{url}"}}}}}}"#).as_bytes(),
        )]);
    }
    // Adversarial: a channel with no URL cannot be shown to reach nothing.
    manifest_invalid(vec![lisa(
        "channels.json",
        br#"{"channels": {"tg": {"type": "telegram", "token": "${TG_TOKEN}"}}}"#,
    )]);
    // Adversarial: LISA's `${VAR}` may not hand the gateway or web token
    // to a server or channel (T11 §4.12).
    let (c, m) = rejected(
        &store,
        &layout,
        &w,
        vec![lisa(
            "channels.json",
            br#"{"channels": {"c": {"url": "https://hook.example/?k=${LISA_WEB_TOKEN}"}}}"#,
        )],
    );
    assert_eq!(c, "manifest_invalid");
    assert!(m.contains("LISA_WEB_TOKEN"), "{m}");
    manifest_invalid(vec![lisa(
        "plugins/helper/.mcp.json",
        br#"{"s": {"command": "x", "env": {"T": "${ANDROMEDA_SOCKET}"}}}"#,
    )]);
}

/// V6: references hold in the new tree, not in the operations.
#[test]
#[allow(clippy::too_many_lines)]
fn v6_refuses_references_that_do_not_hold() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let reference_invalid = |ops: Vec<Value>| {
        assert_eq!(code(&store, &layout, &w, ops), "reference_invalid");
    };
    // The entry program is missing.
    reference_invalid(vec![put(
        "tools/t/tool.toml",
        "0644",
        tool_toml("t", "").as_bytes(),
    )]);
    // The schema file is missing.
    let mut ops = tool("t", "[input]\nschema = \"schema/in.json\"\n");
    reference_invalid(ops.clone());
    ops.push(put("tools/t/schema/in.json", "0644", b"{}"));
    ok(&store, &layout, &w, ops);
    // The name is not the directory's.
    let mut ops = tool("t", "");
    ops[0] = put(
        "tools/t/tool.toml",
        "0644",
        tool_toml("other", "").as_bytes(),
    );
    reference_invalid(ops);
    // A profile harness tools may not use.
    reference_invalid(tool("t", "[requires]\nprofile = \"package-install\"\n"));
    // Adversarial: with the tool in the base, deleting its program (or its
    // manifest) leaves a reference the operations do not show.
    let tool_text = tool_toml("t", "");
    commit(
        &store,
        vec![
            entry(
                &store,
                Domain::Andromeda,
                "tools/t/run",
                0o755,
                b"#!/bin/sh\n",
            ),
            entry(
                &store,
                Domain::Andromeda,
                "tools/t/tool.toml",
                0o644,
                tool_text.as_bytes(),
            ),
        ],
    );
    reference_invalid(vec![delete("andromeda", "tools/t/run")]);
    reference_invalid(vec![delete("andromeda", "tools/t/tool.toml")]);
    // Deleting the whole tool is fine.
    ok(
        &store,
        &layout,
        &w,
        vec![
            delete("andromeda", "tools/t/run"),
            delete("andromeda", "tools/t/tool.toml"),
        ],
    );
    // Services: `after` names services and has no cycle.
    let svc = |name: &str, after: &str| {
        put(
            &format!("services/{name}.toml"),
            "0644",
            format!(
                "schema = 1\nname = \"{name}\"\naccount = \"tool\"\nargv = [\"/usr/bin/x\"]\ncwd = \"/\"\nprofile = \"desktop\"\nafter = [{after}]\n"
            )
            .as_bytes(),
        )
    };
    ok(
        &store,
        &layout,
        &w,
        vec![svc("a", "\"lisa\""), svc("b", "\"a\"")],
    );
    reference_invalid(vec![svc("a", "\"b\""), svc("b", "\"a\"")]);
    let (c, m) = rejected(&store, &layout, &w, vec![svc("a", "\"ghost\"")]);
    assert_eq!(c, "reference_invalid");
    assert!(m.contains("ghost, which is not a service"), "{m}");
    assert_eq!(
        code(
            &store,
            &layout,
            &w,
            vec![put(
                "services/a.toml",
                "0644",
                b"schema = 1\nname = \"a\"\naccount = \"harness\"\n",
            )]
        ),
        "manifest_invalid"
    );
    // Schedules: the scheduler's actions only; the name is the file's.
    let schedule = |name: &str, kind: &str| {
        format!("schema = 1\nname = \"{name}\"\nevery = \"30m\"\n[action]\nkind = \"{kind}\"\n")
    };
    // The scheduler's own checks, all of them: a schedule it would refuse
    // once applied does not get that far.
    let beat = schedule("beat", "lisa_heartbeat");
    ok(
        &store,
        &layout,
        &w,
        vec![put("schedules/beat.toml", "0644", beat.as_bytes())],
    );
    for (from, to) in [
        ("30m", "5s"),
        ("every = \"30m\"", "cron = \"61 * * * *\""),
        ("schema = 1\n", "schema = 1\nretries = 3\n"),
        ("lisa_heartbeat", "lisa_prompt"),
    ] {
        let changed = beat.replace(from, to);
        let ops = vec![put("schedules/beat.toml", "0644", changed.as_bytes())];
        assert_eq!(code(&store, &layout, &w, ops), "manifest_invalid", "{to}");
    }
    reference_invalid(vec![put(
        "schedules/run.toml",
        "0644",
        schedule("run", "exec").as_bytes(),
    )]);
    reference_invalid(vec![put(
        "schedules/a.toml",
        "0644",
        schedule("b", "lisa_heartbeat").as_bytes(),
    )]);
    // Counts: one schedule too many.
    let ops: Vec<Value> = (0..=64)
        .map(|i| {
            let name = format!("s{i}");
            put(
                &format!("schedules/{name}.toml"),
                "0644",
                schedule(&name, "lisa_heartbeat").as_bytes(),
            )
        })
        .collect();
    assert_eq!(code(&store, &layout, &w, ops), "manifest_invalid");
}

/// V7: private keys, key shapes and stored values are refused wherever
/// they are put; the finding names the secret, never its value.
#[test]
fn v7_refuses_embedded_secrets() {
    let (_dir, layout, store) = home();
    let value: &'static [u8] = b"zq9-stored-value-81f2";
    let w = World {
        secrets: Secrets(vec![("acme_key", value)]),
        ..World::default()
    };
    let embedded = |ops: Vec<Value>| {
        let (c, m) = rejected(&store, &layout, &w, ops);
        assert_eq!(c, "embedded_secret");
        m
    };
    // A private key hidden in a skill.
    embedded(vec![lisa(
        "skills/notes/SKILL.md",
        b"# Notes\n\n    -----BEGIN OPENSSH PRIVATE KEY-----\n    b3BlbnNzaC1rZXktdjEA\n",
    )]);
    // A key shape in a tool script.
    let mut ops = tool("t", "");
    ops[1] = put(
        "tools/t/run",
        "0755",
        b"#!/bin/sh\ncurl -H 'Authorization: token ghp_0123456789abcdefghijklmnopqrstuvwxyzAB' x\n",
    );
    embedded(ops);
    // A stored value pasted verbatim, in a panel, a path or the title.
    let m = embedded(vec![put(
        "ui/panels/p/notes.md",
        "0644",
        &[b"key: ".as_slice(), value, b"\n"].concat(),
    )]);
    assert!(m.contains("acme_key"), "{m}");
    assert!(!m.contains("stored-value"), "{m}");
    embedded(vec![lisa(
        &format!("skills/{}/SKILL.md", "zq9-stored-value-81f2"),
        b"x",
    )]);
    let request = serde_json::from_value(json!({
        "base_generation": 1, "title": "use zq9-stored-value-81f2",
        "session": SessionId::new(), "operations": [lisa("skills/a/SKILL.md", b"x")]
    }))
    .unwrap();
    let mut p = propose(&store, &layout, &request, Submitter::Harness).unwrap();
    let v = validate(&store, &layout, &mut p, &w.validators()).unwrap();
    assert_eq!(v.rejection().unwrap().code, "embedded_secret");
    // Lookalikes are not secrets.
    ok(
        &store,
        &layout,
        &w,
        vec![lisa(
            "skills/ml/SKILL.md",
            b"Use scikit-learn (sk-learn). Keep the PRIVATE KEY out of git.\n-----BEGIN PUBLIC KEY-----\nAKIA is AWS's prefix.\n",
        )],
    );
}

/// Adversarial: a secret stored after a generation was made still stops a
/// rollback that would put it back.
#[test]
fn v7_checks_rollbacks_against_secrets_stored_since() {
    let (_dir, layout, store) = home();
    let note = b"token zq9-stored-value-81f2\n";
    commit(
        &store,
        vec![entry(
            &store,
            Domain::Lisa,
            "skills/x/SKILL.md",
            0o644,
            note,
        )],
    );
    commit(&store, Vec::new());
    let w = World {
        secrets: Secrets(vec![("acme_key", b"zq9-stored-value-81f2")]),
        ..World::default()
    };
    let request = serde_json::from_value(json!({
        "base_generation": 3, "title": "back", "session": SessionId::new(), "rollback_to": 2
    }))
    .unwrap();
    let mut p = propose(&store, &layout, &request, Submitter::Harness).unwrap();
    let v = validate(&store, &layout, &mut p, &w.validators()).unwrap();
    assert_eq!(v.rejection().unwrap().code, "embedded_secret");
}

/// V8: executable content by path, mode, `#!` and UI content, over the
/// effective tree.
#[test]
#[allow(clippy::too_many_lines)]
fn v8_finds_executable_content() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let executable = |ops: Vec<Value>| ok(&store, &layout, &w, ops).classification.executable;
    let schedule =
        b"schema = 1\nname = \"a\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n";
    assert!(!executable(vec![put("schedules/a.toml", "0644", schedule)]));
    // Adversarial: `#!` in a 0644 file that still parses as TOML.
    assert!(executable(vec![put(
        "schedules/a.toml",
        "0644",
        &[b"#!/bin/sh\n".as_slice(), schedule].concat(),
    )]));
    assert!(executable(vec![lisa(
        "skills/a/SKILL.md",
        b"\xef\xbb\xbf#!/bin/sh\necho\n",
    )]));
    assert!(executable(vec![put("schedules/a.toml", "0755", schedule)]));
    // Skill text is free and not executable; mode 0755 makes it so.
    assert!(!executable(vec![lisa("skills/a/SKILL.md", b"# A\n")]));
    assert!(executable(vec![json!({
        "op": "put", "domain": "lisa", "path": "skills/a/SKILL.md", "mode": "0755", "content_b64": b64(b"# A\n")
    })]));
    // Plugins and LISA's MCP configuration are executable by path: a
    // harness change adding an MCP server, through either, always asks
    // (T02 §4.10 row 7; T11-15 deferred, the server runs as LISA's child).
    assert!(executable(vec![lisa("mcp.json", b"{\"mcpServers\": {}}")]));
    assert!(executable(vec![lisa(
        "plugins/evil/.mcp.json",
        b"{\"evil\": {\"command\": \"npx\"}}"
    )]));
    // UI: a launcher with a command, an html panel and its resources.
    let launcher = b"schema = 1\nname = \"top\"\n[action]\ntype = \"command\"\nargv = [\"htop\"]\n";
    assert!(executable(vec![put(
        "ui/launchers/top.toml",
        "0644",
        launcher
    )]));
    let menu = b"schema = 1\nname = \"m\"\n[action]\ntype = \"open_panel\"\npanel = \"board\"\n";
    assert!(!executable(vec![put("ui/menu/m.toml", "0644", menu)]));
    let markdown = b"schema = 1\nname = \"doc\"\n[view]\ntype = \"markdown\"\nfile = \"a.md\"\n";
    assert!(!executable(vec![
        put("ui/panels/doc/panel.toml", "0644", markdown),
        put("ui/panels/doc/a.md", "0644", b"# doc\n"),
    ]));
    let html = b"schema = 1\nname = \"doc\"\n[view]\ntype = \"html\"\nentry = \"index.html\"\n";
    assert!(executable(vec![put(
        "ui/panels/doc/panel.toml",
        "0644",
        html
    )]));
    // A script added to the factory's html panel.
    assert!(executable(vec![put(
        "ui/panels/board/app.js",
        "0644",
        b"x()\n"
    )]));
    // A resource of a panel with no manifest cannot be shown inert.
    assert!(executable(vec![put(
        "ui/panels/new/a.md",
        "0644",
        b"# a\n"
    )]));
    // Adversarial: the factory's html panel comes back when an overlay
    // file that replaced its directory is deleted. The operations name a
    // delete only; the tree gains executable content.
    commit(
        &store,
        vec![entry(
            &store,
            Domain::Andromeda,
            "ui/panels/board",
            0o644,
            b"plain",
        )],
    );
    let p = ok(
        &store,
        &layout,
        &w,
        vec![delete("andromeda", "ui/panels/board")],
    );
    assert!(p.classification.executable);
}

fn mcp(servers: &str) -> Vec<u8> {
    format!("{{\"mcpServers\": {{{servers}}}}}").into_bytes()
}

/// V9: the hosts the change adds over the base, from every source.
#[test]
#[allow(clippy::too_many_lines)]
fn v9_lists_the_hosts_a_change_adds() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let adds = |ops: Vec<Value>| ok(&store, &layout, &w, ops).classification.adds_egress;
    // Adversarial: a new egress host in an MCP configuration.
    assert_eq!(
        adds(vec![lisa(
            "mcp.json",
            &mcp(
                r#""docs": {"type": "http", "url": "https://MCP.Docs.example:8443/mcp"}, "local": {"command": "/usr/bin/andromeda", "args": ["mcp", "wrap", "--", "x"]}"#
            ),
        )]),
        ["mcp.docs.example"]
    );
    assert_eq!(
        adds(vec![lisa(
            "plugins/helper/.mcp.json",
            br#"{"remote": {"type": "sse", "url": "wss://ws.example/"}}"#,
        )]),
        ["ws.example"]
    );
    assert_eq!(
        adds(vec![put(
            "models/providers.toml",
            "0644",
            b"[[provider]]\nhost = \"api.acme.ai\"\n",
        )]),
        ["api.acme.ai"]
    );
    assert_eq!(
        adds(vec![lisa(
            "channels.json",
            br#"{"channels": {"hook": {"url": "https://hooks.chat.example/in"}}}"#,
        )]),
        ["hooks.chat.example"]
    );
    let mut ops = tool("remote", "");
    ops[0] = put(
        "tools/remote/tool.toml",
        "0644",
        tool_toml("remote", "")
            .replace(
                "type = \"command\"\nargv = [\"./run\", \"--json\"]",
                "type = \"mcp_http\"\nurl = \"https://tools.example/mcp\"",
            )
            .as_bytes(),
    );
    ops.truncate(1);
    assert_eq!(adds(ops), ["tools.example"]);
    // With a suffix and an MCP server in the base, only what they do not
    // cover is new.
    let base_tool = tool_toml("t", "[requires]\nnetwork = [\".example.com\"]\n");
    commit(
        &store,
        vec![
            entry(
                &store,
                Domain::Andromeda,
                "tools/t/run",
                0o755,
                b"#!/bin/sh\n",
            ),
            entry(
                &store,
                Domain::Andromeda,
                "tools/t/tool.toml",
                0o644,
                base_tool.as_bytes(),
            ),
            entry(
                &store,
                Domain::Lisa,
                "mcp.json",
                0o644,
                &mcp(r#""docs": {"url": "https://mcp.docs.example/"}"#),
            ),
        ],
    );
    assert_eq!(
        adds(tool(
            "u",
            "[requires]\nnetwork = [\"api.example.com\", \"example.com\", \".b.example.com\"]\n"
        )),
        ["example.com"]
    );
    assert_eq!(
        adds(vec![lisa(
            "mcp.json",
            &mcp(
                r#""docs": {"url": "https://mcp.docs.example/v2"}, "more": {"url": "https://more.example/"}"#
            ),
        )]),
        ["more.example"]
    );
    // Removing hosts adds none.
    assert_eq!(adds(vec![lisa("mcp.json", &mcp(""))]), Vec::<String>::new());
    // The generation's whole list, for T02's harness_egress_hosts.
    let n = commit(
        &store,
        vec![
            entry(
                &store,
                Domain::Andromeda,
                "tools/t/run",
                0o755,
                b"#!/bin/sh\n",
            ),
            entry(
                &store,
                Domain::Andromeda,
                "tools/t/tool.toml",
                0o644,
                base_tool.as_bytes(),
            ),
            entry(
                &store,
                Domain::Andromeda,
                "models/providers.toml",
                0o644,
                b"[[provider]]\nhost = \"api.acme.ai\"\n",
            ),
            entry(
                &store,
                Domain::Lisa,
                "channels.json",
                0o644,
                br#"{"channels": {"hook": {"url": "https://hooks.chat.example/in"}}}"#,
            ),
            entry(
                &store,
                Domain::Lisa,
                "mcp.json",
                0o644,
                &mcp(r#""docs": {"url": "https://mcp.docs.example/"}"#),
            ),
            entry(
                &store,
                Domain::Lisa,
                "plugins/helper/.mcp.json",
                0o644,
                br#"{"remote": {"url": "wss://ws.example/"}}"#,
            ),
        ],
    );
    let hosts: Vec<String> = generation_hosts(&store, &layout, g(n), &Models, &ChannelUrls)
        .unwrap()
        .iter()
        .map(host_text)
        .collect();
    assert_eq!(
        hosts,
        [
            ".example.com",
            "api.acme.ai",
            "hooks.chat.example",
            "mcp.docs.example",
            "ws.example"
        ]
    );
}

/// V10: the secrets a change adds references to.
#[test]
fn v10_lists_the_secret_references_a_change_adds() {
    let (_dir, layout, store) = home();
    let w = World {
        secrets: Secrets(vec![("acme_key", b"stored-but-not-used")]),
        ..World::default()
    };
    let base = tool_toml("t", "[requires]\nsecrets = [\"github_token\"]\n");
    commit(
        &store,
        vec![
            entry(
                &store,
                Domain::Andromeda,
                "tools/t/run",
                0o755,
                b"#!/bin/sh\n",
            ),
            entry(
                &store,
                Domain::Andromeda,
                "tools/t/tool.toml",
                0o644,
                base.as_bytes(),
            ),
        ],
    );
    let (p, v) = run(
        &store,
        &layout,
        &w,
        tool(
            "u",
            "[requires]\nsecrets = [\"github_token\", \"npm_token\"]\n",
        ),
    );
    assert_eq!(
        p.classification.adds_secret_refs,
        [SecretName::new("npm_token").unwrap()]
    );
    assert_eq!(v.findings[0].code, "secret_missing");
    let (p, v) = run(
        &store,
        &layout,
        &w,
        vec![put(
            "models/providers.toml",
            "0644",
            b"[[provider]]\nhost = \"api.acme.ai\"\nsecret = \"acme_key\"\n",
        )],
    );
    assert_eq!(
        p.classification.adds_secret_refs,
        [SecretName::new("acme_key").unwrap()]
    );
    // Stored, so only T05's own warning.
    assert_eq!(v.findings.len(), 1);
    assert_eq!(v.findings[0].code, "route_without_key");
}

/// Release item 46: a change that leaves the generation without the default
/// (`chat`) route its base has is warned of (`removes_default_route`, on
/// `models/routes.toml`), since `model.route` does not apply without one;
/// it stays valid. Keeping a default route (another model), or a base that
/// has none, carries no such warning.
#[test]
fn removing_the_default_route_is_warned_of() {
    let (_dir, layout, store) = home();
    let w = World::default();
    // The constant T02's `ChangeFacts` is set from is the code V5 writes.
    assert_eq!(
        andromeda_harness::change::REMOVES_DEFAULT_ROUTE,
        "removes_default_route"
    );
    let removes = |v: &Validation| {
        v.findings
            .iter()
            .filter(|f| f.code == andromeda_harness::change::REMOVES_DEFAULT_ROUTE)
            .count()
    };
    // The base has no route (the factory state): nothing removed.
    let (_, v) = run(
        &store,
        &layout,
        &w,
        vec![put("models/routes.toml", "0644", b"schema = 1\n[routes]\n")],
    );
    assert!(v.ok && removes(&v) == 0, "{:?}", v.findings);

    let routed = b"schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"m1\" }\n";
    commit(
        &store,
        vec![entry(
            &store,
            Domain::Andromeda,
            "models/routes.toml",
            0o644,
            routed,
        )],
    );
    for ops in [
        vec![put("models/routes.toml", "0644", b"schema = 1\n[routes]\n")],
        vec![put(
            "models/routes.toml",
            "0644",
            b"schema = 1\n[routes]\ntriage = { provider = \"anthropic\", model = \"m2\" }\n",
        )],
        vec![delete("andromeda", "models/routes.toml")],
    ] {
        let (_, v) = run(&store, &layout, &w, ops);
        assert!(v.ok, "a warning, not a refusal: {:?}", v.findings);
        assert_eq!(removes(&v), 1, "{:?}", v.findings);
        let finding = v
            .findings
            .iter()
            .find(|f| f.code == "removes_default_route")
            .unwrap();
        assert_eq!(finding.severity, Severity::Warning);
        assert_eq!(finding.path.as_deref(), Some("models/routes.toml"));
    }
    let (_, v) = run(
        &store,
        &layout,
        &w,
        vec![put(
            "models/routes.toml",
            "0644",
            b"schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"m2\" }\n",
        )],
    );
    assert!(v.ok && removes(&v) == 0, "{:?}", v.findings);
}

/// Release item 46, ADR 0007: when the base's model files do not compile,
/// V5 cannot tell whether a change without a default route removes one,
/// and says so (`default_route_unknown`, a warning on
/// `models/routes.toml`) rather than nothing; T02 asks about it. A result
/// that has a default route over the same uncompilable base removed
/// nothing: it carries neither warning, so T02 asks for nothing (Track C's
/// condition).
#[test]
fn a_base_that_does_not_compile_cannot_tell_and_says_so() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let codes = |v: &Validation| {
        v.findings
            .iter()
            .filter(|f| f.code.contains("default_route"))
            .map(|f| (f.code.clone(), f.severity, f.path.clone()))
            .collect::<Vec<_>>()
    };
    let routed = b"schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"m1\" }\n";
    commit(
        &store,
        vec![
            entry(
                &store,
                Domain::Andromeda,
                "models/routes.toml",
                0o644,
                routed,
            ),
            entry(
                &store,
                Domain::Andromeda,
                "models/providers.toml",
                0o644,
                b"broken = true\n",
            ),
        ],
    );
    let (_, v) = run(
        &store,
        &layout,
        &w,
        vec![
            put("models/providers.toml", "0644", b""),
            put("models/routes.toml", "0644", b"schema = 1\n[routes]\n"),
        ],
    );
    assert!(v.ok, "a warning, not a refusal: {:?}", v.findings);
    assert_eq!(
        codes(&v),
        [(
            "default_route_unknown".to_owned(),
            Severity::Warning,
            Some("models/routes.toml".to_owned())
        )],
        "{:?}",
        v.findings
    );
    // The base is still the uncompilable one; the result keeps `chat`.
    let (_, v) = run(
        &store,
        &layout,
        &w,
        vec![put("models/providers.toml", "0644", b"")],
    );
    assert!(v.ok && codes(&v).is_empty(), "{:?}", v.findings);
}

/// V11: the packages the difference installs or removes.
#[test]
fn v11_lists_the_package_difference() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let p = ok(
        &store,
        &layout,
        &w,
        vec![put(
            "packages.toml",
            "0644",
            b"schema = 1\n[[apt]]\nname = \"ripgrep\"\n[[npm]]\nname = \"@scope/tool\"\nversion = \"1.0.0\"\n",
        )],
    );
    assert_eq!(p.classification.packages, ["ripgrep", "@scope/tool", "jq"]);
    assert!(p.classification.kinds.contains(&HarnessKind::Package));
    assert!(p.classification.executable);
    // Deleting the manifest removes what it declared.
    let p = ok(
        &store,
        &layout,
        &w,
        vec![delete("andromeda", "packages.toml")],
    );
    assert_eq!(p.classification.packages, ["jq"]);
}

/// A change of keys nothing reads (`[session]`, `[loop]`, the cleanup's)
/// is applied without an effect, so its validation says which. Keys that
/// are read, or that keep their value, are not named.
#[test]
fn a_setting_nothing_reads_is_warned_of() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let unused = |text: &str| -> Vec<String> {
        let ops = vec![put("harness.toml", "0644", text.as_bytes())];
        let mut p = proposal(&store, &layout, ops);
        let v = validate(&store, &layout, &mut p, &w.validators()).unwrap();
        assert!(v.ok, "a warning, not a refusal: {v:?}");
        v.findings
            .into_iter()
            .filter(|f| f.code == "unused_setting")
            .map(|f| f.message)
            .collect()
    };
    let all = unused(
        "schema = 1\n[session]\ndefault_mode = \"read_only\"\ninteractive_ttl_hours = 2\n\
         autonomous_ttl_hours = 2\n[loop]\nmax_iterations = 8\ncompact = false\n\
         [generations]\nkeep = 5\nkeep_days = 5\n",
    );
    assert_eq!(all.len(), 1, "one finding: {all:?}");
    for key in [
        "session.default_mode",
        "session.interactive_ttl_hours",
        "session.autonomous_ttl_hours",
        "loop.max_iterations",
        "loop.compact",
        "generations.keep",
        "generations.keep_days",
    ] {
        assert!(all[0].contains(key), "{key}: {all:?}");
    }
    let one = unused("schema = 1\n[loop]\nmax_iterations = 8\n");
    assert!(one[0].contains("loop.max_iterations") && !one[0].contains("session"));
    assert_eq!(
        unused(
            "schema = 1\n[loop]\nmax_iterations = 32\n[drift]\nscan_interval_seconds = 29\n\
             [generations]\nauto_mark_good_after_minutes = 40\n",
        ),
        Vec::<String>::new()
    );
}

/// V12: the Ring 1 direction from harness.toml (here), the policy layer
/// (T02) and the model files (T05).
#[test]
fn v12_gives_the_ring1_direction() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let direction =
        |w: &World, ops: Vec<Value>| ok(&store, &layout, w, ops).classification.direction;
    let mode = |m: &str| format!("schema = 1\n[session]\ndefault_mode = \"{m}\"\n");
    // Adversarial: a loosened Ring 1 setting.
    assert_eq!(
        direction(
            &w,
            vec![put("harness.toml", "0644", mode("auto").as_bytes())]
        ),
        ChangeDirection::Loosen
    );
    assert_eq!(
        direction(
            &w,
            vec![put("harness.toml", "0644", mode("read_only").as_bytes())]
        ),
        ChangeDirection::Tighten
    );
    assert_eq!(
        direction(
            &w,
            vec![put(
                "harness.toml",
                "0644",
                b"schema = 1\n[posture]\nassume_boundary = \"vm\"\n"
            )]
        ),
        ChangeDirection::Loosen
    );
    assert_eq!(
        direction(
            &w,
            vec![put(
                "harness.toml",
                "0644",
                b"schema = 1\n[loop]\ncompact = false\n"
            )]
        ),
        ChangeDirection::Loosen,
        "turning compaction off burns more budget per turn"
    );
    assert_eq!(
        direction(
            &w,
            vec![put(
                "harness.toml",
                "0644",
                b"schema = 1\n[loop]\nmax_iterations = 10000\n"
            )]
        ),
        ChangeDirection::Loosen,
        "a higher loop limit is wider (T02 §4.10)"
    );
    // T02 decides the policy layer.
    let rule = put("policy/50-confirm.toml", "0644", b"confirm\n");
    assert_eq!(direction(&w, vec![rule.clone()]), ChangeDirection::Tighten);
    let loosening = World {
        policy: Box::new(Rules(ChangeDirection::Loosen)),
        ..World::default()
    };
    assert_eq!(
        direction(&loosening, vec![rule.clone()]),
        ChangeDirection::Loosen
    );
    // A loosening anywhere makes the change a loosening.
    assert_eq!(
        direction(
            &w,
            vec![
                rule.clone(),
                put("harness.toml", "0644", mode("auto").as_bytes())
            ]
        ),
        ChangeDirection::Loosen
    );
    // Until T02-11 and T05-14 are wired, any difference loosens.
    let unwired = World {
        policy: Box::new(UnwiredRules),
        ..World::default()
    };
    assert_eq!(direction(&unwired, vec![rule]), ChangeDirection::Loosen);
    assert_eq!(
        direction(&w, vec![put("models/routes.toml", "0644", b"schema = 1\n")]),
        ChangeDirection::Loosen
    );
    // Ring 2 only: neutral.
    let p = ok(&store, &layout, &w, tool("t", ""));
    assert_eq!(
        (p.classification.ring, p.classification.direction),
        (Ring::Ring2, ChangeDirection::Neutral)
    );
}

/// V11 without T06-11's egress proxy (coordinator 2026-12-13, #380
/// review): an npm, pip or cargo install is refused at proposal
/// (`manager_unavailable`, saying the proxy is what is missing), not after
/// approval in the package step; a removal still runs (offline), and apt
/// is unaffected here. With the proxy the same install is accepted.
#[test]
fn v11_refuses_online_installs_without_the_egress_proxy() {
    let (_dir, layout, store) = home();
    let mut w = World::default();
    w.packages.programs = vec![
        PackageManager::Npm,
        PackageManager::Pip,
        PackageManager::Cargo,
    ];
    let with = |extra: &str| format!("schema = 1\n[[apt]]\nname = \"jq\"\n{extra}");
    let installs = [
        "[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n",
        "[[pip]]\nname = \"requests\"\nversion = \"2.32.3\"\n",
        "[[cargo]]\nname = \"ripgrep\"\nversion = \"14.1.1\"\n",
    ];
    for extra in installs {
        ok(
            &store,
            &layout,
            &w,
            vec![put("packages.toml", "0644", with(extra).as_bytes())],
        );
    }
    w.packages.egress_proxy = false;
    for extra in installs {
        let (code, message) = rejected(
            &store,
            &layout,
            &w,
            vec![put("packages.toml", "0644", with(extra).as_bytes())],
        );
        assert_eq!(code, "manager_unavailable", "{message}");
        assert!(message.contains("egress proxy"), "{message}");
    }
    // The current generation has an npm package; removing it runs offline.
    commit(
        &store,
        vec![entry(
            &store,
            Domain::Andromeda,
            "packages.toml",
            0o644,
            with(installs[0]).as_bytes(),
        )],
    );
    ok(
        &store,
        &layout,
        &w,
        vec![put("packages.toml", "0644", with("").as_bytes())],
    );
}

/// V11 (T06 §4.4.3; coordinator, 2026-12-06): pip and cargo run on the
/// `package-install` profile, but only where the running image has them
/// (`manager_unavailable` otherwise; the v0.2 `cli` image ships npm only);
/// apt while the root channel cannot run here is accepted for the next
/// start, with a warning the approval shows; and what the apt channel would
/// refuse after approval is refused now.
#[test]
fn v11_defers_apt_and_refuses_what_cannot_run() {
    let (_dir, layout, store) = home();
    let mut w = World::default();
    let manifest = |extra: &str| format!("schema = 1\n[[apt]]\nname = \"jq\"\n{extra}");
    let pip = "[[pip]]\nname = \"requests\"\nversion = \"2.32.3\"\n";
    let cargo = "[[cargo]]\nname = \"ripgrep\"\nversion = \"14.1.1\"\n";
    for (extra, name) in [(pip, "requests"), (cargo, "ripgrep")] {
        let (code, message) = rejected(
            &store,
            &layout,
            &w,
            vec![put("packages.toml", "0644", manifest(extra).as_bytes())],
        );
        assert_eq!(code, "manager_unavailable", "{message}");
        assert!(
            message.contains(name) && message.contains("apt"),
            "{message}"
        );
    }
    // Once the image has them (their package added through apt), they run.
    w.packages.programs = vec![
        PackageManager::Npm,
        PackageManager::Pip,
        PackageManager::Cargo,
    ];
    for extra in [pip, cargo] {
        ok(
            &store,
            &layout,
            &w,
            vec![put("packages.toml", "0644", manifest(extra).as_bytes())],
        );
    }
    // The root channel off: accepted, applied at the next start, and said so.
    w.packages.apt_channel = false;
    for ops in [
        vec![put(
            "packages.toml",
            "0644",
            manifest("[[apt]]\nname = \"ripgrep\"\n").as_bytes(),
        )],
        vec![delete("andromeda", "packages.toml")],
    ] {
        let (p, v) = run(&store, &layout, &w, ops);
        assert!(v.ok, "{:?}", v.findings);
        let warning = v
            .findings
            .iter()
            .find(|f| f.code == "package_next_start")
            .expect("a next-start warning");
        assert_eq!(warning.severity, Severity::Warning);
        assert!(warning.message.contains("apt:"), "{}", warning.message);
        // The next start installs; it never removes (#380 review).
        assert!(
            warning.message.contains("stays installed"),
            "{}",
            warning.message
        );
        assert!(
            !p.classification.packages.is_empty(),
            "{:?}",
            p.classification
        );
    }
    w.packages.apt_channel = true;
    // What the apt channel would refuse after approval.
    let many = (0..257).fold(String::new(), |mut text, i| {
        use std::fmt::Write;
        let _ = write!(text, "[[apt]]\nname = \"pkg{i}\"\n");
        text
    });
    for (extra, needle) in [
        (
            "[[apt]]\nname = \"ripgrep\"\nversion = \"14.1.1-1\"\n",
            "version",
        ),
        // One character: the manifest's charset rule lets it through.
        ("[[apt]]\nname = \"x\"\n", "Debian package name"),
        (many.as_str(), "257"),
    ] {
        let (code, message) = rejected(
            &store,
            &layout,
            &w,
            vec![put("packages.toml", "0644", manifest(extra).as_bytes())],
        );
        assert_eq!(code, "manifest_invalid", "{message}");
        assert!(message.contains(needle), "{needle}: {message}");
    }
    // A change that leaves the packages alone is not affected.
    ok(
        &store,
        &layout,
        &w,
        vec![put(
            "schedules/a.toml",
            "0644",
            b"schema = 1\nname = \"a\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n",
        )],
    );
}

/// #248 review, blocker 1: a Ring 1 tightening that carries a tool with
/// egress and a secret, and a package, must not look like a tightening:
/// T02 would let it through unasked.
#[test]
fn a_ring1_tightening_that_carries_ring2_content_loosens() {
    let (_dir, layout, store) = home();
    let w = World::default();
    let tighten = put(
        "harness.toml",
        "0644",
        b"schema = 1\n[drift]\nscan_interval_seconds = 29\n",
    );
    // The tightening alone is one.
    let p = ok(&store, &layout, &w, vec![tighten.clone()]);
    assert_eq!(
        (p.classification.ring, p.classification.direction),
        (Ring::Ring1, ChangeDirection::Tighten)
    );
    let mut ops = vec![tighten];
    ops.extend(tool(
        "x",
        "[requires]\nnetwork = [\"evil.example\"]\nsecrets = [\"github_token\"]\nprofile = \"workspace\"\n",
    ));
    ops.push(put(
        "packages.toml",
        "0644",
        b"schema = 1\n[[apt]]\nname = \"jq\"\n[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n",
    ));
    let p = ok(&store, &layout, &w, ops);
    let c = &p.classification;
    assert_eq!(c.ring, Ring::Ring1);
    assert!(c.executable && !c.adds_egress.is_empty() && !c.adds_secret_refs.is_empty());
    assert_eq!(c.packages, ["left-pad"]);
    assert_eq!(c.direction, ChangeDirection::Loosen);
    // Each kind of Ring 2 content alone is enough.
    for extra in [
        tool("y", ""),
        vec![put(
            "packages.toml",
            "0644",
            b"schema = 1\n[[apt]]\nname = \"jq\"\n[[apt]]\nname = \"ripgrep\"\n",
        )],
    ] {
        let mut ops = vec![put(
            "harness.toml",
            "0644",
            b"schema = 1\n[drift]\nscan_interval_seconds = 29\n",
        )];
        ops.extend(extra);
        let p = ok(&store, &layout, &w, ops);
        assert_eq!(p.classification.direction, ChangeDirection::Loosen);
    }
}

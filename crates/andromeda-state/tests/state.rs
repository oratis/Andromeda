//! `andromeda state export|import` end to end (T10-18): a volume as
//! andromedad leaves it, exported and imported into a never-started and a
//! factory-reset volume; every refusal of a changed archive, of a newer
//! release and of a target with history. Run as the volume's owner, which
//! stands for every account (the library is given the accounts).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use andromeda_core::paths::{InstallLayout, Paths};
use andromeda_harness::store::{GenerationStore, Manifest, Meta};
use andromeda_runtime::audit_offline::{OfflineAudit, VolumeLock};
use andromeda_runtime::chain::{ChainStart, ChainedLog};
use andromeda_runtime::usage::{valid_line, verify_ledger};
use andromeda_runtime::{AuditEvent, AuditSettings, verify_all};
use andromeda_state::export::{ExportOptions, ExportSummary, export};
use andromeda_state::import::{self, ImportOptions, ImportSummary, Resumed};
use andromeda_state::{Accounts, Excluded, Id, Kind, StateError, lisa_credential_paths};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const CANARY: &str = "sk-andromeda-canary-export-7d1e";
const KEY_CANARY: &str = "kernel-key-canary-0b9f";

fn now() -> DateTime<Utc> {
    "2026-12-13T12:00:00Z".parse().unwrap()
}

fn accounts() -> Accounts {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let id = Id { uid, gid };
    Accounts {
        kernel: id,
        harness: id,
        tool: id,
        workspace_gid: gid,
    }
}

struct Vol {
    _dir: tempfile::TempDir,
    paths: Paths,
}

fn empty_volume() -> Vol {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    // The install's own files (the factory system skills) beside it.
    let config = andromeda_core::paths::PathsConfig {
        home: Some(home),
        lib_dir: Some(dir.path().join("lib")),
        ..andromeda_core::paths::PathsConfig::default()
    };
    let paths = Paths::resolve(&InstallLayout::LinuxFhs, &config).unwrap();
    Vol { _dir: dir, paths }
}

fn write(path: &Path, text: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn mkdir(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A first start's layout: VERSION, `kernel/.lock`, the factory generation,
/// an audit log, an empty ledger and task store.
fn fresh_volume() -> Vol {
    let v = empty_volume();
    let p = &v.paths;
    write(&p.version_file(), "1\n", 0o644);
    mkdir(&p.kernel_dir(), 0o700);
    write(&p.kernel_lock(), "", 0o600);
    mkdir(&p.audit_dir(), 0o700);
    mkdir(&p.tasks_dir(), 0o700);
    mkdir(&p.usage_dir(), 0o700);
    ChainedLog::create(
        &p.usage_dir().join("2026-12-13.jsonl"),
        &ChainStart::genesis(),
        valid_line,
    )
    .unwrap();
    mkdir(&p.lisa_home(), 0o3770);
    let store = GenerationStore::open(&p.generations_dir()).unwrap();
    let lock = store.lock().unwrap();
    store
        .init_factory(&lock, &digest_of(b"factory"), now())
        .unwrap();
    drop(lock);
    audit(p, &["daemon.started"]);
    v
}

/// A volume with history: more generations, usage, LISA's files and
/// credentials, secrets, a recorded posture.
fn used_volume() -> Vol {
    let v = fresh_volume();
    let p = &v.paths;
    let store = GenerationStore::open(&p.generations_dir()).unwrap();
    let lock = store.lock().unwrap();
    let object = store.objects().put(b"#!/bin/sh\necho hi\n").unwrap();
    let manifest: Manifest = serde_json::from_value(json!({
        "generation": 2,
        "factory_digest": digest_of(b"factory").to_string(),
        "entries": [{"domain":"andromeda","path":"tools/hi/hi","op":"put",
                     "sha256": object.to_string(),"mode":"0755","size":18}]
    }))
    .unwrap();
    let meta: Meta = serde_json::from_value(json!({
        "generation": 2, "parent": 1, "created_at": now(), "source": {"type":"drift"},
        "proposer":"system", "session": null, "tainted": false, "classification": null,
        "title":"fixture", "verify": null, "factory_conflicts": [], "marked_good_at": null
    }))
    .unwrap();
    store.write(&lock, &manifest, &meta).unwrap();
    store
        .set_current(&lock, andromeda_core::GenerationId::new(2).unwrap())
        .unwrap();
    drop(lock);
    let mut log = ChainedLog::open(
        &p.usage_dir().join("2026-12-13.jsonl"),
        &ChainStart::genesis(),
        valid_line,
    )
    .unwrap()
    .0;
    for tokens in [7, 9, 11] {
        let (seq, prev) = log.next();
        let line = json!({"v":1,"seq":seq,"ts":"2026-12-13T10:00:00Z","prev":prev,
            "rec":{"type":"record","charge":{"session":null,"grant":null,"principal":"harness",
            "source":"model","origin":"interactive","provider":"anthropic","model":"claude-x",
            "usage":{"uses":0,"requests":1,"tokens_in":1,"tokens_out":tokens,"cost_usd_micros":0,
                     "wall_seconds":0,"cpu_seconds":0,"egress_bytes":0}}}});
        log.append(&serde_json::to_vec(&line).unwrap()).unwrap();
    }
    log.sync().unwrap();
    let lisa = p.lisa_home();
    write(&lisa.join("memory/notes.md"), "remember the milk\n", 0o640);
    write(&lisa.join("sessions/s1.json"), "{\"chat\":1}\n", 0o600);
    write(
        &lisa.join("users/alice/sessions/s2.json"),
        "{\"chat\":2}\n",
        0o600,
    );
    write(&lisa.join("users/alice/profile.md"), "alice\n", 0o600);
    for cred in lisa_credential_paths() {
        write(&lisa.join(cred), CANARY, 0o600);
        write(&lisa.join("users/alice").join(cred), CANARY, 0o600);
    }
    write(
        &p.secrets_dir().join("meta/anthropic_api_key.json"),
        "{}",
        0o600,
    );
    write(
        &p.secrets_dir().join("values/anthropic_api_key"),
        CANARY,
        0o600,
    );
    write(&p.keys_dir().join("signing.key"), KEY_CANARY, 0o600);
    audit(p, &["posture.determined"]);
    v
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn digest_of(bytes: &[u8]) -> andromeda_harness::store::Digest {
    andromeda_harness::store::Digest::of(bytes)
}

fn audit(paths: &Paths, kinds: &[&'static str]) {
    let lock = VolumeLock::take(paths).unwrap();
    let mut log = OfflineAudit::open(&lock, &AuditSettings::default(), now()).unwrap();
    for kind in kinds {
        let mut event = AuditEvent::new(kind, andromeda_core::Principal::Kernel, "fixture");
        if *kind == "posture.determined" {
            event.data = json!({"posture":{"kind":"disposable"},"digest":"d1"});
        }
        log.append(event, now()).unwrap();
    }
}

fn export_options() -> ExportOptions {
    ExportOptions {
        include_sessions: false,
        include_workspace: false,
        no_audit: false,
        without_audit: false,
        invoker: 0,
        sudo_user: None,
        andromeda_version: "0.2.0".into(),
        now: now(),
    }
}

fn import_options() -> ImportOptions {
    ImportOptions {
        without_audit: false,
        invoker: 0,
        sudo_user: None,
        andromeda_version: "0.2.0".into(),
        now: now(),
    }
}

fn exported(v: &Vol, options: &ExportOptions) -> (Vec<u8>, ExportSummary) {
    let lock = VolumeLock::take(&v.paths).unwrap();
    let mut out = Vec::new();
    let summary = export(&lock, &accounts(), options, &mut out).unwrap();
    (out, summary)
}

fn import_into(v: &Vol, archive: &[u8]) -> Result<ImportSummary, StateError> {
    let (lock, _) = import::lock_volume(&v.paths, &accounts())?;
    import::resume(&lock, &accounts())?;
    import::check_target(&lock, &target_settings())?;
    let staged = import::stage(&lock, &accounts(), &mut &archive[..], &import_options())?;
    import::go_live(&lock, &accounts(), staged, &import_options())
}

/// The archive's entries: path, mode, owner, content (`None` for a
/// directory).
type Entries = Vec<(String, u32, String, Option<Vec<u8>>)>;

fn entries(archive: &[u8]) -> Entries {
    let mut r = andromeda_pax::Reader::new(archive);
    let mut out = Vec::new();
    while let Some(e) = r.next_entry().unwrap() {
        let data = (e.kind == andromeda_pax::Kind::File).then(|| {
            let mut d = Vec::new();
            r.copy_data(&mut d).unwrap();
            d
        });
        out.push((e.path, e.mode, e.owner, data));
    }
    out
}

/// Pack `entries` again, recomputing `EXPORT.json`'s tree digest and counts
/// (an archive changed by someone who knows the format), after `info`.
fn repack(mut entries: Entries, edit_info: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut lines: Vec<(String, String)> = entries
        .iter()
        .skip(2)
        .filter_map(|(path, mode, _, data)| {
            let data = data.as_ref()?;
            let sha: String = hex(&Sha256::digest(data));
            let rel = path.strip_prefix("andromeda-state/").unwrap();
            Some((
                rel.to_owned(),
                format!("{sha}  {mode:04o}  {}  {rel}\n", data.len()),
            ))
        })
        .collect();
    lines.sort();
    let tree: String = hex(&Sha256::digest(
        lines
            .iter()
            .map(|(_, l)| l.as_str())
            .collect::<String>()
            .as_bytes(),
    ));
    let mut info: Value = serde_json::from_slice(entries[1].3.as_ref().unwrap()).unwrap();
    info["tree_sha256"] = json!(tree);
    info["files"] = json!(lines.len());
    info["bytes"] = json!(
        entries
            .iter()
            .skip(2)
            .filter_map(|e| e.3.as_ref())
            .map(Vec::len)
            .sum::<usize>()
    );
    edit_info(&mut info);
    entries[1].3 = Some(serde_json::to_vec_pretty(&info).unwrap());
    let mut w = andromeda_pax::Writer::new(Vec::new());
    for (path, mode, owner, data) in &entries {
        match data {
            None => w.dir(path, *mode, owner).unwrap(),
            Some(d) => w
                .file(path, *mode, owner, d.len() as u64, &mut &d[..])
                .unwrap(),
        }
    }
    w.finish().unwrap()
}

fn content_mut<'a>(entries: &'a mut Entries, path: &str) -> &'a mut Vec<u8> {
    entries
        .iter_mut()
        .find(|e| e.0 == format!("andromeda-state/{path}"))
        .unwrap_or_else(|| panic!("{path} not in the archive"))
        .3
        .as_mut()
        .unwrap()
}

fn files_below(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in read {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().display().to_string(),
                    fs::read(&path).unwrap(),
                );
            }
        }
    }
    out
}

fn assert_target_untouched(v: &Vol) {
    assert!(
        !v.paths.generations_dir().join("000002").exists(),
        "generations placed"
    );
    assert!(
        andromeda_runtime::volume::import_pending(&v.paths)
            .unwrap()
            .is_none(),
        "a staging directory was left"
    );
}

#[test]
fn a_round_trip_into_a_never_started_volume_gives_the_same_state() {
    let source = used_volume();
    let (archive, summary) = exported(&source, &export_options());
    let info = &summary.info;
    assert_eq!(info.generations.count, 2);
    assert_eq!(info.generations.current, Some(2));
    assert_eq!(info.usage.records, 3);
    assert_eq!(info.secret_names, ["anthropic_api_key"]);
    assert_eq!(info.posture.as_ref().unwrap()["digest"], "d1");
    let text = String::from_utf8_lossy(&archive);
    assert!(
        !text.contains(CANARY),
        "a credential or secret value travelled"
    );
    assert!(!text.contains(KEY_CANARY), "the kernel key travelled");
    let target = empty_volume();
    let imported = import_into(&target, &archive).unwrap();
    assert!(matches!(
        imported.audited,
        andromeda_state::export::Audited::Record(1)
    ));
    let p = &target.paths;
    // The same generation store, the current one pending review.
    let store = GenerationStore::open(&p.generations_dir()).unwrap();
    assert_eq!(store.list().unwrap().len(), 2);
    let pointers = store.pointers().unwrap();
    assert_eq!(
        pointers.current.map(andromeda_core::GenerationId::get),
        Some(2)
    );
    assert!(store.meta(pointers.current.unwrap()).unwrap().tainted);
    store.check(pointers.current.unwrap()).unwrap();
    // The same ledger.
    let a = verify_ledger(&source.paths.usage_dir()).unwrap();
    let b = verify_ledger(&p.usage_dir()).unwrap();
    assert_eq!((a.records, a.head), (b.records, b.head));
    // LISA's home, without its sessions and credentials.
    let lisa = files_below(&p.lisa_home());
    assert_eq!(
        lisa.keys().collect::<Vec<_>>(),
        ["memory/notes.md", "users/alice/profile.md"]
    );
    // The archive's audit log, verifiable by itself; the live chain starts
    // with `state.imported`.
    let archive_dir = p
        .audit_dir()
        .join("imported")
        .join(info.export_id.to_string());
    let report = verify_all(&archive_dir).unwrap();
    assert_eq!(report.last_seq, info.audit.as_ref().unwrap().last_seq);
    let live = verify_all(&p.audit_dir()).unwrap();
    assert_eq!((live.first_seq, live.last_seq), (1, 1));
    assert_eq!(fs::read_to_string(p.version_file()).unwrap().trim(), "1");
    assert!(
        andromeda_runtime::volume::import_pending(p)
            .unwrap()
            .is_none()
    );
}

#[test]
fn credentials_never_travel_even_with_sessions() {
    let source = used_volume();
    let options = ExportOptions {
        include_sessions: true,
        ..export_options()
    };
    let (archive, summary) = exported(&source, &options);
    let paths: Vec<String> = entries(&archive).into_iter().map(|e| e.0).collect();
    for cred in lisa_credential_paths() {
        for at in [
            format!("andromeda-state/lisa/{cred}"),
            format!("andromeda-state/lisa/users/alice/{cred}"),
        ] {
            assert!(!paths.contains(&at), "{at}");
        }
    }
    assert!(paths.contains(&"andromeda-state/lisa/sessions/s1.json".to_owned()));
    assert!(paths.contains(&"andromeda-state/lisa/users/alice/sessions/s2.json".to_owned()));
    let excluded = &summary.info.excluded;
    assert_eq!(excluded.get(&Excluded::LisaSecretStore), Some(&12));
    assert_eq!(excluded.get(&Excluded::LisaConfig), Some(&2));
    assert_eq!(excluded.get(&Excluded::LisaSessions), None);
    assert!(!String::from_utf8_lossy(&archive).contains(CANARY));
}

fn refused_kind(target: &Vol, archive: &[u8]) -> (Kind, String) {
    let error = import_into(target, archive).unwrap_err();
    assert_target_untouched(target);
    (error.kind(), error.to_string())
}

#[test]
fn a_changed_byte_is_refused_by_the_tree_digest() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let mut e = entries(&archive);
    content_mut(&mut e, "lisa/memory/notes.md")[0] ^= 1;
    let mut w = andromeda_pax::Writer::new(Vec::new());
    for (path, mode, owner, data) in &e {
        match data {
            None => w.dir(path, *mode, owner).unwrap(),
            Some(d) => w
                .file(path, *mode, owner, d.len() as u64, &mut &d[..])
                .unwrap(),
        }
    }
    let (kind, message) = refused_kind(&empty_volume(), &w.finish().unwrap());
    assert_eq!(kind, Kind::Verification);
    assert!(message.contains("tree digest"), "{message}");
}

#[test]
fn a_changed_audit_line_is_refused() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let mut e = entries(&archive);
    let segment = e
        .iter()
        .find(|x| x.0.starts_with("andromeda-state/kernel/audit/0") && x.3.is_some())
        .unwrap()
        .0
        .strip_prefix("andromeda-state/")
        .unwrap()
        .to_owned();
    let data = content_mut(&mut e, &segment);
    let text = String::from_utf8(data.clone())
        .unwrap()
        .replacen("fixture", "fixturE", 1);
    *data = text.into_bytes();
    let (kind, message) = refused_kind(&empty_volume(), &repack(e, |_| {}));
    assert_eq!(kind, Kind::Verification);
    assert!(message.contains("audit archive"), "{message}");
}

#[test]
fn a_changed_ledger_line_is_refused() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let mut e = entries(&archive);
    let data = content_mut(&mut e, "kernel/usage/2026-12-13.jsonl");
    let text = String::from_utf8(data.clone()).unwrap().replacen(
        "\"tokens_out\":9",
        "\"tokens_out\":8",
        1,
    );
    *data = text.into_bytes();
    let (kind, message) = refused_kind(&empty_volume(), &repack(e, |_| {}));
    assert_eq!(kind, Kind::Verification);
    assert!(message.contains("usage ledger"), "{message}");
}

#[test]
fn a_changed_manifest_is_refused() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let mut e = entries(&archive);
    // The entry now names content the store does not hold.
    let data = content_mut(&mut e, "generations/000002/manifest.json");
    let mut manifest: Value = serde_json::from_slice(data).unwrap();
    manifest["entries"][0]["sha256"] = json!(digest_of(b"not in the store").to_string());
    let changed = serde_json::to_vec(&manifest).unwrap();
    assert_ne!(*data, changed);
    *data = changed;
    let (kind, message) = refused_kind(&empty_volume(), &repack(e, |_| {}));
    assert_eq!(kind, Kind::Verification);
    assert!(message.contains("generation store"), "{message}");
}

#[test]
fn a_changed_object_is_refused() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let mut e = entries(&archive);
    let object = e
        .iter()
        .find(|x| x.0.starts_with("andromeda-state/generations/objects/") && x.3.is_some())
        .unwrap()
        .0
        .strip_prefix("andromeda-state/")
        .unwrap()
        .to_owned();
    content_mut(&mut e, &object)[0] ^= 1;
    let (kind, message) = refused_kind(&empty_volume(), &repack(e, |_| {}));
    assert_eq!(kind, Kind::Verification);
    assert!(message.contains("holds content of digest"), "{message}");
}

#[test]
fn a_changed_export_json_field_is_refused() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    for (field, edit, expect) in [
        ("generations.count", json!(3), "generation store holds"),
        ("audit.last_seq", json!(99), "audit archive runs"),
        ("usage.records", json!(4), "usage ledger holds"),
        ("volume_schema", json!(0), "VERSION says"),
    ] {
        let e = entries(&archive);
        let changed = repack(e, |info| {
            let (a, b) = field.split_once('.').unwrap_or((field, ""));
            if b.is_empty() {
                info[a] = edit.clone();
            } else {
                info[a][b] = edit.clone();
            }
        });
        let (kind, message) = refused_kind(&empty_volume(), &changed);
        assert_eq!(kind, Kind::Verification, "{field}");
        assert!(message.contains(expect), "{field}: {message}");
    }
}

#[test]
fn a_newer_release_format_or_schema_is_refused() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    for (field, value, expect) in [
        (
            "andromeda_version",
            json!("0.3.0"),
            "newer than this release",
        ),
        ("format_version", json!(2), "export format 2"),
        ("volume_schema", json!(99), "volume schema 99"),
        ("format", json!("something-else"), "not a state export"),
    ] {
        let changed = repack(entries(&archive), |info| info[field] = value.clone());
        let (kind, message) = refused_kind(&empty_volume(), &changed);
        assert_eq!(kind, Kind::Verification, "{field}");
        assert!(message.contains(expect), "{field}: {message}");
    }
}

/// Each kind of history refuses the import by itself (T10-18 (c)), and the
/// target is left as it was.
#[test]
fn an_import_over_a_volume_with_history_is_refused() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let only_generations = || {
        let v = fresh_volume();
        let store = GenerationStore::open(&v.paths.generations_dir()).unwrap();
        let lock = store.lock().unwrap();
        let manifest: Manifest = serde_json::from_value(json!({
            "generation": 2, "factory_digest": digest_of(b"factory").to_string(), "entries": []
        }))
        .unwrap();
        let meta: Meta = serde_json::from_value(json!({
            "generation": 2, "parent": 1, "created_at": now(), "source": {"type":"drift"},
            "proposer":"system", "session": null, "tainted": false, "classification": null,
            "title":"history", "verify": null, "factory_conflicts": [], "marked_good_at": null
        }))
        .unwrap();
        store.write(&lock, &manifest, &meta).unwrap();
        v
    };
    let only_usage = || {
        let v = fresh_volume();
        let mut log = ChainedLog::open(
            &v.paths.usage_dir().join("2026-12-13.jsonl"),
            &ChainStart::genesis(),
            valid_line,
        )
        .unwrap()
        .0;
        let (seq, prev) = log.next();
        let line = json!({"v":1,"seq":seq,"ts":"2026-12-13T10:00:00Z","prev":prev,
            "rec":{"type":"record","charge":{"session":null,"grant":null,"principal":"harness",
            "source":"model","origin":"interactive","provider":"anthropic","model":"claude-x",
            "usage":{"uses":0,"requests":1,"tokens_in":1,"tokens_out":1,"cost_usd_micros":0,
                     "wall_seconds":0,"cpu_seconds":0,"egress_bytes":0}}}});
        log.append(&serde_json::to_vec(&line).unwrap()).unwrap();
        log.sync().unwrap();
        v
    };
    let only_tasks = || {
        let v = fresh_volume();
        write(
            &v.paths.tasks_dir().join("t.00000000000000000000.json"),
            "{}",
            0o600,
        );
        v
    };
    for (what, target) in [
        ("generations", only_generations()),
        ("usage", only_usage()),
        ("tasks", only_tasks()),
    ] {
        let before = files_below(target.paths.home());
        let error = import_into(&target, &archive).unwrap_err();
        assert_eq!(error.kind(), Kind::Conflict, "{what}: {error}");
        assert!(
            error.to_string().contains("target volume has"),
            "{what}: {error}"
        );
        assert_eq!(before, files_below(target.paths.home()), "{what}");
    }
}

#[test]
fn an_import_into_a_factory_reset_volume_keeps_its_audit_log() {
    let source = used_volume();
    let (archive, summary) = exported(&source, &export_options());
    let target = fresh_volume();
    let before = verify_all(&target.paths.audit_dir()).unwrap();
    let imported = import_into(&target, &archive).unwrap();
    let after = verify_all(&target.paths.audit_dir()).unwrap();
    assert_eq!(after.first_seq, before.first_seq);
    assert_eq!(
        after.last_seq,
        before.last_seq + 1,
        "state.imported appended"
    );
    assert!(
        matches!(imported.audited, andromeda_state::export::Audited::Record(seq) if seq == before.last_seq + 1)
    );
    let store = GenerationStore::open(&target.paths.generations_dir()).unwrap();
    assert_eq!(
        store.list().unwrap().len() as u64,
        summary.info.generations.count
    );
}

#[test]
fn a_staged_import_blocks_andromedad_until_a_rerun_rolls_it_back() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let target = empty_volume();
    let (lock, created) = import::lock_volume(&target.paths, &accounts()).unwrap();
    assert!(created);
    import::check_target(&lock, &target_settings()).unwrap();
    let staged = import::stage(&lock, &accounts(), &mut &archive[..], &import_options()).unwrap();
    assert!(import::staging_dir(&target.paths, &staged).exists());
    drop(staged);
    let started = andromeda_runtime::volume::ensure_volume(&target.paths, now());
    assert!(
        matches!(&started, Err(e) if e.code() == "import_pending"),
        "{started:?}"
    );
    assert!(matches!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::RolledBack(_)
    ));
    assert!(
        andromeda_runtime::volume::import_pending(&target.paths)
            .unwrap()
            .is_none()
    );
    assert!(!target.paths.generations_dir().exists());
}

/// #424 review: a link in LISA's files or the workspace (symbolic or hard)
/// is skipped and counted, never followed, and the export goes on; nothing
/// of what it points to travels. Under `kernel/` or in the store one still
/// refuses the export.
#[test]
fn links_are_skipped_in_lisa_and_the_workspace_and_refused_under_kernel() {
    let source = used_volume();
    let outside = source.paths.home().parent().unwrap().join("outside.txt");
    fs::write(&outside, "OUTSIDE-CANARY").unwrap();
    let lisa = source.paths.lisa_home();
    std::os::unix::fs::symlink(&outside, lisa.join("memory/link")).unwrap();
    fs::hard_link(&outside, lisa.join("memory/hard")).unwrap();
    let workspace = source.paths.home().join("workspace");
    mkdir(&workspace, 0o2775);
    write(&workspace.join("x.txt"), "work\n", 0o664);
    std::os::unix::fs::symlink(&outside, workspace.join("link")).unwrap();
    let options = ExportOptions {
        include_workspace: true,
        ..export_options()
    };
    let (out, summary) = exported(&source, &options);
    assert_eq!(summary.info.excluded.get(&Excluded::Link), Some(&3));
    assert!(
        !String::from_utf8_lossy(&out).contains("OUTSIDE-CANARY"),
        "a link was followed"
    );
    let paths: Vec<String> = entries(&out).into_iter().map(|e| e.0).collect();
    assert!(
        !paths
            .iter()
            .any(|p| p.ends_with("/link") || p.ends_with("/hard")),
        "{paths:?}"
    );

    std::os::unix::fs::symlink(&outside, source.paths.tasks_dir().join("t.json")).unwrap();
    let lock = VolumeLock::take(&source.paths).unwrap();
    let error = export(&lock, &accounts(), &export_options(), &mut Vec::new()).unwrap_err();
    assert!(error.to_string().contains("kernel/tasks/t.json"), "{error}");
}

#[test]
fn an_export_while_an_import_is_pending_is_refused() {
    let source = used_volume();
    mkdir(&source.paths.home().join(".import-x"), 0o700);
    let lock = VolumeLock::take(&source.paths).unwrap();
    let error = export(&lock, &accounts(), &export_options(), &mut Vec::new()).unwrap_err();
    assert_eq!(error.kind(), Kind::Conflict, "{error}");
}

/// T10-18 decision: an import that stops while going live (as a crash
/// would, here after two of its moves) leaves a journal that keeps
/// andromedad from starting; a rerun finishes it, to the same state as an
/// import that ran through.
#[test]
fn an_import_stopped_while_going_live_is_finished_by_a_rerun() {
    let source = used_volume();
    let (archive, summary) = exported(&source, &export_options());
    let target = empty_volume();
    {
        let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
        import::check_target(&lock, &target_settings()).unwrap();
        let staged =
            import::stage(&lock, &accounts(), &mut &archive[..], &import_options()).unwrap();
        let stopped = import::go_live_interrupted(
            &lock,
            &accounts(),
            staged,
            &import_options(),
            import::Interrupt::Stop(2),
        );
        assert!(stopped.is_err());
    }
    assert!(
        target.paths.generations_dir().exists(),
        "the first moves were made"
    );
    assert!(
        !target.paths.version_file().exists(),
        "VERSION is the last move"
    );
    let started = andromeda_runtime::volume::ensure_volume(&target.paths, now());
    assert!(
        matches!(&started, Err(e) if e.code() == "import_pending"),
        "{started:?}"
    );
    let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
    assert!(matches!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::Finished(_)
    ));
    assert!(
        andromeda_runtime::volume::import_pending(&target.paths)
            .unwrap()
            .is_none()
    );
    let store = GenerationStore::open(&target.paths.generations_dir()).unwrap();
    assert_eq!(store.list().unwrap().len(), 2);
    assert_eq!(
        fs::read_to_string(target.paths.version_file())
            .unwrap()
            .trim(),
        "1"
    );
    let archive_dir = target
        .paths
        .audit_dir()
        .join("imported")
        .join(summary.info.export_id.to_string());
    verify_all(&archive_dir).unwrap();
    // `state.imported` once, not again on the rerun.
    assert_eq!(verify_all(&target.paths.audit_dir()).unwrap().last_seq, 1);
    // And nothing left to do.
    assert_eq!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::Nothing
    );
}

/// No staging directory is left (andromedad may start).
fn assert_nothing_pending(v: &Vol) {
    assert!(
        andromeda_runtime::volume::import_pending(&v.paths)
            .unwrap()
            .is_none(),
        "a staging directory was left"
    );
}

/// The target's live audit records, as JSON.
fn records(paths: &Paths) -> Vec<Value> {
    andromeda_runtime::audit::list_segments(&paths.audit_dir())
        .unwrap()
        .iter()
        .flat_map(|(_, path)| {
            fs::read(path)
                .unwrap()
                .split(|c| *c == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_slice::<Value>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn imported_records(paths: &Paths) -> Vec<Value> {
    records(paths)
        .into_iter()
        .filter(|r| r["kind"] == "state.imported")
        .collect()
}

/// Everything below `$ANDROMEDA_HOME` but `kernel/.lock` (whose pid each
/// take rewrites) and the audit log (which may only grow).
fn state_of(v: &Vol) -> BTreeMap<String, Vec<u8>> {
    files_below(v.paths.home())
        .into_iter()
        .filter(|(p, _)| p != "kernel/.lock" && !p.starts_with("kernel/audit"))
        .collect()
}

fn staged(target: &Vol, archive: &[u8]) -> (VolumeLock, import::Staged) {
    let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
    import::resume(&lock, &accounts()).unwrap();
    import::check_target(&lock, &target_settings()).unwrap();
    let staged = import::stage(&lock, &accounts(), &mut &archive[..], &import_options()).unwrap();
    (lock, staged)
}

/// #424 review, blocker 1: a non-empty workspace is refused before going
/// live: nothing is recorded, the staged copy goes, the target is as it
/// was (once, the refusal came after `state.imported`, and every rerun met
/// it again).
#[test]
fn a_non_empty_workspace_is_refused_before_anything_is_recorded() {
    let source = used_volume();
    let workspace = source.paths.home().join("workspace");
    mkdir(&workspace, 0o2775);
    write(&workspace.join("x.txt"), "work\n", 0o664);
    let options = ExportOptions {
        include_workspace: true,
        ..export_options()
    };
    let (archive, _) = exported(&source, &options);
    let target = fresh_volume();
    mkdir(&target.paths.home().join("workspace"), 0o2775);
    write(
        &target.paths.home().join("workspace/mine.txt"),
        "mine\n",
        0o664,
    );
    let before = state_of(&target);
    let (lock, staged) = staged(&target, &archive);
    let error = import::go_live(&lock, &accounts(), staged, &import_options()).unwrap_err();
    assert_eq!(error.kind(), Kind::Conflict, "{error}");
    assert!(
        error.to_string().contains("workspace is not empty"),
        "{error}"
    );
    drop(lock);
    assert_eq!(
        imported_records(&target.paths),
        Vec::<Value>::new(),
        "recorded"
    );
    assert_target_untouched(&target);
    assert_eq!(state_of(&target), before);
}

/// An archive with no `kernel/` (crafted, but it passes verification):
/// what is absent from the staging has nothing to move. It goes live, the
/// target keeping its own ledger and task store (once, the move found no
/// staged `kernel/` after the point of no return, and every rerun failed).
#[test]
fn an_archive_without_kernel_goes_live_and_moves_nothing_for_it() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let mut e = entries(&archive);
    e.retain(|(path, ..)| !path.starts_with("andromeda-state/kernel"));
    let crafted = repack(e, |info| {
        info["includes"] = json!(["generations", "lisa"]);
        info["audit"] = Value::Null;
        info["usage"] = json!({"records": 0, "last_seq": 0});
    });
    let target = fresh_volume();
    let usage_before = files_below(&target.paths.usage_dir());
    import_into(&target, &crafted).unwrap();
    assert_eq!(files_below(&target.paths.usage_dir()), usage_before);
    assert!(target.paths.tasks_dir().exists());
    assert_nothing_pending(&target);
    assert_eq!(
        GenerationStore::open(&target.paths.generations_dir())
            .unwrap()
            .list()
            .unwrap()
            .len(),
        2
    );
}

/// A move that fails while going live (injected at the fourth move, after
/// the target's `lisa/` went aside) undoes every step: the target is as it
/// was, its old `lisa/` back, nothing staged is left, andromedad can start,
/// and the log says the recorded import was rolled back.
#[test]
fn a_move_that_fails_while_going_live_rolls_every_step_back() {
    let source = used_volume();
    let (archive, summary) = exported(&source, &export_options());
    let target = fresh_volume();
    write(
        &target.paths.lisa_home().join("config.env"),
        "LISA=1\n",
        0o640,
    );
    let before = state_of(&target);
    let (lock, staged) = staged(&target, &archive);
    let error = import::go_live_interrupted(
        &lock,
        &accounts(),
        staged,
        &import_options(),
        import::Interrupt::Fail(3),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("every step was undone"),
        "{error}"
    );
    drop(lock);
    assert_eq!(state_of(&target), before);
    assert_eq!(
        fs::read_to_string(target.paths.lisa_home().join("config.env")).unwrap(),
        "LISA=1\n"
    );
    assert_target_untouched(&target);
    andromeda_runtime::volume::ensure_volume(&target.paths, now()).unwrap();
    let imported = imported_records(&target.paths);
    assert_eq!(imported.len(), 2, "{imported:?}");
    let id = summary.info.export_id.to_string();
    assert_eq!(imported[0]["data"]["export_id"], id);
    assert_eq!(imported[1]["data"]["outcome"], "rolled_back");
    assert_eq!(imported[1]["data"]["imported_seq"], imported[0]["seq"]);
}

/// Even on a qualifying target the old `lisa/` is kept until the import is
/// done: stopped after its move, it is in the staging directory, and the
/// rerun that finishes the import removes it only then.
#[test]
fn the_old_lisa_is_kept_until_the_import_is_done() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let target = fresh_volume();
    write(
        &target.paths.lisa_home().join("config.env"),
        "LISA=1\n",
        0o640,
    );
    mkdir(&target.paths.lisa_home().join(".home"), 0o700);
    let (lock, staged) = staged(&target, &archive);
    let staging = import::staging_dir(&target.paths, &staged);
    // generations, usage, tasks, lisa: four moves.
    let stopped = import::go_live_interrupted(
        &lock,
        &accounts(),
        staged,
        &import_options(),
        import::Interrupt::Stop(4),
    );
    assert!(stopped.is_err());
    assert_eq!(
        fs::read_to_string(staging.join("old/3/config.env")).unwrap(),
        "LISA=1\n",
        "the old lisa/ kept aside"
    );
    assert!(matches!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::Finished(_)
    ));
    assert!(!staging.exists());
    assert_nothing_pending(&target);
}

/// The coordinator's ruling: a paired or configured `lisa/` (devices, the
/// Warden store, memory) is refused before the lock, with nothing touched
/// (not the lock's pid, no staging, no resume), and by class and count,
/// never naming a file. Under the lock `check_target` refuses it too.
#[test]
fn a_lisa_in_use_is_refused_with_nothing_touched() {
    let target = fresh_volume();
    let lisa = target.paths.lisa_home();
    write(&lisa.join("devices.json"), "{}", 0o600);
    write(&lisa.join("warden/secret.key"), CANARY, 0o600);
    write(&lisa.join("warden/secrets.enc.json"), CANARY, 0o600);
    write(&lisa.join("memory/a.md"), "a\n", 0o600);
    write(&lisa.join("memory/b.md"), "b\n", 0o600);
    write(&lisa.join("config.env"), "LISA=1\n", 0o640);
    let lock_before = fs::read(target.paths.kernel_lock()).unwrap();
    let before = files_below(target.paths.home());
    let error = import::refuse_configured_lisa(&target.paths).unwrap_err();
    assert_eq!(error.kind(), Kind::Conflict);
    let StateError::LisaInUse(classes) = &error else {
        panic!("{error}");
    };
    assert_eq!(
        classes,
        &vec![
            (andromeda_state::LisaClass::Devices, 1),
            (andromeda_state::LisaClass::WardenStore, 2),
            (andromeda_state::LisaClass::Memory, 2),
        ]
    );
    let text = error.to_string();
    assert!(text.contains("factory-reset --level lisa"), "{text}");
    assert!(
        !text.contains("secret.key") && !text.contains(CANARY),
        "{text}"
    );
    assert_eq!(fs::read(target.paths.kernel_lock()).unwrap(), lock_before);
    assert_eq!(files_below(target.paths.home()), before);

    let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
    assert!(matches!(
        import::check_target(&lock, &target_settings()),
        Err(StateError::LisaInUse(_))
    ));
}

/// Under the lock, anything else no generation tracks disqualifies the
/// target too (here on a volume with no store, which tracks nothing):
/// counted as other files. `config.env` and `.home/` are what a reset
/// leaves, and qualify.
#[test]
fn any_untracked_lisa_file_disqualifies_the_target() {
    let target = empty_volume();
    let lisa = target.paths.lisa_home();
    write(&lisa.join("config.env"), "LISA=1\n", 0o640);
    write(&lisa.join(".home/.profile"), "x\n", 0o600);
    {
        let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
        import::check_target(&lock, &target_settings()).unwrap();
    }
    write(&lisa.join("SOUL.md"), "me\n", 0o600);
    import::refuse_configured_lisa(&target.paths).unwrap();
    let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
    let error = import::check_target(&lock, &target_settings()).unwrap_err();
    assert!(
        matches!(&error, StateError::LisaInUse(c) if c == &vec![(andromeda_state::LisaClass::Other, 1)]),
        "{error}"
    );
}

/// ADR 0007: a journal that cannot be read is refused and left, never taken
/// for an import that had not gone live and deleted.
#[test]
fn an_unreadable_journal_is_refused_and_kept() {
    let target = fresh_volume();
    let staging = target.paths.home().join(".import-5e0c");
    mkdir(&staging, 0o700);
    write(&staging.join("journal.json"), "{\"v\":1,\"phase\":", 0o600);
    let lock = VolumeLock::take(&target.paths).unwrap();
    let error = import::resume(&lock, &accounts()).unwrap_err();
    assert!(error.to_string().contains("cannot be read"), "{error}");
    assert!(staging.join("journal.json").exists(), "deleted");
}

/// `state.imported` is written once per import: stopped after it and
/// before the journal said placing, the rerun finds it by the import's id
/// and finishes, without a second record. Stopped before it, the rerun
/// throws the staging away and records nothing.
#[test]
fn the_import_is_recorded_once_whatever_the_rerun() {
    let source = used_volume();
    let (archive, summary) = exported(&source, &export_options());
    let target = fresh_volume();
    {
        let (lock, staged) = staged(&target, &archive);
        let stopped = import::go_live_interrupted(
            &lock,
            &accounts(),
            staged,
            &import_options(),
            import::Interrupt::AfterRecord,
        );
        assert!(stopped.is_err());
    }
    let lock = VolumeLock::take(&target.paths).unwrap();
    assert!(matches!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::Finished(_)
    ));
    drop(lock);
    let imported = imported_records(&target.paths);
    assert_eq!(imported.len(), 1, "{imported:?}");
    assert_eq!(
        imported[0]["data"]["export_id"],
        summary.info.export_id.to_string()
    );
    assert_nothing_pending(&target);

    let target = fresh_volume();
    {
        let (lock, staged) = staged(&target, &archive);
        let stopped = import::go_live_interrupted(
            &lock,
            &accounts(),
            staged,
            &import_options(),
            import::Interrupt::BeforeRecord,
        );
        assert!(stopped.is_err());
    }
    let lock = VolumeLock::take(&target.paths).unwrap();
    assert!(matches!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::RolledBack(_)
    ));
    drop(lock);
    assert_eq!(imported_records(&target.paths), Vec::<Value>::new());
    assert_target_untouched(&target);
}

/// Unpacking is held to EXPORT.json's counts as it reads, and the volume's
/// free space is checked before anything is staged.
#[test]
fn unpacking_is_bounded_and_needs_the_room_first() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    // One file more than EXPORT.json says, refused as it is read.
    let mut e = entries(&archive);
    e.push((
        "andromeda-state/lisa/extra.md".into(),
        0o600,
        "harness".into(),
        Some(b"x".to_vec()),
    ));
    let mut info: Value = serde_json::from_slice(e[1].3.as_ref().unwrap()).unwrap();
    let files = info["files"].clone();
    let bytes = info["bytes"].clone();
    let over = repack(e, |i| {
        i["files"] = files;
        i["bytes"] = bytes;
    });
    let target = fresh_volume();
    let error = import_into(&target, &over).unwrap_err();
    assert!(error.to_string().contains("holds more than"), "{error}");
    assert_target_untouched(&target);
    // More bytes than the volume has: refused before staging.
    info["bytes"] = json!(u64::MAX / 4);
    let huge = repack(entries(&archive), |i| i["bytes"] = json!(u64::MAX / 4));
    let error = import_into(&target, &huge).unwrap_err();
    assert!(error.to_string().contains("bytes free"), "{error}");
    assert_target_untouched(&target);
}

/// Nothing in the workspace travels writable by others: an export leaves
/// the bit out, an import refuses an archive that has it.
#[test]
fn the_workspace_is_never_writable_by_others() {
    let source = used_volume();
    let workspace = source.paths.home().join("workspace");
    mkdir(&workspace, 0o2775);
    write(&workspace.join("open.txt"), "open\n", 0o666);
    let options = ExportOptions {
        include_workspace: true,
        ..export_options()
    };
    let (archive, _) = exported(&source, &options);
    let mut e = entries(&archive);
    let open = e
        .iter_mut()
        .find(|x| x.0 == "andromeda-state/workspace/open.txt")
        .unwrap();
    assert_eq!(open.1, 0o664, "exported without others' write");
    open.1 = 0o666;
    let crafted = repack(e, |_| {});
    let target = fresh_volume();
    let error = import_into(&target, &crafted).unwrap_err();
    assert_eq!(error.kind(), Kind::Verification, "{error}");
    assert!(error.to_string().contains("wider than allowed"), "{error}");
    assert_target_untouched(&target);
}

/// What andromedad's first start writes into `lisa/`, by its own code
/// (`andromeda_lisa::prepare_lisa_home`), the tests' user standing for
/// both accounts.
fn first_start(v: &Vol) {
    install_image(v);
    let owners = andromeda_lisa::Owners {
        kernel_uid: rustix::process::getuid().as_raw(),
        kernel_gid: rustix::process::getgid().as_raw(),
        harness_gid: rustix::process::getgid().as_raw(),
    };
    // `DriftGuard::before_lisa`'s order: P2, then P3 (the plugin, then the
    // system skills), with the daemon's inputs.
    let lisa = v.paths.lisa_home();
    andromeda_lisa::prepare_lisa_home(&lisa, &owners).unwrap();
    let inputs =
        andromeda_lisa::P3Inputs::from_deployment(target_settings().call_ttl_seconds).unwrap();
    andromeda_lisa::p3(
        &lisa,
        &v.paths,
        inputs.profile,
        inputs.timing,
        &target_settings().andromeda_version,
        &owners,
    )
    .unwrap();
}

/// What the image installs for LISA (`stage-andromeda.sh`): the plugin
/// templates and the system skills, under `defaults/lisa-plugin/`.
fn install_image(v: &Vol) {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), &target).unwrap();
            }
        }
    }
    let lisa = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/lisa");
    let defaults = v.paths.defaults_lisa_plugin();
    copy(&lisa.join("plugin"), &defaults);
    copy(&lisa.join("skills"), &defaults.join("system-skills"));
}

/// The coordinator's ruling (#424): what andromedad's first start seeds
/// into `lisa/` is factory-fresh, as a first start's `generations/`,
/// `usage/` and `tasks/` are. A started but untouched volume imports.
#[test]
fn a_started_but_untouched_volume_imports() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let target = fresh_volume();
    first_start(&target);
    assert!(target.paths.lisa_home().join("warden/rules.json").exists());
    import::refuse_configured_lisa(&target.paths).unwrap();
    import_into(&target, &archive).unwrap();
    assert_nothing_pending(&target);
}

/// A seeded file counts only byte-equal to what the first start writes:
/// Warden rules changed since are user state (refused before the lock,
/// named). A placeholder is tracked once a store exists; with none, a
/// changed one is user state too (refused under the lock).
#[test]
fn an_edited_seed_file_is_refused_by_name() {
    let target = fresh_volume();
    first_start(&target);
    let rules = target.paths.lisa_home().join("warden/rules.json");
    let edited = fs::read_to_string(&rules)
        .unwrap()
        .replace("\"andromeda\"", "\"andromeda\",\"mine\"");
    write(&rules, &edited, 0o660);
    let error = import::refuse_configured_lisa(&target.paths).unwrap_err();
    assert!(
        matches!(&error, StateError::LisaInUse(c) if c == &vec![(andromeda_state::LisaClass::WardenRules, 1)]),
        "{error}"
    );
    assert!(error.to_string().contains("warden_rules"), "{error}");
    assert!(
        error.to_string().contains("factory-reset --level lisa"),
        "{error}"
    );

    // Once a store exists, the placeholders are tracked (their content is
    // a generation's), so a changed one is no reason to refuse.
    let target = fresh_volume();
    first_start(&target);
    let mcp = target.paths.lisa_home().join("mcp.json");
    write(&mcp, "{\"mcpServers\":{\"mine\":{}}}\n", 0o640);
    {
        let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
        import::check_target(&lock, &target_settings()).unwrap();
    }
    // With no store nothing tracks it: P2's placeholder, changed, is user
    // state (refused under the lock, where that is known).
    let target = empty_volume();
    let owners = andromeda_lisa::Owners {
        kernel_uid: rustix::process::getuid().as_raw(),
        kernel_gid: rustix::process::getgid().as_raw(),
        harness_gid: rustix::process::getgid().as_raw(),
    };
    andromeda_lisa::prepare_lisa_home(&target.paths.lisa_home(), &owners).unwrap();
    write(
        &target.paths.lisa_home().join("mcp.json"),
        "{\"mcpServers\":{\"mine\":{}}}\n",
        0o640,
    );
    import::refuse_configured_lisa(&target.paths).unwrap();
    let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
    let error = import::check_target(&lock, &target_settings()).unwrap_err();
    assert!(
        matches!(&error, StateError::LisaInUse(c) if c == &vec![(andromeda_state::LisaClass::Settings, 1)]),
        "{error}"
    );
}

/// A paired volume, seeded or not, is refused as ruled.
#[test]
fn a_paired_started_volume_is_refused() {
    let target = fresh_volume();
    first_start(&target);
    let lisa = target.paths.lisa_home();
    write(&lisa.join("session-secret"), CANARY, 0o600);
    write(&lisa.join("devices.json"), "{}", 0o600);
    let error = import::refuse_configured_lisa(&target.paths).unwrap_err();
    assert!(
        matches!(&error, StateError::LisaInUse(c) if c == &vec![
            (andromeda_state::LisaClass::Pairing, 1),
            (andromeda_state::LisaClass::Devices, 1),
        ]),
        "{error}"
    );
}

/// #424 re-review: a rollback cut short (the journal says rolling back,
/// nothing undone yet) is finished by the rerun, and recorded then: once,
/// with why the move failed.
#[test]
fn a_rollback_cut_short_is_finished_and_recorded() {
    let source = used_volume();
    let (archive, summary) = exported(&source, &export_options());
    let target = fresh_volume();
    write(
        &target.paths.lisa_home().join("config.env"),
        "LISA=1\n",
        0o640,
    );
    let before = state_of(&target);
    let (lock, staged) = staged(&target, &archive);
    let stopped = import::go_live_interrupted(
        &lock,
        &accounts(),
        staged,
        &import_options(),
        import::Interrupt::FailBeforeRollback(3),
    );
    assert!(stopped.is_err());
    assert!(matches!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::RolledBack(_)
    ));
    assert_eq!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::Nothing
    );
    drop(lock);
    assert_eq!(state_of(&target), before);
    assert_nothing_pending(&target);
    let imported = imported_records(&target.paths);
    assert_eq!(imported.len(), 2, "{imported:?}");
    assert_eq!(
        imported[1]["data"]["export_id"],
        summary.info.export_id.to_string()
    );
    assert_eq!(imported[1]["data"]["outcome"], "rolled_back");
    assert_eq!(imported[1]["data"]["imported_seq"], imported[0]["seq"]);
    assert_eq!(
        imported[1]["data"]["error"],
        "a move failed at step 3 (a test)"
    );
}

/// #424 re-review: "factory-fresh" is the reset's own: a `lisa/` cleared by
/// `clear_untracked_lisa`, with a store and a tracked file present (a
/// factory system skill), qualifies; before the reset it did not.
#[test]
fn a_lisa_cleared_by_the_reset_qualifies() {
    let target = fresh_volume();
    let skill = format!("{}demo", andromeda_lisa::layout::SYSTEM_SKILL_PREFIX);
    let factory = target
        .paths
        .defaults_lisa_plugin()
        .join("system-skills")
        .join(&skill);
    write(&factory.join("SKILL.md"), "# demo\n", 0o644);
    first_start(&target);
    let lisa = target.paths.lisa_home();
    write(
        &lisa.join("skills").join(&skill).join("SKILL.md"),
        "# demo\n",
        0o640,
    );
    write(&lisa.join("memory/notes.md"), "milk\n", 0o600);
    write(&lisa.join("SOUL.md"), "me\n", 0o600);
    {
        let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
        assert!(matches!(
            import::check_target(&lock, &target_settings()),
            Err(StateError::LisaInUse(_))
        ));
    }
    let store = GenerationStore::open(&target.paths.generations_dir()).unwrap();
    let gid = rustix::process::getgid().as_raw();
    let layout = andromeda_harness::apply::ApplyLayout::of(
        &target.paths,
        andromeda_harness::apply::Groups {
            kernel: gid,
            harness: gid,
        },
    );
    andromeda_harness::apply::clear_untracked_lisa(&store, &layout).unwrap();
    assert!(lisa.join("skills").join(&skill).join("SKILL.md").exists());
    let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
    import::check_target(&lock, &target_settings()).unwrap();
}

/// What the target check renders andromedad's start with: the defaults.
fn target_settings() -> andromeda_state::import::TargetSettings {
    andromeda_state::import::TargetSettings {
        call_ttl_seconds: andromeda_state::import::DEFAULT_CALL_TTL_SECONDS,
        andromeda_version: "0.2.0".into(),
    }
}

/// #424 round 2: a real start's P3 output (the plugin under
/// `plugins/andromeda/`, rendered from the installed templates, and the
/// system skills) is what andromedad writes, compared byte for byte with
/// `andromeda_lisa::p3_files`: a file changed, added or missing there is
/// user state, refused as `plugins` with the reset pointer.
#[test]
fn a_changed_plugin_tree_is_refused() {
    let refused = |edit: &dyn Fn(&Path)| {
        let target = fresh_volume();
        first_start(&target);
        edit(&target.paths.lisa_home().join("plugins/andromeda"));
        import::refuse_configured_lisa(&target.paths).unwrap();
        let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
        import::check_target(&lock, &target_settings()).unwrap_err()
    };
    for error in [
        refused(&|plugin| {
            let mcp = plugin.join(".mcp.json");
            let text = fs::read_to_string(&mcp)
                .unwrap()
                .replacen('{', "{\"mine\":1,", 1);
            write(&mcp, &text, 0o640);
        }),
        refused(&|plugin| fs::remove_file(plugin.join("hooks/hooks.json")).unwrap()),
        refused(&|plugin| write(&plugin.join("extra.json"), "{}", 0o640)),
    ] {
        assert!(
            matches!(&error, StateError::LisaInUse(c) if c == &vec![(andromeda_state::LisaClass::Plugins, 1)]),
            "{error}"
        );
        assert!(
            error.to_string().contains("factory-reset --level lisa"),
            "{error}"
        );
    }
    // Rendered for another release (another version in the plugin), the
    // same tree is not this release's start: the volume was upgraded
    // without a reset, said as such with the reset to run (#424 review).
    let target = fresh_volume();
    first_start(&target);
    let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
    let other = andromeda_state::import::TargetSettings {
        andromeda_version: "0.2.99".into(),
        ..target_settings()
    };
    let error = import::check_target(&lock, &other).unwrap_err();
    let StateError::Target(message) = &error else {
        panic!("not a refused target: {error:?}");
    };
    assert!(message.contains("upgraded without a reset"), "{message}");
    assert!(
        message.contains("sudo andromeda rescue factory-reset --level lisa"),
        "{message}"
    );
    assert!(
        message.contains("Andromeda \"0.2.0\"") && message.contains("(0.2.99)"),
        "{message}"
    );
    assert_eq!(error.kind(), Kind::Conflict);
}

/// #424 review: a sync that fails right after the staging is renamed
/// `….done` comes after the point of no return. It is said as the import
/// in place with its durability uncertain and `--resume` to run, never as a
/// failed move: nothing is undone, the `….done` directory keeps andromedad
/// from starting, and `--resume` clears it.
#[test]
fn an_unsynced_done_is_the_import_in_place_with_resume_to_run() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let target = empty_volume();
    let error = {
        let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
        import::check_target(&lock, &target_settings()).unwrap();
        let staged =
            import::stage(&lock, &accounts(), &mut &archive[..], &import_options()).unwrap();
        import::go_live_interrupted(
            &lock,
            &accounts(),
            staged,
            &import_options(),
            import::Interrupt::UnsyncedDone,
        )
        .unwrap_err()
    };
    // In place, so not a refusal (#450 review): its own variant.
    let StateError::Unfinished(message) = &error else {
        panic!("{error:?}");
    };
    assert!(message.contains("the import is in place"), "{message}");
    assert!(message.contains("may not survive a crash"), "{message}");
    assert!(
        message.contains("sudo andromeda state import --resume"),
        "{message}"
    );
    assert!(!message.contains("undone"), "{message}");
    // In place: the archive's generations, VERSION last.
    let store = GenerationStore::open(&target.paths.generations_dir()).unwrap();
    assert_eq!(store.list().unwrap().len(), 2);
    assert!(target.paths.version_file().exists());
    let started = andromeda_runtime::volume::ensure_volume(&target.paths, now());
    assert!(
        matches!(&started, Err(e) if e.code() == "import_pending"),
        "{started:?}"
    );
    let (lock, _) = import::lock_volume(&target.paths, &accounts()).unwrap();
    assert!(matches!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::Cleaned(name) if Path::new(&name).extension().is_some_and(|e| e == "done")
    ));
    assert_nothing_pending(&target);
}

/// #424 round 2: a rollback cut short after its record is finished without
/// a second record (the record is found by the import's id).
#[test]
fn a_rollback_already_recorded_is_not_recorded_again() {
    let source = used_volume();
    let (archive, _) = exported(&source, &export_options());
    let target = fresh_volume();
    let before = state_of(&target);
    let (lock, staged) = staged(&target, &archive);
    let stopped = import::go_live_interrupted(
        &lock,
        &accounts(),
        staged,
        &import_options(),
        import::Interrupt::RollbackRecorded(3),
    );
    assert!(stopped.is_err());
    assert_eq!(
        imported_records(&target.paths).len(),
        2,
        "recorded once already"
    );
    // Not the chain's last record any more: found by the import's id.
    {
        let mut log = OfflineAudit::open(&lock, &AuditSettings::default(), now()).unwrap();
        log.append(
            AuditEvent::new("daemon.started", andromeda_core::Principal::Kernel, "later"),
            now(),
        )
        .unwrap();
    }
    assert!(matches!(
        import::resume(&lock, &accounts()).unwrap(),
        Resumed::RolledBack(_)
    ));
    drop(lock);
    assert_eq!(state_of(&target), before);
    assert_nothing_pending(&target);
    let imported = imported_records(&target.paths);
    assert_eq!(imported.len(), 2, "{imported:?}");
    assert_eq!(imported[1]["data"]["outcome"], "rolled_back");
}

/// #424 round 2: a directory in lisa/ the walk cannot open is an error,
/// never taken for an empty one. Not as root (root opens it).
#[test]
fn a_lisa_directory_that_cannot_be_opened_is_not_taken_for_empty() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let target = fresh_volume();
    let closed = target.paths.lisa_home().join("memory");
    mkdir(&closed, 0o700);
    write(&closed.join("notes.md"), "milk\n", 0o600);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let error = import::refuse_configured_lisa(&target.paths);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    let error = error.unwrap_err();
    assert!(
        error.to_string().contains("cannot be looked through"),
        "{error}"
    );
}

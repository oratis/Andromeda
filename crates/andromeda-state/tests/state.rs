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
    let paths = Paths::for_layout(&InstallLayout::LinuxFhs)
        .unwrap()
        .with_home(&home)
        .unwrap();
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
    import::check_target(&lock)?;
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
    import::check_target(&lock).unwrap();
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

/// A link on the volume, here to a file of the same owner outside it, is
/// never followed: the export is refused and nothing of the file travels.
#[test]
fn an_export_refuses_a_link_on_the_volume() {
    let source = used_volume();
    let outside = source.paths.home().parent().unwrap().join("outside.txt");
    fs::write(&outside, "OUTSIDE-CANARY").unwrap();
    std::os::unix::fs::symlink(&outside, source.paths.lisa_home().join("memory/link")).unwrap();
    let lock = VolumeLock::take(&source.paths).unwrap();
    let mut out = Vec::new();
    let error = export(&lock, &accounts(), &export_options(), &mut out).unwrap_err();
    assert!(error.to_string().contains("memory/link"), "{error}");
    assert!(
        !String::from_utf8_lossy(&out).contains("OUTSIDE-CANARY"),
        "a link was followed"
    );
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
        import::check_target(&lock).unwrap();
        let staged =
            import::stage(&lock, &accounts(), &mut &archive[..], &import_options()).unwrap();
        let stopped =
            import::go_live_stopping_after(&lock, &accounts(), staged, &import_options(), 2);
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

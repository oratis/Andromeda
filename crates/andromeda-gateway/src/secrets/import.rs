//! Startup import of orchestrator-mounted secret files (T05 §4.2.2).
//!
//! `[secrets] import_dir` names a directory such as a Kubernetes secret
//! volume. Each regular file whose name is a [`SecretName`] — or a symbolic
//! link that resolves to a regular file inside the same directory, which is
//! how Kubernetes lays out `..data` — is imported when the stored value is
//! absent or different, with `source = "import"`.
//!
//! One trailing `\n` (or `\r\n`) is removed: mounted files usually end in a
//! newline and a key value cannot contain one. Anything else that is not a
//! valid value is skipped and reported by name only.
//!
//! Environment variables are deliberately not an import source: edition 2024
//! makes `std::env::remove_var` unsafe, so `andromedad` could not remove the
//! value from its own `/proc/<pid>/environ` (T05 §4.2.2).

use std::fs;
use std::path::{Path, PathBuf};

use andromeda_core::{Principal, SecretName};
use chrono::{DateTime, Utc};
use zeroize::Zeroizing;

use super::{MAX_SECRET_BYTES, SecretError, SecretSource, SecretStore, SecretValue};

/// What the import did. The daemon writes one `secret.set` audit record per
/// entry of `imported` (with `source = "import"`) and logs `skipped` and
/// `failed`. The report is always complete: a store error on one file is
/// recorded in `failed` and the import continues, so no imported secret is
/// ever left without its audit record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Secrets stored by this import, and whether each was new.
    pub imported: Vec<(SecretName, bool)>,
    /// Secrets whose stored value already matched.
    pub unchanged: Vec<SecretName>,
    /// Entries not imported, with the reason (never the value).
    pub skipped: Vec<(PathBuf, String)>,
    /// Secrets that could not be written, with the store's error.
    pub failed: Vec<(SecretName, String)>,
}

/// One secret an import would store, found by [`plan_import`]: its
/// `secret.set` record is written before [`Pending::store`] (audit first).
/// `Debug` shows the name only.
pub struct Pending {
    pub name: SecretName,
    /// Whether the store had no value of that name when planned.
    pub created: bool,
    value: SecretValue,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("name", &self.name)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

impl Pending {
    /// Store it (`source = "import"`, set by the kernel); whether it was new.
    ///
    /// # Errors
    /// The store's write error.
    pub fn store(self, store: &SecretStore, now: DateTime<Utc>) -> Result<bool, SecretError> {
        store
            .put_unchecked(
                self.name,
                self.value,
                Principal::Kernel,
                SecretSource::Import,
                now,
            )
            .map(|outcome| outcome.created)
    }
}

/// What an import would do, before anything is stored.
#[derive(Debug, Default)]
pub struct ImportPlan {
    /// To store, in name order.
    pub pending: Vec<Pending>,
    /// Stored already with the same value.
    pub unchanged: Vec<SecretName>,
    /// Entries not imported, with the reason (never the value).
    pub skipped: Vec<(PathBuf, String)>,
}

/// Largest file read: a value plus one CRLF.
const MAX_IMPORT_FILE_BYTES: u64 = MAX_SECRET_BYTES as u64 + 2;

/// What importing `dir` into `store` would do, storing nothing: the
/// caller records each [`Pending`] and then stores it.
///
/// # Errors
/// Returns [`SecretError::Io`] only when `dir` cannot be resolved or listed.
/// Unusable entries are skipped instead.
pub fn plan_import(store: &SecretStore, dir: &Path) -> Result<ImportPlan, SecretError> {
    let canonical_dir =
        fs::canonicalize(dir).map_err(|error| SecretError::io("resolve", dir, error))?;
    let mut entries: Vec<_> = fs::read_dir(&canonical_dir)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| SecretError::io("list", dir, error))?;
    entries.sort_by_key(fs::DirEntry::file_name);

    let mut plan = ImportPlan::default();
    for entry in entries {
        let path = entry.path();
        let Some(name) = entry
            .file_name()
            .to_str()
            .and_then(|text| SecretName::new(text).ok())
        else {
            plan.skipped
                .push((path, "file name is not a secret name".to_owned()));
            continue;
        };
        let bytes = match read_eligible(&canonical_dir, &path) {
            Ok(bytes) => bytes,
            Err(reason) => {
                plan.skipped.push((path, reason));
                continue;
            }
        };
        let trimmed = strip_one_newline(&bytes);
        let value = match SecretValue::new(trimmed.to_vec()) {
            Ok(value) => value,
            Err(reason) => {
                plan.skipped.push((path, reason.to_string()));
                continue;
            }
        };
        if store
            .value(&name)
            .is_some_and(|stored| stored.expose() == value.expose())
        {
            plan.unchanged.push(name);
            continue;
        }
        let created = store.meta(&name).is_none();
        plan.pending.push(Pending {
            name,
            created,
            value,
        });
    }
    Ok(plan)
}

/// Imports every eligible file in `dir` into `store`, unaudited: the
/// daemon uses [`plan_import`] and writes each record first.
///
/// # Errors
/// Returns [`SecretError::Io`] only when `dir` cannot be resolved or listed,
/// before anything is imported. Unusable entries are skipped and write
/// failures recorded in the report instead.
pub fn import_dir(
    store: &SecretStore,
    dir: &Path,
    now: DateTime<Utc>,
) -> Result<ImportReport, SecretError> {
    let plan = plan_import(store, dir)?;
    let mut report = ImportReport {
        unchanged: plan.unchanged,
        skipped: plan.skipped,
        ..ImportReport::default()
    };
    for pending in plan.pending {
        let name = pending.name.clone();
        match pending.store(store, now) {
            Ok(created) => report.imported.push((name, created)),
            Err(error) => report.failed.push((name, error.to_string())),
        }
    }
    Ok(report)
}

/// Reads `path` if it is a regular file, or a symlink to a regular file inside
/// `dir`. Returns the refusal reason otherwise.
fn read_eligible(dir: &Path, path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    let target = if metadata.file_type().is_symlink() {
        let target = fs::canonicalize(path).map_err(|error| error.to_string())?;
        if !target.starts_with(dir) {
            return Err("symbolic link points outside the import directory".to_owned());
        }
        target
    } else {
        path.to_path_buf()
    };
    let metadata = fs::metadata(&target).map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("not a regular file".to_owned());
    }
    if metadata.len() > MAX_IMPORT_FILE_BYTES {
        return Err(format!("larger than {MAX_SECRET_BYTES} bytes"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(&target)
        .and_then(|file| {
            use std::io::Read as _;
            file.take(MAX_IMPORT_FILE_BYTES + 1).read_to_end(&mut bytes)
        })
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_IMPORT_FILE_BYTES {
        return Err(format!("larger than {MAX_SECRET_BYTES} bytes"));
    }
    Ok(bytes)
}

fn strip_one_newline(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use tempfile::TempDir;

    use super::super::FileBackend;
    use super::*;

    fn now() -> DateTime<Utc> {
        "2026-12-03T15:02:11Z".parse().unwrap()
    }

    fn name(text: &str) -> SecretName {
        SecretName::new(text).unwrap()
    }

    fn setup() -> (TempDir, SecretStore, PathBuf) {
        let temp = TempDir::new().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
        let store = SecretStore::open(Box::new(backend)).unwrap();
        let import = temp.path().join("import");
        fs::create_dir(&import).unwrap();
        (temp, store, import)
    }

    #[test]
    fn kubernetes_style_volumes_are_imported_once() {
        let (_temp, store, import) = setup();
        // name -> ..data/name, ..data -> ..2026_12_03, as kubelet writes it.
        let generation = import.join("..2026_12_03");
        fs::create_dir(&generation).unwrap();
        fs::write(generation.join("anthropic_api_key"), b"sk-ant-imported\n").unwrap();
        fs::write(generation.join("openrouter_api_key"), b"sk-or-imported\r\n").unwrap();
        symlink("..2026_12_03", import.join("..data")).unwrap();
        symlink("..data/anthropic_api_key", import.join("anthropic_api_key")).unwrap();
        symlink(
            "..data/openrouter_api_key",
            import.join("openrouter_api_key"),
        )
        .unwrap();

        let report = import_dir(&store, &import, now()).unwrap();
        assert_eq!(
            report.imported,
            vec![
                (name("anthropic_api_key"), true),
                (name("openrouter_api_key"), true)
            ]
        );
        assert_eq!(
            store.value(&name("anthropic_api_key")).unwrap().expose(),
            b"sk-ant-imported"
        );
        assert_eq!(
            store.value(&name("openrouter_api_key")).unwrap().expose(),
            b"sk-or-imported"
        );
        let meta = store.meta(&name("anthropic_api_key")).unwrap();
        assert_eq!(meta.source, SecretSource::Import);
        assert_eq!(meta.set_by, Principal::Kernel);
        // `..data` and `..2026_12_03` are not secret names.
        assert_eq!(report.skipped.len(), 2);

        let again = import_dir(&store, &import, now()).unwrap();
        assert_eq!(again.imported.len(), 0);
        assert_eq!(again.unchanged.len(), 2);

        fs::write(generation.join("anthropic_api_key"), b"sk-ant-rotated").unwrap();
        let rotated = import_dir(&store, &import, now()).unwrap();
        assert_eq!(rotated.imported, vec![(name("anthropic_api_key"), false)]);
    }

    #[test]
    fn links_out_of_the_directory_and_bad_values_are_skipped() {
        let (temp, store, import) = setup();
        let outside = temp.path().join("outside");
        fs::write(&outside, b"sk-from-elsewhere").unwrap();
        symlink(&outside, import.join("escaped_key")).unwrap();
        fs::write(import.join("spaced_key"), b"sk with space").unwrap();
        fs::write(import.join("empty_key"), b"\n").unwrap();
        fs::create_dir(import.join("dir_key")).unwrap();

        let report = import_dir(&store, &import, now()).unwrap();
        assert_eq!(report.imported.len(), 0);
        assert_eq!(report.skipped.len(), 4);
        assert_eq!(store.list().len(), 0);
        let reasons: String = report
            .skipped
            .iter()
            .map(|(_, reason)| reason.as_str())
            .collect();
        assert!(!reasons.contains("sk with space"), "{reasons}");
        assert!(!reasons.contains("sk-from-elsewhere"), "{reasons}");
    }

    #[test]
    fn a_missing_directory_is_an_error() {
        let (temp, store, _) = setup();
        assert!(matches!(
            import_dir(&store, &temp.path().join("absent"), now()),
            Err(SecretError::Io { .. })
        ));
    }

    #[test]
    fn a_data_link_out_of_the_directory_is_not_followed() {
        let (temp, store, import) = setup();
        let elsewhere = temp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("anthropic_api_key"), b"sk-planted").unwrap();
        symlink(&elsewhere, import.join("..data")).unwrap();
        symlink("..data/anthropic_api_key", import.join("anthropic_api_key")).unwrap();
        let report = import_dir(&store, &import, now()).unwrap();
        assert_eq!(report.imported, Vec::new());
        assert!(
            report
                .skipped
                .iter()
                .any(|(_, reason)| reason.contains("outside the import directory")),
            "{report:?}"
        );
        assert_eq!(store.list(), Vec::new());
    }

    #[test]
    fn oversized_files_are_skipped_without_reading_them_whole() {
        let (_temp, store, import) = setup();
        fs::write(import.join("huge_key"), vec![b'x'; MAX_SECRET_BYTES * 4]).unwrap();
        fs::write(
            import.join("edge_key"),
            [vec![b'y'; MAX_SECRET_BYTES], b"\r\n".to_vec()].concat(),
        )
        .unwrap();
        let report = import_dir(&store, &import, now()).unwrap();
        assert_eq!(report.imported, vec![(name("edge_key"), true)]);
        assert!(
            report
                .skipped
                .iter()
                .any(|(path, reason)| path.ends_with("huge_key") && reason.contains("larger than"))
        );
    }

    #[test]
    fn a_write_failure_is_recorded_and_the_import_continues() {
        use std::os::unix::fs::PermissionsExt as _;
        let (temp, store, import) = setup();
        fs::write(import.join("a_key"), b"sk-a").unwrap();
        fs::write(import.join("b_key"), b"sk-b").unwrap();
        let values = temp.path().join("secrets/values");
        fs::set_permissions(&values, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::write(values.join("probe"), b"").is_ok() {
            fs::remove_file(values.join("probe")).unwrap();
            fs::set_permissions(&values, fs::Permissions::from_mode(0o700)).unwrap();
            return; // running as root
        }
        let report = import_dir(&store, &import, now()).unwrap();
        fs::set_permissions(&values, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(report.failed.len(), 2, "{report:?}");
        assert_eq!(report.imported, Vec::new());
        let again = import_dir(&store, &import, now()).unwrap();
        assert_eq!(
            again.imported,
            vec![(name("a_key"), true), (name("b_key"), true)]
        );
    }
}

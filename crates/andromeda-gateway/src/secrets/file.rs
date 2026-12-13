//! The file backend: `$ANDROMEDA_HOME/kernel/secrets/` (T05 §4.2.1).
//!
//! ```text
//! kernel/secrets/                0700
//! ├── meta/<name>.json           0600  metadata, never the value
//! ├── values/<name>              0600  the raw value bytes, no newline
//! ├── gateway_tokens.json        0600  token hashes (T05-6)
//! └── lisa_web_token             0600  LISA's web token, kept by andromedad
//!                                      (T11 §4.2.3); not a secret of this store
//! ```
//!
//! Metadata and value live in separate files so that listing, probing and
//! auditing never open a value file. **A secret exists exactly when its
//! metadata file exists**: a write stores the value first and the metadata
//! last, a delete removes the metadata first, and startup recovery removes
//! whatever a crash left half-done. Every file is created with `create_new`
//! and mode 0600 (never a later chmod), written to a temporary name, fsynced,
//! renamed into place, and the directory fsynced.
//!
//! The directory tree is checked at startup: anything wider than 0700/0600,
//! or any symbolic link, refuses startup (00 §3.3).

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use andromeda_core::{Principal, SecretName};

use super::{SecretBackend, SecretError, SecretMeta, SecretValue, meta::META_SCHEMA};
use crate::config::BackendKind;

/// Mode of the store's directories.
pub const DIR_MODE: u32 = 0o700;
/// Mode of every file in the store.
pub const FILE_MODE: u32 = 0o600;
const PRIVATE_MASK: u32 = 0o077;
const TEMP_PREFIX: &str = ".tmp-";
const META_DIR: &str = "meta";
const VALUES_DIR: &str = "values";
const META_SUFFIX: &str = ".json";

/// What startup recovery cleaned up. The daemon logs it; nothing here is fatal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Temporary files left by an interrupted write.
    pub removed_temporary: Vec<PathBuf>,
    /// Values without metadata: a first write that crashed before its
    /// metadata landed, or a delete that crashed after removing it.
    pub orphan_values: Vec<SecretName>,
    /// Metadata without a value. Should not happen with the write order above;
    /// reported so the operator can re-enter the key.
    pub orphan_meta: Vec<SecretName>,
    /// Files whose names are not secret names. Left alone and not loaded.
    pub ignored: Vec<PathBuf>,
}

impl RecoveryReport {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Secrets stored as files under one private directory.
#[derive(Debug)]
pub struct FileBackend {
    root: PathBuf,
}

impl FileBackend {
    /// Opens (creating if needed) the store at `root`, checks permissions and
    /// recovers from an interrupted write.
    ///
    /// The parent of `root` (`kernel/`) must already exist.
    ///
    /// # Errors
    /// Returns [`SecretError::TooPermissive`] when any directory is wider than
    /// 0700 or any file wider than 0600 (setuid, setgid and sticky bits
    /// included), [`SecretError::UnexpectedEntry`] for a symbolic link,
    /// subdirectory or special file, and [`SecretError::Io`] when the
    /// tree cannot be created, read or cleaned.
    pub fn open(root: &Path) -> Result<(Self, RecoveryReport), SecretError> {
        let backend = Self {
            root: root.to_path_buf(),
        };
        for dir in [
            backend.root.clone(),
            backend.meta_dir(),
            backend.values_dir(),
        ] {
            ensure_dir(&dir)?;
        }
        backend.check_tree()?;
        let report = backend.recover()?;
        Ok((backend, report))
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn meta_dir(&self) -> PathBuf {
        self.root.join(META_DIR)
    }

    fn values_dir(&self) -> PathBuf {
        self.root.join(VALUES_DIR)
    }

    fn meta_path(&self, name: &SecretName) -> PathBuf {
        self.meta_dir()
            .join(format!("{}{META_SUFFIX}", name.as_str()))
    }

    fn value_path(&self, name: &SecretName) -> PathBuf {
        self.values_dir().join(name.as_str())
    }

    /// Every entry of the root, `meta/` and `values/` must be private and
    /// either a directory (only `meta/`, `values/`) or a regular file.
    fn check_tree(&self) -> Result<(), SecretError> {
        check_mode(&self.root, DIR_MODE)?;
        for dir in [self.root.clone(), self.meta_dir(), self.values_dir()] {
            for entry in read_dir(&dir)? {
                let path = entry.path();
                let metadata = fs::symlink_metadata(&path)
                    .map_err(|error| SecretError::io("read metadata for", &path, error))?;
                if metadata.is_dir()
                    && dir == self.root
                    && (entry.file_name() == META_DIR || entry.file_name() == VALUES_DIR)
                {
                    check_mode(&path, DIR_MODE)?;
                } else if metadata.is_file() {
                    check_mode(&path, FILE_MODE)?;
                } else {
                    return Err(SecretError::UnexpectedEntry {
                        path,
                        kind: kind_of(&metadata),
                    });
                }
            }
        }
        Ok(())
    }

    fn recover(&self) -> Result<RecoveryReport, SecretError> {
        let mut report = RecoveryReport::default();
        for dir in [self.root.clone(), self.meta_dir(), self.values_dir()] {
            let mut removed = false;
            for entry in read_dir(&dir)? {
                if entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX) {
                    let path = entry.path();
                    fs::remove_file(&path)
                        .map_err(|error| SecretError::io("remove", &path, error))?;
                    report.removed_temporary.push(path);
                    removed = true;
                }
            }
            if removed {
                sync_dir(&dir)?;
            }
        }

        let (meta_names, ignored_meta) = Self::names_in(&self.meta_dir(), META_SUFFIX)?;
        let (value_names, ignored_values) = Self::names_in(&self.values_dir(), "")?;
        report.ignored.extend(ignored_meta);
        report.ignored.extend(ignored_values);

        for name in value_names.difference(&meta_names) {
            let path = self.value_path(name);
            fs::remove_file(&path).map_err(|error| SecretError::io("remove", &path, error))?;
            report.orphan_values.push(name.clone());
        }
        if !report.orphan_values.is_empty() {
            sync_dir(&self.values_dir())?;
        }
        for name in meta_names.difference(&value_names) {
            let path = self.meta_path(name);
            fs::remove_file(&path).map_err(|error| SecretError::io("remove", &path, error))?;
            report.orphan_meta.push(name.clone());
        }
        if !report.orphan_meta.is_empty() {
            sync_dir(&self.meta_dir())?;
        }
        Ok(report)
    }

    /// Secret names in `dir` whose file names end in `suffix`, plus the paths
    /// that are not secret names.
    fn names_in(
        dir: &Path,
        suffix: &str,
    ) -> Result<(BTreeSet<SecretName>, Vec<PathBuf>), SecretError> {
        let mut names = BTreeSet::new();
        let mut ignored = Vec::new();
        for entry in read_dir(dir)? {
            let file_name = entry.file_name();
            let parsed = file_name
                .to_str()
                .and_then(|text| text.strip_suffix(suffix))
                .and_then(|stem| SecretName::new(stem).ok());
            match parsed {
                Some(name) => {
                    names.insert(name);
                }
                None => ignored.push(entry.path()),
            }
        }
        Ok((names, ignored))
    }

    fn read_meta(&self, name: &SecretName) -> Result<SecretMeta, SecretError> {
        let path = self.meta_path(name);
        let bytes = fs::read(&path).map_err(|error| SecretError::io("read", &path, error))?;
        let meta: SecretMeta =
            serde_json::from_slice(&bytes).map_err(|error| SecretError::CorruptMeta {
                path: path.clone(),
                reason: error.to_string(),
            })?;
        if meta.schema != META_SCHEMA {
            return Err(SecretError::CorruptMeta {
                path,
                reason: format!("unsupported schema {}", meta.schema),
            });
        }
        if &meta.name != name {
            return Err(SecretError::CorruptMeta {
                path,
                reason: format!("it describes {:?}", meta.name.as_str()),
            });
        }
        Ok(meta)
    }

    fn write_meta(&self, meta: &SecretMeta) -> Result<(), SecretError> {
        let bytes = serde_json::to_vec(meta).map_err(|error| SecretError::CorruptMeta {
            path: self.meta_path(&meta.name),
            reason: error.to_string(),
        })?;
        atomic_write(&self.meta_dir(), &self.meta_path(&meta.name), &bytes)
    }
}

impl SecretBackend for FileBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::File
    }

    fn writable_by(&self, principal: Principal) -> bool {
        matches!(principal, Principal::Operator | Principal::Host)
    }

    fn load_all(&self) -> Result<Vec<(SecretMeta, SecretValue)>, SecretError> {
        let (names, _) = Self::names_in(&self.meta_dir(), META_SUFFIX)?;
        let mut loaded = Vec::with_capacity(names.len());
        for name in names {
            let meta = self.read_meta(&name)?;
            let path = self.value_path(&name);
            let bytes = fs::read(&path).map_err(|error| SecretError::io("read", &path, error))?;
            let value = SecretValue::new(bytes).map_err(|reason| SecretError::CorruptValue {
                name: name.as_str().to_owned(),
                reason,
            })?;
            loaded.push((meta, value));
        }
        Ok(loaded)
    }

    fn put(&self, meta: &SecretMeta, value: &SecretValue) -> Result<(), SecretError> {
        // Replacing a value whose metadata records a probe: drop the probe
        // first, so a crash between the two renames below never leaves an
        // old `last_probe.ok` describing the new key.
        if let Ok(existing) = self.read_meta(&meta.name)
            && existing.last_probe.is_some()
        {
            self.write_meta(&SecretMeta {
                last_probe: None,
                ..existing
            })?;
        }
        // Value first, metadata last: the secret exists once its metadata does.
        atomic_write(
            &self.values_dir(),
            &self.value_path(&meta.name),
            value.expose(),
        )?;
        self.write_meta(meta)
    }

    fn update_meta(&self, meta: &SecretMeta) -> Result<(), SecretError> {
        self.write_meta(meta)
    }

    fn delete(&self, name: &SecretName) -> Result<bool, SecretError> {
        // Metadata first: after a crash in between, recovery removes the value.
        let meta_path = self.meta_path(name);
        let existed = remove_if_present(&meta_path)?;
        if existed {
            sync_dir(&self.meta_dir())?;
        }
        if remove_if_present(&self.value_path(name))? {
            sync_dir(&self.values_dir())?;
        }
        Ok(existed)
    }
}

fn ensure_dir(path: &Path) -> Result<(), SecretError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(metadata) => Err(SecretError::UnexpectedEntry {
            path: path.to_path_buf(),
            kind: kind_of(&metadata),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(DIR_MODE)
                .create(path)
                .map_err(|error| SecretError::io("create directory", path, error))?;
            match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent),
                _ => Ok(()),
            }
        }
        Err(error) => Err(SecretError::io("read metadata for", path, error)),
    }
}

fn kind_of(metadata: &fs::Metadata) -> &'static str {
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        "symbolic link"
    } else if file_type.is_dir() {
        "directory"
    } else if file_type.is_file() {
        "file"
    } else {
        "special file (FIFO, socket or device)"
    }
}

fn check_mode(path: &Path, expected: u32) -> Result<(), SecretError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| SecretError::io("read metadata for", path, error))?;
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & PRIVATE_MASK != 0 || mode & 0o7000 != 0 {
        return Err(SecretError::TooPermissive {
            path: path.to_path_buf(),
            mode,
            expected,
        });
    }
    Ok(())
}

fn read_dir(dir: &Path) -> Result<Vec<fs::DirEntry>, SecretError> {
    fs::read_dir(dir)
        .and_then(Iterator::collect)
        .map_err(|error| SecretError::io("list", dir, error))
}

fn remove_if_present(path: &Path) -> Result<bool, SecretError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(SecretError::io("remove", path, error)),
    }
}

fn sync_dir(dir: &Path) -> Result<(), SecretError> {
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|error| SecretError::io("sync directory", dir, error))
}

/// Writes `bytes` to `target` through a `create_new` 0600 temporary file in
/// `dir`, then renames it into place and syncs the directory.
pub(crate) fn atomic_write(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), SecretError> {
    let temporary = dir.join(format!("{TEMP_PREFIX}{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&temporary)
            .map_err(|error| SecretError::io("create", &temporary, error))?;
        file.write_all(bytes)
            .map_err(|error| SecretError::io("write", &temporary, error))?;
        file.sync_all()
            .map_err(|error| SecretError::io("sync", &temporary, error))?;
        drop(file);
        fs::rename(&temporary, target).map_err(|error| SecretError::io("install", target, error))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        return result;
    }
    sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};
    use tempfile::TempDir;

    use super::super::SecretSource;
    use super::*;

    const CANARY: &[u8] = b"sk-andromeda-canary-6f1c2e7d";

    fn kernel_dir() -> TempDir {
        let temp = TempDir::new().expect("tempdir");
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        temp
    }

    fn now() -> DateTime<Utc> {
        "2026-12-03T15:02:11Z".parse().unwrap()
    }

    fn name(text: &str) -> SecretName {
        SecretName::new(text).unwrap()
    }

    fn meta(text: &str) -> SecretMeta {
        SecretMeta::new(name(text), Principal::Operator, SecretSource::Tty, now())
    }

    fn value(bytes: &[u8]) -> SecretValue {
        SecretValue::new(bytes.to_vec()).unwrap()
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn a_fresh_store_is_created_private() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, report) = FileBackend::open(&root).expect("open");
        assert_eq!(report, RecoveryReport::default());
        for dir in [root.clone(), root.join("meta"), root.join("values")] {
            assert_eq!(mode_of(&dir), DIR_MODE, "{}", dir.display());
        }
        assert_eq!(backend.load_all().unwrap().len(), 0);
    }

    #[test]
    fn put_load_replace_and_delete() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend
            .put(&meta("anthropic_api_key"), &value(CANARY))
            .unwrap();

        let value_file = root.join("values/anthropic_api_key");
        let meta_file = root.join("meta/anthropic_api_key.json");
        assert_eq!(
            fs::read(&value_file).unwrap(),
            CANARY,
            "raw bytes, no newline"
        );
        assert_eq!(mode_of(&value_file), FILE_MODE);
        assert_eq!(mode_of(&meta_file), FILE_MODE);
        let meta_text = fs::read_to_string(&meta_file).unwrap();
        assert!(
            !meta_text.contains("canary"),
            "metadata holds no value: {meta_text}"
        );

        let (reopened, report) = FileBackend::open(&root).unwrap();
        assert_eq!(report, RecoveryReport::default());
        let loaded = reopened.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0, meta("anthropic_api_key"));
        assert_eq!(loaded[0].1.expose(), CANARY);

        backend
            .put(&meta("anthropic_api_key"), &value(b"sk-replacement-1"))
            .unwrap();
        assert_eq!(
            reopened.load_all().unwrap()[0].1.expose(),
            b"sk-replacement-1"
        );

        assert!(reopened.delete(&name("anthropic_api_key")).unwrap());
        assert!(!reopened.delete(&name("anthropic_api_key")).unwrap());
        assert!(!value_file.exists() && !meta_file.exists());
        let leftovers: Vec<_> = read_dir(&root.join("values"))
            .unwrap()
            .into_iter()
            .chain(read_dir(&root.join("meta")).unwrap())
            .collect();
        assert_eq!(leftovers.len(), 0, "{leftovers:?}");
    }

    /// Crash after the value was written, before the metadata: the secret
    /// never existed, so recovery removes the value.
    #[test]
    fn a_crash_before_the_metadata_leaves_no_secret() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        atomic_write(
            &backend.values_dir(),
            &backend.value_path(&name("openai_api_key")),
            CANARY,
        )
        .unwrap();
        let (backend, report) = FileBackend::open(&root).unwrap();
        assert_eq!(report.orphan_values, vec![name("openai_api_key")]);
        assert!(!root.join("values/openai_api_key").exists());
        assert_eq!(backend.load_all().unwrap().len(), 0);
    }

    /// Crash while writing a temporary file: it is removed, nothing else changes.
    #[test]
    fn a_crash_mid_write_leaves_only_a_temporary_file_that_is_removed() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend
            .put(&meta("gemini_api_key"), &value(CANARY))
            .unwrap();
        for dir in ["values", "meta", ""] {
            let path = root.join(dir).join(".tmp-0b6f2c1e");
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(FILE_MODE)
                .open(&path)
                .unwrap();
            file.write_all(b"partial").unwrap();
        }
        let (backend, report) = FileBackend::open(&root).unwrap();
        assert_eq!(report.removed_temporary.len(), 3);
        assert_eq!(backend.load_all().unwrap().len(), 1);
    }

    /// Metadata without a value (not produced by our write order, but e.g.
    /// by a partial restore) is removed and reported.
    #[test]
    fn metadata_without_a_value_is_removed() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend.put(&meta("xai_api_key"), &value(CANARY)).unwrap();
        fs::remove_file(root.join("values/xai_api_key")).unwrap();
        let (backend, report) = FileBackend::open(&root).unwrap();
        assert_eq!(report.orphan_meta, vec![name("xai_api_key")]);
        assert_eq!(backend.load_all().unwrap().len(), 0);
    }

    /// A crash between removing the metadata and the value of a delete.
    #[test]
    fn a_crash_mid_delete_completes_the_delete() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend
            .put(&meta("deepseek_api_key"), &value(CANARY))
            .unwrap();
        fs::remove_file(root.join("meta/deepseek_api_key.json")).unwrap();
        let (backend, report) = FileBackend::open(&root).unwrap();
        assert_eq!(report.orphan_values, vec![name("deepseek_api_key")]);
        assert_eq!(backend.load_all().unwrap().len(), 0);
    }

    #[test]
    fn wider_permissions_refuse_to_open() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend
            .put(&meta("openai_api_key"), &value(CANARY))
            .unwrap();

        for (path, loose, restore) in [
            (root.clone(), 0o750, DIR_MODE),
            (root.join("values"), 0o711, DIR_MODE),
            (root.join("meta"), 0o705, DIR_MODE),
            (root.join("values/openai_api_key"), 0o640, FILE_MODE),
            (root.join("meta/openai_api_key.json"), 0o604, FILE_MODE),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(loose)).unwrap();
            let error = FileBackend::open(&root).unwrap_err();
            assert!(
                matches!(error, SecretError::TooPermissive { mode, .. } if mode == loose),
                "{}: {error}",
                path.display()
            );
            assert!(error.to_string().contains("chmod"), "{error}");
            fs::set_permissions(&path, fs::Permissions::from_mode(restore)).unwrap();
        }
        FileBackend::open(&root).expect("restored permissions open again");
    }

    #[test]
    fn symbolic_links_are_refused() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend
            .put(&meta("openai_api_key"), &value(CANARY))
            .unwrap();
        let outside = kernel.path().join("elsewhere");
        fs::write(&outside, b"sk-planted").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("values/planted_key")).unwrap();
        assert!(matches!(
            FileBackend::open(&root),
            Err(SecretError::UnexpectedEntry { .. })
        ));
        fs::remove_file(root.join("values/planted_key")).unwrap();

        // The store root itself being a symlink is refused too.
        let link = kernel.path().join("secrets-link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        assert!(matches!(
            FileBackend::open(&link),
            Err(SecretError::UnexpectedEntry { .. })
        ));
    }

    #[test]
    fn corrupt_files_are_reported_without_the_value() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend
            .put(&meta("openai_api_key"), &value(CANARY))
            .unwrap();

        let value_file = root.join("values/openai_api_key");
        let mut bad = CANARY.to_vec();
        bad.push(b'\n');
        fs::write(&value_file, &bad).unwrap();
        let error = backend.load_all().unwrap_err();
        assert!(matches!(error, SecretError::CorruptValue { .. }), "{error}");
        assert!(!error.to_string().contains("canary"), "{error}");
        fs::write(&value_file, CANARY).unwrap();

        let meta_file = root.join("meta/openai_api_key.json");
        let other = meta("anthropic_api_key");
        fs::write(&meta_file, serde_json::to_vec(&other).unwrap()).unwrap();
        assert!(matches!(
            backend.load_all(),
            Err(SecretError::CorruptMeta { .. })
        ));
        fs::write(&meta_file, b"{not json").unwrap();
        assert!(matches!(
            backend.load_all(),
            Err(SecretError::CorruptMeta { .. })
        ));
    }

    #[test]
    fn files_that_are_not_secret_names_are_ignored_and_reported() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (_, _) = FileBackend::open(&root).unwrap();
        for path in [root.join("values/Bad-Name"), root.join("meta/notes.txt")] {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(FILE_MODE)
                .open(&path)
                .unwrap();
        }
        let (backend, report) = FileBackend::open(&root).unwrap();
        assert_eq!(report.ignored.len(), 2);
        assert_eq!(backend.load_all().unwrap().len(), 0);
    }

    #[test]
    fn only_operators_and_the_host_may_write() {
        let kernel = kernel_dir();
        let (backend, _) = FileBackend::open(&kernel.path().join("secrets")).unwrap();
        assert_eq!(backend.kind(), BackendKind::File);
        for (principal, allowed) in [
            (Principal::Operator, true),
            (Principal::Host, true),
            (Principal::Harness, false),
            (Principal::Tool, false),
            (Principal::Kernel, false),
            (Principal::Viewer, false),
        ] {
            assert_eq!(backend.writable_by(principal), allowed, "{principal:?}");
        }
    }

    #[test]
    fn special_mode_bits_are_too_permissive() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend
            .put(&meta("openai_api_key"), &value(CANARY))
            .unwrap();
        for (path, special, restore) in [
            (root.clone(), 0o1700, DIR_MODE),
            (root.join("values"), 0o2700, DIR_MODE),
            (root.join("values/openai_api_key"), 0o4600, FILE_MODE),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(special)).unwrap();
            let actual = mode_of(&path);
            if actual == special {
                let error = FileBackend::open(&root).unwrap_err();
                assert!(
                    matches!(error, SecretError::TooPermissive { .. }),
                    "{}: {error}",
                    path.display()
                );
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(restore)).unwrap();
        }
    }

    #[test]
    fn subdirectories_and_special_files_are_refused_with_the_right_words() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        FileBackend::open(&root).unwrap();
        fs::create_dir(root.join("meta/sub")).unwrap();
        let error = FileBackend::open(&root).unwrap_err();
        assert!(
            matches!(
                error,
                SecretError::UnexpectedEntry {
                    kind: "directory",
                    ..
                }
            ),
            "{error}"
        );
        assert!(error.to_string().contains("is a directory"), "{error}");
        fs::remove_dir(root.join("meta/sub")).unwrap();

        let fifo = root.join("values/pipe");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            let error = FileBackend::open(&root).unwrap_err();
            assert!(
                matches!(error, SecretError::UnexpectedEntry { kind, .. } if kind.starts_with("special file")),
                "{error}"
            );
            fs::remove_file(&fifo).unwrap();
        }
        FileBackend::open(&root).expect("clean again");
    }

    #[test]
    fn a_corrupt_store_tells_the_operator_to_remove_files_not_run_keys_add() {
        let kernel = kernel_dir();
        let root = kernel.path().join("secrets");
        let (backend, _) = FileBackend::open(&root).unwrap();
        backend
            .put(&meta("openai_api_key"), &value(CANARY))
            .unwrap();
        fs::write(root.join("values/openai_api_key"), b"bad value\n").unwrap();
        let message = backend.load_all().unwrap_err().to_string();
        assert!(
            message.contains("remove values/openai_api_key"),
            "{message}"
        );
        assert!(message.contains("will not start"), "{message}");
    }
}

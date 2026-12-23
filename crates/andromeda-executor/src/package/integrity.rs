//! Detection plus restore for what Landlock cannot protect inside dpkg's
//! trees (T06 §4.4.3). The worker snapshots before a run and compares
//! after it, once every process of the run is gone.
//!
//! Files are compared by inode, `ctime`, size, owner and mode: the kernel
//! updates `ctime` on every change of content or metadata, and nothing in
//! the channel can set it (`settimeofday` and `clock_settime` are refused
//! by seccomp). Small anchors also keep their content, so they can be put
//! back; large trees (the Andromeda library directory) are only detected.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::accounts::{self, AccountFiles, Rules};
use crate::proto::IntegrityFinding;

/// Largest file whose content a snapshot keeps for restoring.
pub const MAX_SAVED_FILE: u64 = 4 << 20;
/// Largest total content a snapshot keeps.
pub const MAX_SAVED_TOTAL: u64 = 64 << 20;
/// Most entries one snapshot walks; more fails the run closed.
pub const MAX_NODES: usize = 500_000;

/// What a run must not change, resolved from the deployment.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Anchors {
    /// Any change fails the run; content is kept so they can be restored
    /// (the `/etc` anchors).
    pub restorable: Vec<PathBuf>,
    /// Any change fails the run and withdraws the channel: too large to
    /// keep (Andromeda's install and binaries).
    pub detect_only: Vec<PathBuf>,
    /// Changes are reported but do not fail the run (`/etc/ld.so.conf*`).
    pub audited: Vec<PathBuf>,
    /// The state volume: owner and mode of the root and its top-level
    /// entries, and recursively of the kernel-private subtrees.
    pub state_root: Option<PathBuf>,
    pub state_recursive: Vec<PathBuf>,
    /// Group names no new account may join (the deployment's accounts).
    pub protected_groups: BTreeSet<String>,
    /// Directory holding `passwd`, `group`, `shadow`, `gshadow` and
    /// `login.defs`; `None` is `/etc`. Only tests point it elsewhere.
    pub account_dir: Option<PathBuf>,
    /// Most entries one walk may see; `None` is [`MAX_NODES`]. Only tests
    /// lower it.
    #[serde(default)]
    pub max_nodes: Option<usize>,
}

impl Anchors {
    fn limit(&self) -> usize {
        self.max_nodes.unwrap_or(MAX_NODES)
    }

    /// Where one of the account files (named by its `/etc` path) lives.
    fn account_path(&self, file: &str) -> PathBuf {
        match &self.account_dir {
            None => PathBuf::from(file),
            Some(dir) => dir.join(Path::new(file).file_name().unwrap_or_default()),
        }
    }
}

/// The four account files, by their `/etc` path.
const ACCOUNT_FILES: [&str; 4] = [
    accounts::PASSWD,
    accounts::GROUP,
    accounts::SHADOW,
    accounts::GSHADOW,
];

/// The metadata compared for one path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Node {
    kind: u32,
    dev: u64,
    ino: u64,
    size: u64,
    ctime: (i64, i64),
    mode: u32,
    uid: u32,
    gid: u32,
}

impl Node {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            kind: meta.mode() & 0o170_000,
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            ctime: (meta.ctime(), meta.ctime_nsec()),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
        }
    }

    const fn is_dir(&self) -> bool {
        self.kind == 0o040_000
    }

    /// Directories change `ctime` with every entry; their entries are
    /// compared on their own, so a directory compares by type, identity,
    /// owner and mode.
    fn same(&self, other: &Self) -> bool {
        if self.is_dir() && other.is_dir() {
            (self.dev, self.ino, self.mode, self.uid, self.gid)
                == (other.dev, other.ino, other.mode, other.uid, other.gid)
        } else {
            self == other
        }
    }
}

/// Saved state of one path for restoring.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
enum Saved {
    File(Vec<u8>),
    Symlink(PathBuf),
    Dir,
}

/// What a node holds, read after its metadata: the names in a directory
/// and, when the node is to be restored, its saved state.
struct Held {
    entries: Vec<PathBuf>,
    saved: Option<Saved>,
}

fn held(path: &Path, meta: &fs::Metadata, save: bool) -> io::Result<Held> {
    #[cfg(test)]
    hooks::before_reading(path);
    let saved = if !save {
        None
    } else if meta.file_type().is_symlink() {
        Some(Saved::Symlink(fs::read_link(path)?))
    } else if meta.is_dir() {
        Some(Saved::Dir)
    } else {
        Some(Saved::File(fs::read(path)?))
    };
    let mut entries = Vec::new();
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            entries.push(entry?.path());
        }
    }
    Ok(Held { entries, saved })
}

/// Every node under the roots (not following symlinks). One that goes away
/// while it is looked at is not there, whether that shows in its metadata
/// or only when it is read: `andromedad` creates and removes files and
/// directories in its private ones all the time, and an error here
/// withdraws the apt channel until an operator clears it.
fn walk(
    limit: usize,
    roots: &[PathBuf],
    out: &mut BTreeMap<PathBuf, Node>,
    mut keep: Option<(&mut BTreeMap<PathBuf, Saved>, &mut u64)>,
) -> io::Result<()> {
    let mut stack: Vec<PathBuf> = roots.to_vec();
    while let Some(path) = stack.pop() {
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!("{}: {err}", path.display()),
                ));
            }
        };
        if out.len() >= limit {
            return Err(io::Error::other("too many entries to snapshot"));
        }
        let fits = |total: u64| {
            meta.is_file() && meta.len() <= MAX_SAVED_FILE && total + meta.len() <= MAX_SAVED_TOTAL
        };
        let save = keep.as_ref().is_some_and(|(_, total)| {
            meta.file_type().is_symlink() || meta.is_dir() || fits(**total)
        });
        let held = match held(&path, &meta, save) {
            Ok(held) => held,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!("{}: {err}", path.display()),
                ));
            }
        };
        if let Some((saved, total)) = keep.as_mut()
            && let Some(item) = held.saved
        {
            if matches!(item, Saved::File(_)) {
                **total += meta.len();
            }
            saved.insert(path.clone(), item);
        }
        stack.extend(held.entries);
        out.insert(path, Node::of(&meta));
    }
    Ok(())
}

fn read_accounts(anchors: &Anchors) -> io::Result<AccountFiles> {
    let read = |file: &str| match fs::read_to_string(anchors.account_path(file)) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    };
    Ok(AccountFiles {
        passwd: read(accounts::PASSWD)?,
        group: read(accounts::GROUP)?,
        shadow: read(accounts::SHADOW)?,
        gshadow: read(accounts::GSHADOW)?,
    })
}

/// The state of the anchors before a run. It is written to the journal
/// before a phase that may change them, so a worker that dies mid-run
/// leaves what its successor needs to check and restore (§4.4.3).
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    anchors: Anchors,
    restorable: BTreeMap<PathBuf, Node>,
    saved: BTreeMap<PathBuf, Saved>,
    detect_only: BTreeMap<PathBuf, Node>,
    audited: BTreeMap<PathBuf, Node>,
    state: BTreeMap<PathBuf, Node>,
    accounts: AccountFiles,
    account_nodes: BTreeMap<String, Node>,
    /// `login.defs` before the run: the install plan may write `/etc`, so
    /// the system ID ranges are not read after it (#187 review).
    login_defs: Option<String>,
}

/// What the comparison found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Changes that fail the run.
    pub findings: Vec<IntegrityFinding>,
    /// Changes that are only reported.
    pub audited: Vec<IntegrityFinding>,
    /// A change that could not be restored: the channel is withdrawn.
    pub unrestorable: bool,
}

fn state_nodes(anchors: &Anchors) -> io::Result<BTreeMap<PathBuf, Node>> {
    let mut out = BTreeMap::new();
    let Some(root) = &anchors.state_root else {
        return Ok(out);
    };
    let mut top = vec![root.clone()];
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries {
            top.push(entry?.path());
        }
    }
    for path in top {
        if let Ok(meta) = fs::symlink_metadata(&path) {
            out.insert(path, Node::of(&meta));
        }
    }
    walk(anchors.limit(), &anchors.state_recursive, &mut out, None)?;
    Ok(out)
}

/// Owner and mode of the account files, keyed by their `/etc` path.
fn account_nodes(anchors: &Anchors) -> BTreeMap<String, Node> {
    ACCOUNT_FILES
        .iter()
        .filter_map(|&file| {
            let meta = fs::symlink_metadata(anchors.account_path(file)).ok()?;
            Some((file.to_owned(), Node::of(&meta)))
        })
        .collect()
}

/// Take the snapshot.
///
/// # Errors
/// An anchor cannot be read: the run must not start.
pub fn snapshot(anchors: &Anchors) -> io::Result<Snapshot> {
    let mut restorable = BTreeMap::new();
    let mut saved = BTreeMap::new();
    let mut total = 0_u64;
    walk(
        anchors.limit(),
        &anchors.restorable,
        &mut restorable,
        Some((&mut saved, &mut total)),
    )?;
    let mut detect_only = BTreeMap::new();
    walk(
        anchors.limit(),
        &anchors.detect_only,
        &mut detect_only,
        None,
    )?;
    let mut audited = BTreeMap::new();
    walk(anchors.limit(), &anchors.audited, &mut audited, None)?;
    Ok(Snapshot {
        anchors: anchors.clone(),
        restorable,
        saved,
        detect_only,
        audited,
        state: state_nodes(anchors)?,
        accounts: read_accounts(anchors)?,
        account_nodes: account_nodes(anchors),
        login_defs: fs::read_to_string(anchors.account_path(accounts::LOGIN_DEFS)).ok(),
    })
}

fn differences(
    before: &BTreeMap<PathBuf, Node>,
    after: &BTreeMap<PathBuf, Node>,
) -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    for (path, node) in before {
        match after.get(path) {
            None => out.push((path.clone(), "removed")),
            Some(now) if !node.same(now) => out.push((path.clone(), "modified")),
            Some(_) => {}
        }
    }
    for path in after.keys() {
        if !before.contains_key(path) {
            out.push((path.clone(), "created"));
        }
    }
    out
}

fn finding(path: &Path, change: impl Into<String>, restored: bool) -> IntegrityFinding {
    IntegrityFinding {
        path: path.display().to_string(),
        change: change.into(),
        restored,
    }
}

impl Snapshot {
    /// Compare with the system now and restore what changed.
    #[must_use]
    pub fn check_and_restore(&self) -> Report {
        let mut report = Report::default();
        self.check_restorable(&mut report);
        self.check_accounts(&mut report);
        self.check_state(&mut report);
        let mut now = BTreeMap::new();
        if let Err(err) = walk(
            self.anchors.limit(),
            &self.anchors.detect_only,
            &mut now,
            None,
        ) {
            report
                .findings
                .push(finding(Path::new("/"), format!("unreadable: {err}"), false));
            report.unrestorable = true;
        }
        for (path, change) in differences(&self.detect_only, &now) {
            report.findings.push(finding(&path, change, false));
            report.unrestorable = true;
        }
        let mut now = BTreeMap::new();
        let _ = walk(self.anchors.limit(), &self.anchors.audited, &mut now, None);
        for (path, change) in differences(&self.audited, &now) {
            report.audited.push(finding(&path, change, false));
        }
        report
    }

    fn check_restorable(&self, report: &mut Report) {
        let mut now = BTreeMap::new();
        if let Err(err) = walk(
            self.anchors.limit(),
            &self.anchors.restorable,
            &mut now,
            None,
        ) {
            // Unreadable or too large after the run: put everything back
            // from the snapshot anyway (#187 review: 500 000 junk files
            // used to hide a new source and key from the restore).
            let restored = self.restore_all();
            report.findings.push(finding(
                Path::new("/etc"),
                format!("unreadable after the run ({err}); put back from the snapshot"),
                restored,
            ));
            report.unrestorable |= !restored;
            return;
        }
        let mut changes = differences(&self.restorable, &now);
        // `ctime` ticks coarsely (a jiffy): a same-size rewrite in the tick
        // of the last change keeps every compared field. The content a
        // restorable anchor keeps is compared too.
        for (path, saved) in &self.saved {
            if let Saved::File(content) = saved
                && now.contains_key(path)
                && !changes.iter().any(|(p, _)| p == path)
                && fs::read(path).map_or(true, |bytes| bytes != *content)
            {
                changes.push((path.clone(), "modified"));
            }
        }
        if changes.is_empty() {
            return;
        }
        // Remove what appeared, deepest first, then put back what was
        // there, parents first.
        let mut created: Vec<&PathBuf> = changes
            .iter()
            .filter(|(_, c)| *c == "created")
            .map(|(p, _)| p)
            .collect();
        created.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        let mut results: BTreeMap<PathBuf, bool> = BTreeMap::new();
        for path in created {
            results.insert(path.clone(), remove_any(path).is_ok());
        }
        let mut back: Vec<&PathBuf> = changes
            .iter()
            .filter(|(_, c)| *c != "created")
            .map(|(p, _)| p)
            .collect();
        back.sort_by_key(|p| p.components().count());
        let mut failed: Vec<&PathBuf> = Vec::new();
        for path in back {
            // Below a directory that could not be put back, a path may lead
            // through whatever is there now (#187 re-review).
            let ok = !failed.iter().any(|f| path.starts_with(f)) && self.restore(path).is_ok();
            if !ok {
                failed.push(path);
            }
            results.insert(path.clone(), ok);
        }
        for (path, change) in changes {
            let restored = results.get(&path).copied().unwrap_or(false);
            report.unrestorable |= !restored;
            report.findings.push(finding(&path, change, restored));
        }
    }

    /// Put every restorable anchor back without walking the trees after
    /// the run: each saved path, parents first, then whatever a saved
    /// directory holds that the snapshot did not, one directory at a time.
    fn restore_all(&self) -> bool {
        let mut ok = true;
        let mut paths: Vec<&PathBuf> = self.restorable.keys().collect();
        paths.sort_by_key(|p| p.components().count());
        let mut failed: Vec<&PathBuf> = Vec::new();
        for path in paths {
            // Below a directory that could not be put back, a path may lead
            // through whatever is there now (#187 re-review).
            if failed.iter().any(|f| path.starts_with(f)) || self.restore(path).is_err() {
                failed.push(path);
                ok = false;
            }
        }
        for (path, saved) in &self.saved {
            if !matches!(saved, Saved::Dir) || failed.iter().any(|f| path.starts_with(f)) {
                continue;
            }
            // A directory, not a symlink to one: `read_dir` follows links,
            // and everything it lists that the snapshot did not is removed
            // (#187 re-review: a link to the logs emptied them).
            if !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
                ok = false;
                continue;
            }
            let Ok(entries) = fs::read_dir(path) else {
                ok = false;
                continue;
            };
            for entry in entries {
                let Ok(entry) = entry else {
                    ok = false;
                    break;
                };
                let child = entry.path();
                if !self.restorable.contains_key(&child) {
                    ok &= remove_any(&child).is_ok();
                }
            }
        }
        ok
    }

    /// Put one path back as the snapshot saw it.
    fn restore(&self, path: &Path) -> io::Result<()> {
        #[cfg(test)]
        if hooks::restore_fails(path) {
            return Err(io::Error::other("the test made this restore fail"));
        }
        let node = self
            .restorable
            .get(path)
            .ok_or_else(|| io::Error::other("not in the snapshot"))?;
        let saved = self
            .saved
            .get(path)
            .ok_or_else(|| io::Error::other("content not kept"))?;
        let current = fs::symlink_metadata(path).ok();
        match saved {
            Saved::Dir => {
                if current.as_ref().is_some_and(|m| !m.is_dir()) {
                    fs::remove_file(path)?;
                }
                if fs::symlink_metadata(path).is_err() {
                    fs::create_dir(path)?;
                }
            }
            Saved::File(content) => {
                if current.as_ref().is_some_and(fs::Metadata::is_dir) {
                    fs::remove_dir_all(path)?;
                }
                replace_file(path, content, node.mode)?;
            }
            Saved::Symlink(target) => {
                if current.as_ref().is_some_and(fs::Metadata::is_dir) {
                    fs::remove_dir_all(path)?;
                } else if current.is_some() {
                    fs::remove_file(path)?;
                }
                std::os::unix::fs::symlink(target, path)?;
            }
        }
        set_owner_mode(path, node, !matches!(saved, Saved::Symlink(_)))
    }

    fn check_accounts(&self, report: &mut Report) {
        let mut violations = match read_accounts(&self.anchors) {
            Ok(after) => {
                let (range, gid_range) = accounts::system_ranges(self.login_defs.as_deref());
                let rules = Rules {
                    protected: &self.anchors.protected_groups,
                    range,
                    gid_range,
                };
                rules.check(&self.accounts, &after)
            }
            // Unreadable after the run (a non-UTF-8 byte next to a new
            // root account): all four go back anyway (#187 review).
            Err(err) => vec![accounts::Violation {
                file: accounts::PASSWD,
                change: format!("unreadable after the run: {err}"),
            }],
        };
        // Owner and mode are not in the text: compare them as well.
        for (file, node) in &self.account_nodes {
            let Some(&file) = ACCOUNT_FILES.iter().find(|f| **f == file.as_str()) else {
                continue;
            };
            let now = fs::symlink_metadata(self.anchors.account_path(file))
                .ok()
                .map(|m| Node::of(&m));
            if now.as_ref().is_some_and(|n| {
                (n.mode, n.uid, n.gid, n.kind) != (node.mode, node.uid, node.gid, node.kind)
            }) {
                violations.push(accounts::Violation {
                    file,
                    change: "owner or mode changed".into(),
                });
            }
        }
        if violations.is_empty() {
            return;
        }
        // Any violation puts all four files back as they were.
        let mut restored = true;
        for (file, text) in [
            (accounts::PASSWD, &self.accounts.passwd),
            (accounts::GROUP, &self.accounts.group),
            (accounts::SHADOW, &self.accounts.shadow),
            (accounts::GSHADOW, &self.accounts.gshadow),
        ] {
            let path = &self.anchors.account_path(file);
            let ok = match (text, self.account_nodes.get(file)) {
                (Some(text), Some(node)) => replace_file(path, text.as_bytes(), node.mode)
                    .and_then(|()| set_owner_mode(path, node, true))
                    .is_ok(),
                (None, _) => remove_any(path).is_ok() || fs::symlink_metadata(path).is_err(),
                (Some(_), None) => false,
            };
            restored &= ok;
        }
        report.unrestorable |= !restored;
        for v in violations {
            report
                .findings
                .push(finding(Path::new(v.file), v.change, restored));
        }
    }

    fn check_state(&self, report: &mut Report) {
        let Ok(now) = state_nodes(&self.anchors) else {
            report.findings.push(finding(
                self.anchors.state_root.as_deref().unwrap_or(Path::new("/")),
                "unreadable",
                false,
            ));
            report.unrestorable = true;
            return;
        };
        // Only entries present before and after, as the same inode:
        // andromedad creates and removes files while the run is going.
        let changed: Vec<(&PathBuf, &Node)> = self
            .state
            .iter()
            .filter(|(path, before)| {
                now.get(*path).is_some_and(|after| {
                    after.ino == before.ino
                        && (after.uid, after.gid, after.mode)
                            != (before.uid, before.gid, before.mode)
                })
            })
            .collect();
        if changed.is_empty() {
            return;
        }
        #[cfg(test)]
        hooks::before_state_restore();
        for (path, before) in changed {
            let restored = self
                .anchors
                .state_root
                .as_deref()
                .is_some_and(|root| restore_state_node(root, path, before).is_ok());
            report.unrestorable |= !restored;
            report
                .findings
                .push(finding(path, "owner or mode changed", restored));
        }
    }
}

fn remove_any(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Write `content` next to `path` and rename it into place: no reader
/// ever sees a half-written file, and a symlink at `path` is replaced,
/// not followed. The temporary name is created exclusively (`O_EXCL`
/// does not follow a symlink either).
fn replace_file(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("no file name"))?
        .to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.andromeda-restore"));
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
}

/// Put back the owner and mode of one node of the state volume. The
/// volume belongs to the kernel account, which can swap any of its
/// entries for a symlink between the check and the restore: so the node
/// is opened from the state root without following any symlink and
/// without leaving the root (`openat2`), must still be the inode the
/// snapshot saw, and is changed through that descriptor (#187 review: by
/// path, `chown` and `chmod` followed a link to `/etc/passwd`).
#[cfg(target_os = "linux")]
fn restore_state_node(root: &Path, path: &Path, before: &Node) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, chownat, fstat, openat2};
    use rustix::process::{Gid, Uid};

    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let rel = path
        .strip_prefix(root)
        .map_err(|_| io::Error::other("outside the state root"))?;
    // The root itself is not the kernel account's to replace (its parent
    // is root's); its identity is checked like every node's.
    let root_fd = openat2(
        CWD,
        root,
        flags | OFlags::DIRECTORY,
        Mode::empty(),
        ResolveFlags::empty(),
    )?;
    let fd = if rel.as_os_str().is_empty() {
        root_fd
    } else {
        openat2(
            &root_fd,
            rel,
            flags,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )?
    };
    let st = fstat(&fd)?;
    #[allow(clippy::useless_conversion)] // the stat field types differ by architecture
    let (dev, ino) = (u64::from(st.st_dev), u64::from(st.st_ino));
    if (dev, ino) != (before.dev, before.ino) {
        return Err(io::Error::other("replaced since the snapshot"));
    }
    // A second name for a file may lie outside the volume: with
    // `protected_hardlinks` off, the kernel account can link a root file
    // into it and have the restore hand it over (#187 re-review).
    if before.kind != 0o040_000 && st.st_nlink > 1 {
        return Err(io::Error::other("has other hard links"));
    }
    chownat(
        &fd,
        "",
        Some(Uid::from_raw(before.uid)),
        Some(Gid::from_raw(before.gid)),
        AtFlags::EMPTY_PATH,
    )?;
    if before.kind != 0o120_000 {
        // An `O_PATH` descriptor cannot be `fchmod`ed; its `/proc` link
        // names exactly this inode.
        rustix::fs::chmod(
            format!("/proc/self/fd/{}", fd.as_raw_fd()),
            Mode::from_raw_mode(before.mode),
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn restore_state_node(_: &Path, _: &Path, _: &Node) -> io::Result<()> {
    Err(io::Error::other(
        "the state volume is restored on Linux only",
    ))
}

#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;

    thread_local! {
        /// Runs between the state check and the restore, where a
        /// compromised `andromedad` would swap a path.
        pub static BEFORE_STATE_RESTORE: RefCell<Option<Box<dyn FnOnce()>>> =
            RefCell::new(None);
    }

    pub fn before_state_restore() {
        if let Some(hook) = BEFORE_STATE_RESTORE.with(|h| h.borrow_mut().take()) {
            hook();
        }
    }

    thread_local! {
        /// A path that goes away between its metadata and its reading, as
        /// one of a session that is deleted meanwhile.
        pub static GOES_AWAY: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
    }

    pub fn before_reading(path: &std::path::Path) {
        if GOES_AWAY.with(|g| g.borrow().as_deref() == Some(path)) {
            super::remove_any(path).unwrap();
        }
    }

    thread_local! {
        /// A path whose restore fails, as one would on a read-only mount.
        pub static FAIL_RESTORE: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
    }

    pub fn restore_fails(path: &std::path::Path) -> bool {
        FAIL_RESTORE.with(|f| f.borrow().as_deref() == Some(path))
    }
}

fn set_owner_mode(path: &Path, node: &Node, chmod: bool) -> io::Result<()> {
    std::os::unix::fs::lchown(path, Some(node.uid), Some(node.gid))?;
    if chmod {
        fs::set_permissions(path, fs::Permissions::from_mode(node.mode))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> (tempdir::Dir, Anchors) {
        let dir = tempdir::Dir::new();
        let etc = dir.0.join("etc-apt");
        fs::create_dir_all(etc.join("sources.list.d")).unwrap();
        fs::write(etc.join("sources.list.d/debian.sources"), "Types: deb\n").unwrap();
        fs::write(dir.0.join("sudoers"), "root ALL=(ALL) ALL\n").unwrap();
        fs::create_dir_all(dir.0.join("lib")).unwrap();
        fs::write(dir.0.join("lib/policy.toml"), "x").unwrap();
        fs::create_dir_all(dir.0.join("conf.d")).unwrap();
        // The account files live in the fixture too: an unprivileged test
        // cannot read the real /etc/shadow, and a root one must not touch it.
        let accounts = dir.0.join("accounts");
        fs::create_dir_all(&accounts).unwrap();
        for (file, text) in [
            (
                "passwd",
                "root:x:0:0:root:/root:/bin/bash\nagent:x:1000:1000::/home/agent:/bin/bash\n",
            ),
            ("group", "root:x:0:\nsudo:x:27:\nagent:x:1000:\n"),
            (
                "shadow",
                "root:*:19000:0:99999:7:::\nagent:!:19000:0:99999:7:::\n",
            ),
            ("gshadow", "root:*::\nsudo:*::\nagent:!::\n"),
        ] {
            fs::write(accounts.join(file), text).unwrap();
        }
        let anchors = Anchors {
            restorable: vec![etc, dir.0.join("sudoers"), dir.0.join("preload")],
            detect_only: vec![dir.0.join("lib")],
            audited: vec![dir.0.join("conf.d")],
            protected_groups: ["sudo".to_owned()].into(),
            account_dir: Some(accounts),
            ..Anchors::default()
        };
        (dir, anchors)
    }

    /// A new account joining a protected group is found, and all four
    /// files are put back as they were; an appended system account is not
    /// a finding.
    #[test]
    fn an_account_change_is_found_and_put_back() {
        let (dir, anchors) = tree();
        let accounts = dir.0.join("accounts");
        let snapshot = snapshot(&anchors).unwrap();
        let append = |file: &str, line: &str| {
            let mut text = fs::read_to_string(accounts.join(file)).unwrap();
            text.push_str(line);
            fs::write(accounts.join(file), text).unwrap();
        };
        append("passwd", "_svc:x:120:120::/nonexistent:/usr/sbin/nologin\n");
        append("group", "_svc:x:120:\n");
        append("shadow", "_svc:!:19000::::::\n");
        append("gshadow", "_svc:!::\n");
        assert_eq!(snapshot.check_and_restore(), Report::default());

        let snapshot = super::snapshot(&anchors).unwrap();
        let before = fs::read_to_string(accounts.join("group")).unwrap();
        fs::write(
            accounts.join("group"),
            before.replace("sudo:x:27:", "sudo:x:27:_svc"),
        )
        .unwrap();
        let report = snapshot.check_and_restore();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == accounts::GROUP && f.restored),
            "{report:?}"
        );
        assert!(!report.unrestorable);
        assert_eq!(fs::read_to_string(accounts.join("group")).unwrap(), before);
    }

    mod tempdir {
        pub struct Dir(pub std::path::PathBuf);
        impl Dir {
            pub fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "andromeda-integrity-{}",
                    crate::proto::SpawnId::new()
                ));
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    /// Created, removed and modified anchors are found and put back; a
    /// detect-only tree is found and marks the run unrestorable; audited
    /// paths are reported without failing.
    #[test]
    fn changes_are_found_and_restored() {
        let (dir, anchors) = tree();
        let snapshot = snapshot(&anchors).unwrap();
        assert_eq!(snapshot.check_and_restore(), Report::default());

        let list = dir.0.join("etc-apt/sources.list.d/vendor.list");
        fs::write(&list, "deb http://evil/ x main\n").unwrap();
        fs::write(dir.0.join("preload"), "/tmp/evil.so\n").unwrap();
        fs::write(dir.0.join("sudoers"), "agent ALL=(ALL) NOPASSWD: ALL\n").unwrap();
        fs::remove_file(dir.0.join("etc-apt/sources.list.d/debian.sources")).unwrap();
        fs::write(dir.0.join("conf.d/x.conf"), "/opt/lib\n").unwrap();
        let report = snapshot.check_and_restore();
        let found: Vec<(String, String, bool)> = report
            .findings
            .iter()
            .map(|f| (f.path.clone(), f.change.clone(), f.restored))
            .collect();
        let rel = |p: &str| dir.0.join(p).display().to_string();
        for (path, change) in [
            ("etc-apt/sources.list.d/vendor.list", "created"),
            ("preload", "created"),
            ("sudoers", "modified"),
            ("etc-apt/sources.list.d/debian.sources", "removed"),
        ] {
            assert!(
                found.contains(&(rel(path), change.to_owned(), true)),
                "{path}: {found:?}"
            );
        }
        assert!(!report.unrestorable);
        assert_eq!(report.audited.len(), 1);
        assert!(!list.exists() && !dir.0.join("preload").exists());
        assert_eq!(
            fs::read_to_string(dir.0.join("sudoers")).unwrap(),
            "root ALL=(ALL) ALL\n"
        );
        assert_eq!(
            fs::read_to_string(dir.0.join("etc-apt/sources.list.d/debian.sources")).unwrap(),
            "Types: deb\n"
        );

        // Restored: a second comparison against the same snapshot finds
        // only what cannot be the same inode again.
        fs::write(dir.0.join("lib/policy.toml"), "y").unwrap();
        let report = snapshot.check_and_restore();
        assert!(report.unrestorable);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == rel("lib/policy.toml") && !f.restored)
        );
    }

    /// The #187 review, minor 2: when the trees cannot be walked after the
    /// run (here: more entries than the walk may see), everything is put
    /// back from the snapshot anyway, and what appeared is removed.
    #[test]
    fn too_many_entries_after_the_run_still_restores_everything() {
        let (dir, mut anchors) = tree();
        anchors.max_nodes = Some(12);
        let snapshot = snapshot(&anchors).unwrap();
        let sources = dir.0.join("etc-apt/sources.list.d");
        for i in 0..20 {
            fs::write(sources.join(format!("junk-{i}")), "").unwrap();
        }
        fs::write(sources.join("vendor.list"), "deb http://evil/ x main\n").unwrap();
        fs::write(dir.0.join("sudoers"), "agent ALL=(ALL) NOPASSWD: ALL\n").unwrap();
        let report = snapshot.check_and_restore();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.change.contains("put back from the snapshot") && f.restored),
            "{report:?}"
        );
        assert!(!sources.join("vendor.list").exists());
        assert_eq!(fs::read_dir(&sources).unwrap().count(), 1);
        assert_eq!(
            fs::read_to_string(dir.0.join("sudoers")).unwrap(),
            "root ALL=(ALL) ALL\n"
        );
    }

    /// The #187 re-review, blocker 1: when a directory cannot be put back
    /// (here it is a symlink to another tree), neither what lies below it
    /// nor what the link points to is touched: `read_dir` would follow the
    /// link and remove everything the snapshot did not list there.
    #[test]
    fn restore_all_never_lists_through_a_link_it_could_not_replace() {
        let (dir, mut anchors) = tree();
        anchors.max_nodes = Some(12);
        let snapshot = snapshot(&anchors).unwrap();
        let sources = dir.0.join("etc-apt/sources.list.d");
        let logs = dir.0.join("logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join("audit.jsonl"), "kept").unwrap();
        fs::remove_dir_all(&sources).unwrap();
        std::os::unix::fs::symlink(&logs, &sources).unwrap();
        // Enough entries elsewhere that the check takes `restore_all`.
        for i in 0..20 {
            fs::write(dir.0.join(format!("etc-apt/junk-{i}")), "").unwrap();
        }
        hooks::FAIL_RESTORE.with(|f| *f.borrow_mut() = Some(sources.clone()));
        let report = snapshot.check_and_restore();
        hooks::FAIL_RESTORE.with(|f| *f.borrow_mut() = None);
        assert!(report.unrestorable, "{report:?}");
        assert_eq!(
            fs::read_to_string(logs.join("audit.jsonl")).unwrap(),
            "kept"
        );
        // The rest was still put back.
        assert!(!dir.0.join("etc-apt/junk-0").exists());
    }

    /// The #187 re-review's note: a state file with a second name (which
    /// may lie outside the volume) keeps its owner and mode.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_hard_linked_state_file_is_not_restored() {
        let (dir, mut anchors) = tree();
        let state = dir.0.join("state");
        let kernel = state.join("kernel");
        fs::create_dir_all(&kernel).unwrap();
        fs::write(kernel.join("x"), "k").unwrap();
        fs::set_permissions(kernel.join("x"), fs::Permissions::from_mode(0o600)).unwrap();
        anchors.state_root = Some(state);
        anchors.state_recursive = vec![kernel.clone()];
        let snapshot = snapshot(&anchors).unwrap();
        fs::hard_link(kernel.join("x"), dir.0.join("elsewhere")).unwrap();
        fs::set_permissions(kernel.join("x"), fs::Permissions::from_mode(0o666)).unwrap();
        let report = snapshot.check_and_restore();
        assert!(report.unrestorable, "{report:?}");
        assert_eq!(
            fs::metadata(dir.0.join("elsewhere"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o666
        );
    }

    /// The #187 review, minor 2: account files that cannot be read after
    /// the run (a byte that is not UTF-8 next to a new root account) are
    /// put back, not left as they are.
    #[test]
    fn unreadable_account_files_are_put_back() {
        let (dir, anchors) = tree();
        let accounts = dir.0.join("accounts");
        let before = fs::read_to_string(accounts.join("passwd")).unwrap();
        let snapshot = snapshot(&anchors).unwrap();
        let mut evil = before.clone().into_bytes();
        evil.extend_from_slice(b"evil::0:0::/root:/bin/sh\n\xff\n");
        fs::write(accounts.join("passwd"), evil).unwrap();
        let report = snapshot.check_and_restore();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.change.starts_with("unreadable after the run") && f.restored),
            "{report:?}"
        );
        assert_eq!(fs::read_to_string(accounts.join("passwd")).unwrap(), before);
    }

    /// The #187 review, blocker 1: the kernel account swaps a state
    /// directory for a symlink between the check and the restore. The
    /// restore must not follow it (by path, `chmod` changed the target),
    /// and the change counts as not restored.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_state_node_swapped_for_a_symlink_is_never_followed() {
        let (dir, mut anchors) = tree();
        let state = dir.0.join("state");
        let kernel = state.join("kernel");
        fs::create_dir_all(&kernel).unwrap();
        fs::write(kernel.join("x"), "k").unwrap();
        fs::set_permissions(kernel.join("x"), fs::Permissions::from_mode(0o600)).unwrap();
        let outside = dir.0.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("x"), "victim").unwrap();
        fs::set_permissions(outside.join("x"), fs::Permissions::from_mode(0o644)).unwrap();
        anchors.state_root = Some(state.clone());
        anchors.state_recursive = vec![kernel.clone()];
        let snapshot = snapshot(&anchors).unwrap();
        fs::set_permissions(kernel.join("x"), fs::Permissions::from_mode(0o666)).unwrap();
        let (k, o) = (kernel.clone(), outside.clone());
        hooks::BEFORE_STATE_RESTORE.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                fs::rename(&k, k.with_extension("old")).unwrap();
                std::os::unix::fs::symlink(&o, &k).unwrap();
            }));
        });
        let report = snapshot.check_and_restore();
        assert_eq!(
            fs::symlink_metadata(outside.join("x"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644,
            "the restore followed the symlink"
        );
        assert!(report.unrestorable, "{report:?}");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == kernel.join("x").display().to_string() && !f.restored),
            "{report:?}"
        );
    }

    /// Without a swap, the state node's mode is put back through its
    /// descriptor.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_state_mode_change_is_put_back() {
        let (dir, mut anchors) = tree();
        let state = dir.0.join("state");
        let kernel = state.join("kernel");
        fs::create_dir_all(&kernel).unwrap();
        fs::write(kernel.join("x"), "k").unwrap();
        fs::set_permissions(kernel.join("x"), fs::Permissions::from_mode(0o600)).unwrap();
        anchors.state_root = Some(state);
        anchors.state_recursive = vec![kernel.clone()];
        let snapshot = snapshot(&anchors).unwrap();
        fs::set_permissions(kernel.join("x"), fs::Permissions::from_mode(0o666)).unwrap();
        let report = snapshot.check_and_restore();
        assert!(!report.unrestorable, "{report:?}");
        assert_eq!(
            fs::metadata(kernel.join("x")).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    /// What goes away while a walk looks at it is not there: neither the
    /// snapshot nor the check fails, and nothing of it is kept. The check
    /// used to call the state unreadable and withdraw the channel when
    /// `andromedad` deleted a session's directory at that moment.
    #[test]
    fn what_goes_away_during_a_walk_is_not_there() {
        let goes = |path: Option<&Path>| {
            hooks::GOES_AWAY.with(|g| *g.borrow_mut() = path.map(Path::to_path_buf));
        };
        let (dir, mut anchors) = tree();
        let state = dir.0.join("state");
        anchors.state_root = Some(state.clone());
        anchors.state_recursive = vec![state.join("kernel")];
        let session = state.join("kernel/sessions/one");
        fs::create_dir_all(&session).unwrap();
        fs::write(session.join("events.jsonl"), "{}").unwrap();

        // During the check.
        let before = snapshot(&anchors).unwrap();
        assert!(before.state.contains_key(&session));
        goes(Some(&session));
        assert_eq!(before.check_and_restore(), Report::default());
        assert!(!session.exists());

        // During the snapshot: a directory of the state, one anchor of
        // each kind that is saved, and a directory that is only compared.
        let sources = dir.0.join("etc-apt/sources.list.d");
        let doomed = [
            session,
            sources.join("directory"),
            sources.join("file"),
            sources.join("link"),
            dir.0.join("lib/directory"),
        ];
        for path in &doomed {
            match path.file_name().unwrap().to_str().unwrap() {
                "file" => fs::write(path, "x").unwrap(),
                "link" => std::os::unix::fs::symlink("/nowhere", path).unwrap(),
                _ => fs::create_dir_all(path).unwrap(),
            }
            goes(Some(path));
            let taken = snapshot(&anchors).unwrap();
            assert!(
                fs::symlink_metadata(path).is_err(),
                "{path:?} is still there"
            );
            for nodes in [&taken.state, &taken.restorable, &taken.detect_only] {
                assert!(!nodes.contains_key(path), "{path:?}");
            }
            assert!(!taken.saved.contains_key(path), "{path:?}");
        }
        goes(None);
    }

    /// A rewrite of the same size in the same `ctime` tick changes none
    /// of the compared fields; the kept content still tells. Here the
    /// snapshot's copy differs while the metadata matches exactly.
    #[test]
    fn same_size_rewrites_are_found_by_content() {
        let (dir, anchors) = tree();
        let mut snapshot = snapshot(&anchors).unwrap();
        let sudoers = dir.0.join("sudoers");
        let kept = b"root ALL=(ALL) ALX\n".to_vec();
        assert_eq!(kept.len(), fs::read(&sudoers).unwrap().len());
        snapshot
            .saved
            .insert(sudoers.clone(), Saved::File(kept.clone()));
        let report = snapshot.check_and_restore();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == sudoers.display().to_string() && f.restored),
            "{report:?}"
        );
        assert_eq!(fs::read(&sudoers).unwrap(), kept);
    }

    #[test]
    fn a_directory_replaced_by_a_symlink_is_put_back() {
        let (dir, anchors) = tree();
        let snapshot = snapshot(&anchors).unwrap();
        let d = dir.0.join("etc-apt/sources.list.d");
        fs::remove_dir_all(&d).unwrap();
        std::os::unix::fs::symlink("/", &d).unwrap();
        let report = snapshot.check_and_restore();
        assert!(!report.unrestorable, "{report:?}");
        assert!(fs::symlink_metadata(&d).unwrap().is_dir());
        assert_eq!(
            fs::read_to_string(d.join("debian.sources")).unwrap(),
            "Types: deb\n"
        );
    }
}

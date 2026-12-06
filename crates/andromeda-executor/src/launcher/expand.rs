//! Landlock grant expansion (T06 §4.7). Landlock can only grant, so "read
//! `/` except `kernel/`" becomes grants on the siblings along the way.
//!
//! The walk never goes back to a path once it has a descriptor: a child is
//! listed through its parent's descriptor, opened relative to that
//! descriptor without following a symlink, and granted through the
//! descriptor it was opened as ([`FdWalker`]). Replacing a listed directory
//! with a symlink before it is opened therefore grants nothing instead of
//! granting the symlink's target. Paths are kept alongside the descriptors
//! only to compare them with the exclusions, which the caller resolves to
//! real paths first (the walk only ever produces real paths).

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};

/// What one listed name turned out to be when opened.
pub enum Child<N> {
    /// An object that is not a symlink, opened without following one.
    Node(N),
    /// A symlink. It carries no grant: Landlock judges the object a path
    /// resolves to, so access through the link lands on whatever grant
    /// covers its target.
    Symlink,
}

/// How [`expand`] reads a tree.
pub trait Walker {
    /// An opened object: a descriptor for the real filesystem.
    type Node;
    /// The names in directory `dir`, without `.` and `..`.
    ///
    /// # Errors
    /// The directory cannot be read.
    fn list(&mut self, dir: &Self::Node) -> io::Result<Vec<OsString>>;
    /// Open `name` relative to `dir`.
    ///
    /// # Errors
    /// The child cannot be opened.
    fn open(&mut self, dir: &Self::Node, name: &OsStr) -> io::Result<Child<Self::Node>>;
}

/// Expand `root` (opened as `node`) around `exclude`.
///
/// - `root` unrelated to every excluded path → grant `root`;
/// - `root` equal to or inside an excluded path → nothing;
/// - otherwise recurse into the children of `root`. Symlink children are
///   skipped. If the children cannot be listed, the whole subtree stays
///   ungranted and lands in `skipped`; so does a child that was listed but
///   cannot be opened (one that vanished since is simply gone).
pub fn expand<W: Walker>(
    walker: &mut W,
    root: &Path,
    node: W::Node,
    exclude: &[PathBuf],
    grants: &mut Vec<(PathBuf, W::Node)>,
    skipped: &mut Vec<PathBuf>,
) {
    if exclude.iter().any(|x| root.starts_with(x)) {
        return;
    }
    if !exclude.iter().any(|x| x.starts_with(root)) {
        grants.push((root.to_path_buf(), node));
        return;
    }
    let Ok(mut names) = walker.list(&node) else {
        skipped.push(root.to_path_buf());
        return;
    };
    names.sort();
    for name in names {
        let child = root.join(&name);
        if exclude.iter().any(|x| child.starts_with(x)) {
            continue;
        }
        match walker.open(&node, &name) {
            Ok(Child::Node(opened)) => expand(walker, &child, opened, exclude, grants, skipped),
            Ok(Child::Symlink) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => skipped.push(child),
        }
    }
}

/// The real-filesystem walker: every node is an `O_PATH` descriptor.
#[cfg(target_os = "linux")]
pub struct FdWalker;

#[cfg(target_os = "linux")]
impl Walker for FdWalker {
    type Node = rustix::fd::OwnedFd;

    fn list(&mut self, dir: &Self::Node) -> io::Result<Vec<OsString>> {
        use std::os::unix::ffi::OsStrExt;

        use rustix::fs::{Mode, OFlags};
        // `.` of the directory itself: an `O_PATH` descriptor cannot be
        // read, and no name is looked up again.
        let readable = rustix::fs::openat(
            dir,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::new(readable)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                names.push(OsStr::from_bytes(name).to_owned());
            }
        }
        Ok(names)
    }

    fn open(&mut self, dir: &Self::Node, name: &OsStr) -> io::Result<Child<Self::Node>> {
        use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
        // With `O_PATH | O_NOFOLLOW` a symlink opens as itself.
        let fd = rustix::fs::openat2(
            dir,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        )?;
        let stat = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
            Ok(Child::Symlink)
        } else {
            Ok(Child::Node(fd))
        }
    }
}

/// Open an absolute path as an `O_PATH` descriptor without following a
/// symlink in any component, the last one included (`ELOOP`).
///
/// # Errors
/// The path does not name an object reachable without symlinks.
#[cfg(target_os = "linux")]
pub fn open_no_symlinks(path: &Path) -> rustix::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags};
    rustix::fs::openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
}

/// Where `path` lives without symlinks: `canonicalize`, or for a path that
/// does not exist (yet), the real path of its deepest existing ancestor
/// with the remaining components appended. `None` when not even that can
/// be resolved (for example `EACCES` on a component).
#[must_use]
pub fn real_path(path: &Path) -> Option<PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(real) => Some(real),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            let parent = real_path(path.parent()?)?;
            Some(parent.join(path.file_name()?))
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    type Tree = BTreeMap<&'static str, Vec<(&'static str, bool)>>;

    fn tree() -> Tree {
        BTreeMap::from([
            (
                "/",
                vec![
                    ("etc", false),
                    ("var", false),
                    ("bin", true),
                    ("root", false),
                    ("tmp", false),
                ],
            ),
            (
                "/etc",
                vec![("andromeda", false), ("passwd", false), ("ssl", false)],
            ),
            ("/var", vec![("lib", false), ("log", false), ("run", true)]),
            ("/var/lib", vec![("andromeda", false), ("dpkg", false)]),
            (
                "/var/lib/andromeda",
                vec![
                    ("kernel", false),
                    ("generations", false),
                    ("harness.d", false),
                    ("workspace", true),
                    ("VERSION", false),
                ],
            ),
        ])
    }

    /// A walker over [`tree`] whose nodes are paths.
    struct Fake(Tree);

    impl Walker for Fake {
        type Node = PathBuf;

        fn list(&mut self, dir: &PathBuf) -> io::Result<Vec<OsString>> {
            if dir == Path::new("/root") {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            self.0
                .get(dir.to_str().unwrap())
                .map(|c| c.iter().map(|(n, _)| OsString::from(n)).collect())
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }

        fn open(&mut self, dir: &PathBuf, name: &OsStr) -> io::Result<Child<PathBuf>> {
            let symlink = self.0[dir.to_str().unwrap()]
                .iter()
                .any(|(n, s)| OsStr::new(n) == name && *s);
            Ok(if symlink {
                Child::Symlink
            } else {
                Child::Node(dir.join(name))
            })
        }
    }

    fn run(root: &str, exclude: &[&str]) -> (Vec<String>, Vec<String>) {
        let exclude: Vec<PathBuf> = exclude.iter().map(PathBuf::from).collect();
        let (mut grants, mut skipped) = (Vec::new(), Vec::new());
        expand(
            &mut Fake(tree()),
            Path::new(root),
            PathBuf::from(root),
            &exclude,
            &mut grants,
            &mut skipped,
        );
        for (path, node) in &grants {
            assert_eq!(path, node);
        }
        let grants = grants
            .into_iter()
            .map(|(p, _)| p.display().to_string())
            .collect();
        let skipped = skipped
            .into_iter()
            .map(|p| p.display().to_string())
            .collect();
        (grants, skipped)
    }

    #[test]
    fn excluded_paths_are_carved_out_through_their_siblings() {
        let (grants, skipped) = run(
            "/",
            &[
                "/etc/andromeda",
                "/var/lib/andromeda/kernel",
                "/var/lib/andromeda/generations",
            ],
        );
        assert_eq!(
            grants,
            [
                "/etc/passwd",
                "/etc/ssl",
                "/root",
                "/tmp",
                "/var/lib/andromeda/VERSION",
                "/var/lib/andromeda/harness.d",
                "/var/lib/dpkg",
                "/var/log"
            ]
        );
        // Symlinks (/bin, /var/run, the workspace alias) carry no grant.
        assert_eq!(skipped, Vec::<String>::new());
    }

    #[test]
    fn unlistable_directories_are_skipped_whole() {
        let (grants, skipped) = run("/", &["/root/secret"]);
        assert!(!grants.contains(&"/root".to_owned()));
        assert_eq!(skipped, ["/root"]);
    }

    #[test]
    fn unrelated_and_excluded_roots() {
        assert_eq!(run("/tmp", &["/etc/andromeda"]).0, ["/tmp"]);
        assert_eq!(
            run("/etc/andromeda/x", &["/etc/andromeda"]).0,
            Vec::<String>::new()
        );
        assert_eq!(
            run("/etc/andromeda", &["/etc/andromeda"]).0,
            Vec::<String>::new()
        );
    }

    #[test]
    fn grants_and_exclusions_never_overlap_and_cover_the_root() {
        // Property over every combination of excluded nodes of the tree.
        let nodes = [
            "/etc",
            "/etc/andromeda",
            "/var",
            "/var/lib",
            "/var/lib/andromeda",
            "/var/lib/andromeda/kernel",
            "/var/log",
            "/tmp",
        ];
        for mask in 0..(1_u32 << nodes.len()) {
            let exclude: Vec<&str> = nodes
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, n)| *n)
                .collect();
            let (grants, _) = run("/", &exclude);
            for g in &grants {
                for x in &exclude {
                    assert!(
                        !Path::new(g).starts_with(x) && !Path::new(x).starts_with(g),
                        "{g} vs {x}"
                    );
                }
            }
            // Every non-symlink leaf is granted or excluded.
            for leaf in [
                "/etc/passwd",
                "/etc/ssl",
                "/tmp",
                "/var/log",
                "/var/lib/dpkg",
                "/var/lib/andromeda/VERSION",
            ] {
                let covered = grants.iter().any(|g| Path::new(leaf).starts_with(g))
                    || exclude.iter().any(|x| Path::new(leaf).starts_with(x));
                assert!(covered, "{leaf} with {exclude:?}");
            }
        }
    }
}

/// The descriptor walk on a real directory tree. No root needed.
#[cfg(all(test, target_os = "linux"))]
mod fd_tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    use rustix::fd::OwnedFd;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("andromeda-expand-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        // The walk compares real paths.
        fs::canonicalize(base).unwrap()
    }

    fn inode(fd: &OwnedFd) -> (u64, u64) {
        let st = rustix::fs::fstat(fd).unwrap();
        (st.st_dev, st.st_ino)
    }

    fn inode_of(path: &Path) -> (u64, u64) {
        let meta = fs::metadata(path).unwrap();
        (meta.dev(), meta.ino())
    }

    /// The real walker with a hook that runs after a directory was listed
    /// and before any of its children is opened.
    struct Swapping<F: FnMut(&Path)> {
        inner: FdWalker,
        listed: Vec<PathBuf>,
        hook: F,
        at: PathBuf,
    }

    impl<F: FnMut(&Path)> Walker for Swapping<F> {
        type Node = OwnedFd;

        fn list(&mut self, dir: &OwnedFd) -> io::Result<Vec<OsString>> {
            let names = self.inner.list(dir)?;
            // Which directory this is: the nodes are descriptors, so ask
            // the kernel instead of trusting a path.
            let here = fs::read_link(format!(
                "/proc/self/fd/{}",
                std::os::fd::AsRawFd::as_raw_fd(dir)
            ))
            .unwrap();
            self.listed.push(here.clone());
            if here == self.at {
                (self.hook)(&here);
            }
            Ok(names)
        }

        fn open(&mut self, dir: &OwnedFd, name: &OsStr) -> io::Result<Child<OwnedFd>> {
            self.inner.open(dir, name)
        }
    }

    /// The race of the #138 review, made deterministic: `src` is a plain
    /// directory when the walk lists `base`, and a symlink to `data` (which
    /// holds the excluded `data/secret`) when the walk opens it. Opening by
    /// path again would follow the link and grant all of `data`.
    #[test]
    fn a_child_swapped_for_a_symlink_after_listing_is_not_granted() {
        let base = scratch("swap");
        fs::create_dir_all(base.join("data/secret")).unwrap();
        fs::create_dir_all(base.join("data/open")).unwrap();
        fs::create_dir_all(base.join("src")).unwrap();
        let data = inode_of(&base.join("data"));
        let secret = inode_of(&base.join("data/secret"));
        let exclude = vec![base.join("data/secret")];
        let mut walker = Swapping {
            inner: FdWalker,
            listed: Vec::new(),
            at: base.clone(),
            hook: |dir: &Path| {
                fs::rename(dir.join("src"), dir.join("src.old")).unwrap();
                std::os::unix::fs::symlink("data", dir.join("src")).unwrap();
            },
        };
        let root = open_no_symlinks(&base).unwrap();
        let (mut grants, mut skipped) = (Vec::new(), Vec::new());
        expand(
            &mut walker,
            &base,
            root,
            &exclude,
            &mut grants,
            &mut skipped,
        );
        assert_eq!(walker.listed, [base.clone(), base.join("data")]);
        let paths: Vec<&Path> = grants.iter().map(|(p, _)| p.as_path()).collect();
        assert_eq!(paths, [base.join("data/open").as_path()]);
        for (path, fd) in &grants {
            let granted = inode(fd);
            assert!(granted != data && granted != secret, "{path:?} grants data");
        }
        assert_eq!(skipped, Vec::<PathBuf>::new());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn symlink_children_are_never_granted() {
        let base = scratch("links");
        fs::create_dir_all(base.join("dir/secret")).unwrap();
        fs::write(base.join("file"), "f").unwrap();
        std::os::unix::fs::symlink("dir", base.join("to-dir")).unwrap();
        std::os::unix::fs::symlink("/", base.join("to-root")).unwrap();
        let exclude = vec![base.join("dir/secret")];
        let root = open_no_symlinks(&base).unwrap();
        let (mut grants, mut skipped) = (Vec::new(), Vec::new());
        expand(
            &mut FdWalker,
            &base,
            root,
            &exclude,
            &mut grants,
            &mut skipped,
        );
        let paths: Vec<PathBuf> = grants.iter().map(|(p, _)| p.clone()).collect();
        assert_eq!(paths, [base.join("file")]);
        assert_eq!(skipped, Vec::<PathBuf>::new());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn real_paths_resolve_aliases_and_missing_tails() {
        let base = scratch("real");
        fs::create_dir_all(base.join("real/sub")).unwrap();
        std::os::unix::fs::symlink("real", base.join("alias")).unwrap();
        assert_eq!(
            real_path(&base.join("alias/sub")),
            Some(base.join("real/sub"))
        );
        assert_eq!(
            real_path(&base.join("alias/not/yet")),
            Some(base.join("real/not/yet"))
        );
        assert!(open_no_symlinks(&base.join("alias/sub")).is_err());
        assert!(open_no_symlinks(&base.join("alias")).is_err());
        assert!(open_no_symlinks(&base.join("real/sub")).is_ok());
        let _ = fs::remove_dir_all(base);
    }
}

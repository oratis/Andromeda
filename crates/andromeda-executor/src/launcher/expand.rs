//! Landlock grant expansion (T06 §4.7). Landlock can only grant, so "read
//! `/` except `kernel/`" becomes grants on the siblings along the way.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// A directory entry: its name and whether it is a symlink.
pub type Entry = (OsString, bool);

/// Expand `root` around `exclude`.
///
/// - `root` unrelated to every excluded path → grant `root`;
/// - `root` equal to or inside an excluded path → nothing;
/// - otherwise recurse into the children of `root`. Symlink children are
///   skipped: Landlock judges the resolved object, so a symlink must not
///   carry a grant to its target. If the children cannot be listed, the
///   whole subtree stays ungranted and lands in `skipped`.
pub fn expand(
    root: &Path,
    exclude: &[PathBuf],
    list: &dyn Fn(&Path) -> io::Result<Vec<Entry>>,
    grants: &mut Vec<PathBuf>,
    skipped: &mut Vec<PathBuf>,
) {
    if exclude.iter().any(|x| root.starts_with(x)) {
        return;
    }
    if !exclude.iter().any(|x| x.starts_with(root)) {
        grants.push(root.to_path_buf());
        return;
    }
    match list(root) {
        Err(_) => skipped.push(root.to_path_buf()),
        Ok(mut children) => {
            children.sort();
            for (name, symlink) in children {
                if !symlink {
                    expand(&root.join(name), exclude, list, grants, skipped);
                }
            }
        }
    }
}

/// The real-filesystem lister.
///
/// # Errors
/// The directory cannot be read.
pub fn list_dir(path: &Path) -> io::Result<Vec<Entry>> {
    std::fs::read_dir(path)?
        .map(|entry| {
            let entry = entry?;
            Ok((entry.file_name(), entry.file_type()?.is_symlink()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn tree() -> BTreeMap<&'static str, Vec<(&'static str, bool)>> {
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

    fn run(root: &str, exclude: &[&str]) -> (Vec<String>, Vec<String>) {
        let tree = tree();
        let list = |p: &Path| -> io::Result<Vec<Entry>> {
            if p == Path::new("/root") {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            tree.get(p.to_str().unwrap())
                .map(|c| c.iter().map(|(n, s)| (OsString::from(n), *s)).collect())
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        };
        let exclude: Vec<PathBuf> = exclude.iter().map(PathBuf::from).collect();
        let (mut grants, mut skipped) = (Vec::new(), Vec::new());
        expand(Path::new(root), &exclude, &list, &mut grants, &mut skipped);
        let show = |v: Vec<PathBuf>| v.into_iter().map(|p| p.display().to_string()).collect();
        (show(grants), show(skipped))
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

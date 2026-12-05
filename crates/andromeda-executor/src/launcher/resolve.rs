//! Program lookup (T06 §4.12.5). The launcher resolves the program after
//! the sandbox is in place and as the target identity, so the result is the
//! file the target itself would see.

use std::path::{Path, PathBuf};

/// Outcome of resolving `program`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Use this absolute path.
    Found(PathBuf),
    /// No `PATH` entry contains an executable regular file of that name.
    NotFound,
}

/// Resolve `program` against `path_var`.
///
/// An absolute program is used as is; `execve` reports whether it exists.
/// Otherwise each `PATH` entry is tried left to right, skipping empty and
/// relative entries, and the first candidate for which `is_executable`
/// holds wins. The request validator has already rejected relative programs
/// that contain a separator.
pub fn resolve_program(
    program: &str,
    path_var: Option<&str>,
    is_executable: impl Fn(&Path) -> bool,
) -> Resolution {
    if program.starts_with('/') {
        return Resolution::Found(PathBuf::from(program));
    }
    for dir in path_var.unwrap_or("").split(':') {
        if !dir.starts_with('/') {
            // Empty entries mean the current directory to a shell; a
            // relative search path would make the result depend on `cwd`.
            continue;
        }
        let candidate = Path::new(dir).join(program);
        if is_executable(&candidate) {
            return Resolution::Found(candidate);
        }
    }
    Resolution::NotFound
}

/// The real-filesystem predicate: a regular file (after following symlinks)
/// with at least one execute bit.
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(path: &str) -> Resolution {
        Resolution::Found(PathBuf::from(path))
    }

    #[test]
    fn absolute_programs_are_used_verbatim() {
        assert_eq!(
            resolve_program("/bin/true", None, |_| false),
            found("/bin/true")
        );
    }

    #[test]
    fn first_executable_entry_wins_and_relative_entries_are_skipped() {
        let exists = |p: &Path| {
            matches!(
                p.to_str(),
                Some("/usr/bin/cargo" | "/opt/cargo" | "bin/cargo")
            )
        };
        assert_eq!(
            resolve_program("cargo", Some(":bin:/nope:/usr/bin:/opt"), exists),
            found("/usr/bin/cargo")
        );
        assert_eq!(
            resolve_program("cargo", Some("bin:."), exists),
            Resolution::NotFound
        );
        assert_eq!(resolve_program("cargo", None, exists), Resolution::NotFound);
        assert_eq!(
            resolve_program("cargo", Some(""), exists),
            Resolution::NotFound
        );
    }

    #[test]
    fn the_real_predicate_requires_an_execute_bit() {
        let dir = std::env::temp_dir().join(format!("andromeda-resolve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("tool");
        std::fs::write(&file, "#!/bin/sh\n").unwrap();
        assert!(!is_executable_file(&file));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(is_executable_file(&file));
            assert_eq!(
                resolve_program("tool", Some(dir.to_str().unwrap()), is_executable_file),
                Resolution::Found(file.clone())
            );
        }
        assert!(!is_executable_file(&dir));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

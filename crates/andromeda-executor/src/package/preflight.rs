//! Preflight (T06 §4.4.3, `install` phase 2): read `dpkg-deb --contents`
//! of every downloaded archive and refuse, before anything is installed,
//! a package that would create a directory the install plan cannot
//! create, or ship files into an integrity anchor or Andromeda's paths.

use std::path::{Path, PathBuf};

use crate::proto::PreflightFinding;

/// A new entry directly under `/var` or `/var/lib`: the install plan
/// grants their children, not the directories themselves.
pub const NEW_VAR_ENTRY: &str = "new_var_directory";
/// A file in an integrity anchor (`/etc/apt`, PAM, sudoers, …).
pub const INTEGRITY_ANCHOR: &str = "integrity_anchor";
/// A file in Andromeda's own install or state.
pub const ANDROMEDA_PATH: &str = "andromeda_path";

/// Directories whose direct new children preflight refuses.
const VAR_PARENTS: [&str; 2] = ["/var", "/var/lib"];

/// What preflight protects, resolved from the deployment's paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Protected {
    /// Integrity anchors, files or trees: nothing may be shipped into them.
    pub anchors: Vec<PathBuf>,
    /// Andromeda's trees (`lib_dir`, the state volume, the workspace).
    pub andromeda: Vec<PathBuf>,
    /// Directories whose `andromeda*` entries are Andromeda's binaries.
    pub bin_dirs: Vec<PathBuf>,
}

/// One entry of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    pub directory: bool,
}

/// Parse `dpkg-deb --contents` (`tar -tv` lines: mode, owner, size, date,
/// time, path, and ` -> target` or ` link to target` for links).
///
/// # Errors
/// A line that does not have that shape: preflight then fails closed.
pub fn parse(listing: &str) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        let mut rest = line;
        let mut fields = Vec::with_capacity(5);
        for _ in 0..5 {
            let trimmed = rest.trim_start();
            let end = trimmed
                .find(char::is_whitespace)
                .ok_or_else(|| format!("short line {line:?}"))?;
            fields.push(&trimmed[..end]);
            rest = &trimmed[end..];
        }
        let mode = fields[0];
        let kind = mode.chars().next().ok_or("empty mode")?;
        let mut name = rest.strip_prefix(' ').unwrap_or(rest);
        name = match kind {
            'l' => name.split_once(" -> ").map_or(name, |(n, _)| n),
            'h' => name.split_once(" link to ").map_or(name, |(n, _)| n),
            '-' | 'd' | 'c' | 'b' | 'p' | 's' => name,
            other => return Err(format!("unknown entry type {other:?} in {line:?}")),
        };
        let relative = name
            .strip_prefix("./")
            .ok_or_else(|| format!("path not under ./ in {line:?}"))?
            .trim_end_matches('/');
        if relative.split('/').any(|c| c == "..") {
            return Err(format!("parent component in {line:?}"));
        }
        if relative.is_empty() {
            continue;
        }
        entries.push(Entry {
            path: Path::new("/").join(relative),
            directory: kind == 'd',
        });
    }
    Ok(entries)
}

/// The findings for one archive's entries. `exists` says whether a path is
/// on the system now (a directory entry for an existing directory changes
/// nothing).
#[must_use]
pub fn check(
    archive: &str,
    entries: &[Entry],
    protected: &Protected,
    exists: &dyn Fn(&Path) -> bool,
) -> Vec<PreflightFinding> {
    let mut findings = Vec::new();
    let mut found = |path: &Path, rule: &str| {
        findings.push(PreflightFinding {
            archive: archive.to_owned(),
            path: path.display().to_string(),
            rule: rule.to_owned(),
        });
    };
    for entry in entries {
        let path = &entry.path;
        let existing_dir = entry.directory && exists(path);
        if path
            .parent()
            .is_some_and(|p| VAR_PARENTS.iter().any(|v| p == Path::new(v)))
            && !exists(path)
        {
            found(path, NEW_VAR_ENTRY);
            continue;
        }
        let in_tree = |roots: &[PathBuf]| roots.iter().any(|r| path.starts_with(r));
        let andromeda_binary = path.parent().is_some_and(|p| {
            protected.bin_dirs.iter().any(|b| p == b)
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("andromeda"))
        });
        if (in_tree(&protected.andromeda) || andromeda_binary) && !existing_dir {
            found(path, ANDROMEDA_PATH);
        } else if in_tree(&protected.anchors) && !existing_dir {
            found(path, INTEGRITY_ANCHOR);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const JQ: &str = "\
drwxr-xr-x root/root         0 2025-05-24 12:00 ./
drwxr-xr-x root/root         0 2025-05-24 12:00 ./usr/
drwxr-xr-x root/root         0 2025-05-24 12:00 ./usr/bin/
-rwxr-xr-x root/root     31352 2025-05-24 12:00 ./usr/bin/jq
drwxr-xr-x root/root         0 2025-05-24 12:00 ./usr/share/doc/jq/
lrwxrwxrwx root/root         0 2025-05-24 12:00 ./usr/share/doc/jq/README -> ../x y
hrwxr-xr-x root/root         0 2025-05-24 12:00 ./usr/bin/jq2 link to ./usr/bin/jq
";

    fn protected() -> Protected {
        Protected {
            anchors: [
                "/etc/apt",
                "/etc/pam.d",
                "/etc/sudoers",
                "/etc/sudoers.d",
                "/etc/x-config",
            ]
            .iter()
            .map(PathBuf::from)
            .collect(),
            andromeda: vec!["/usr/lib/x-andromeda".into(), "/var/lib/x-state".into()],
            bin_dirs: vec!["/usr/bin".into()],
        }
    }

    fn existing(path: &Path) -> bool {
        [
            "/usr",
            "/usr/bin",
            "/usr/share",
            "/usr/share/doc",
            "/etc",
            "/etc/apt",
            "/etc/pam.d",
            "/var",
            "/var/lib",
            "/var/lib/dpkg",
            "/var/cache",
            "/var/lib/x-state",
        ]
        .iter()
        .any(|e| path == Path::new(e))
    }

    #[test]
    fn listings_parse_with_links_and_spaces() {
        let entries = parse(JQ).unwrap();
        let shown: Vec<_> = entries
            .iter()
            .map(|e| e.path.display().to_string())
            .collect();
        assert_eq!(
            shown,
            [
                "/usr",
                "/usr/bin",
                "/usr/bin/jq",
                "/usr/share/doc/jq",
                "/usr/share/doc/jq/README",
                "/usr/bin/jq2"
            ]
        );
        assert!(entries[0].directory && !entries[2].directory);
        assert_eq!(
            check("jq.deb", &entries, &protected(), &existing),
            Vec::new()
        );
        for bad in [
            "drwxr-xr-x root/root 0 2025-05-24",
            "-rw-r--r-- root/root 0 2025-05-24 12:00 /etc/x",
            "-rw-r--r-- root/root 0 2025-05-24 12:00 ./etc/../x",
            "?rw-r--r-- root/root 0 2025-05-24 12:00 ./etc/x",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn each_rule_refuses_its_paths() {
        let listing = "\
drwxr-xr-x root/root 0 2025-05-24 12:00 ./var/lib/logrotate/
drwxr-xr-x root/root 0 2025-05-24 12:00 ./var/www/
drwxr-xr-x root/root 0 2025-05-24 12:00 ./var/lib/dpkg/
drwxr-xr-x root/root 0 2025-05-24 12:00 ./var/cache/x/
drwxr-xr-x root/root 0 2025-05-24 12:00 ./etc/apt/
-rw-r--r-- root/root 0 2025-05-24 12:00 ./etc/apt/sources.list.d/vendor.list
-rw-r--r-- root/root 0 2025-05-24 12:00 ./etc/pam.d/sudo
-r--r----- root/root 0 2025-05-24 12:00 ./etc/sudoers
drwxr-xr-x root/root 0 2025-05-24 12:00 ./etc/sudoers.d/
-rw-r--r-- root/root 0 2025-05-24 12:00 ./etc/x-config/andromedad.toml
-rw-r--r-- root/root 0 2025-05-24 12:00 ./usr/lib/x-andromeda/policy.toml
-rwxr-xr-x root/root 0 2025-05-24 12:00 ./usr/bin/andromedad
-rw-r--r-- root/root 0 2025-05-24 12:00 ./var/lib/x-state/kernel/secret
-rwxr-xr-x root/root 0 2025-05-24 12:00 ./usr/bin/andromeda-unrelated-but-refused
-rwxr-xr-x root/root 0 2025-05-24 12:00 ./usr/sbin/andromedad
";
        let findings = check("x.deb", &parse(listing).unwrap(), &protected(), &existing);
        let got: Vec<(&str, &str)> = findings
            .iter()
            .map(|f| (f.path.as_str(), f.rule.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("/var/lib/logrotate", NEW_VAR_ENTRY),
                ("/var/www", NEW_VAR_ENTRY),
                ("/etc/apt/sources.list.d/vendor.list", INTEGRITY_ANCHOR),
                ("/etc/pam.d/sudo", INTEGRITY_ANCHOR),
                ("/etc/sudoers", INTEGRITY_ANCHOR),
                ("/etc/sudoers.d", INTEGRITY_ANCHOR),
                ("/etc/x-config/andromedad.toml", INTEGRITY_ANCHOR),
                ("/usr/lib/x-andromeda/policy.toml", ANDROMEDA_PATH),
                ("/usr/bin/andromedad", ANDROMEDA_PATH),
                ("/var/lib/x-state/kernel/secret", ANDROMEDA_PATH),
                ("/usr/bin/andromeda-unrelated-but-refused", ANDROMEDA_PATH),
            ]
        );
        assert!(findings.iter().all(|f| f.archive == "x.deb"));
    }
}

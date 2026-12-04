//! Read a Linux cgroup v2 snapshot from the host without running inside the measured group.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

#[derive(Serialize)]
pub struct Snapshot {
    pub group_pss_bytes: BTreeMap<String, u64>,
    pub working_set_bytes: u64,
    pub peak_bytes: u64,
    pub usage_usec: u64,
    pub oom_kill: u64,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

fn number(text: &str) -> io::Result<u64> {
    text.trim()
        .parse()
        .map_err(|_| invalid(format!("invalid counter: {text:?}")))
}

fn field(text: &str, name: &str) -> io::Result<u64> {
    text.lines()
        .find_map(|line| {
            let mut words = line.split_ascii_whitespace();
            (words.next() == Some(name)).then(|| number(words.next().unwrap_or("")))
        })
        .unwrap_or_else(|| Err(invalid(format!("missing field: {name}"))))
}

fn read(path: &Path) -> io::Result<String> {
    fs::read_to_string(path)
        .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", path.display())))
}

fn pids(dir: &Path, result: &mut BTreeSet<u64>) -> io::Result<()> {
    for line in read(&dir.join("cgroup.procs"))?.lines() {
        result.insert(number(line)?);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            pids(&entry.path(), result)?;
        }
    }
    Ok(())
}

fn accounts(text: &str) -> io::Result<BTreeMap<u64, String>> {
    let mut groups = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split(':');
        let group = match fields.next() {
            Some("root") => "base",
            Some("andromeda") => "kernel",
            Some("lisa") => "harness",
            Some("agent") => "tool",
            _ => continue,
        };
        let uid = number(fields.nth(1).unwrap_or(""))?;
        if groups.insert(uid, group.to_owned()).is_some() {
            return Err(invalid(format!("duplicate UID {uid}")));
        }
    }
    Ok(groups)
}

fn snapshot(dir: &Path, procfs: &Path, groups: &BTreeMap<u64, String>) -> io::Result<Snapshot> {
    let mut members = BTreeSet::new();
    pids(dir, &mut members)?;
    let mut sums: BTreeMap<_, _> = groups.values().map(|name| (name.clone(), 0)).collect();
    for pid in members {
        let path = procfs.join(pid.to_string());
        let inspect = || -> io::Result<(u64, u64)> {
            let uid = field(&read(&path.join("status"))?, "Uid:")?;
            let pss = field(&read(&path.join("smaps_rollup"))?, "Pss:")?;
            Ok((uid, pss * 1024))
        };
        match inspect() {
            Ok((uid, pss)) => {
                let group = groups
                    .get(&uid)
                    .ok_or_else(|| invalid(format!("unmapped process UID {uid}")))?;
                *sums.entry(group.clone()).or_default() += pss;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => (),
            Err(err) => return Err(err),
        }
    }
    let current = number(&read(&dir.join("memory.current"))?)?;
    let inactive = field(&read(&dir.join("memory.stat"))?, "inactive_file")?;
    Ok(Snapshot {
        group_pss_bytes: sums,
        working_set_bytes: current.saturating_sub(inactive),
        peak_bytes: number(&read(&dir.join("memory.peak"))?)?,
        usage_usec: field(&read(&dir.join("cpu.stat"))?, "usage_usec")?,
        oom_kill: field(&read(&dir.join("memory.events"))?, "oom_kill")?,
    })
}

/// Read all processes in the cgroup and assign proportional memory to the container accounts.
///
/// # Errors
///
/// Returns an error if a required cgroup counter or process metric cannot be read,
/// or if a living process belongs to an unmapped UID.
pub fn sample(cgroup: &Path, procfs: &Path, passwd: &Path) -> io::Result<Snapshot> {
    let groups = accounts(&read(passwd)?)?;
    snapshot(cgroup, procfs, &groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_cgroup_and_process_exit() {
        let root = std::env::temp_dir().join(format!("andromeda-sample-{}", std::process::id()));
        let group = root.join("group");
        let procfs = root.join("proc");
        fs::create_dir_all(group.join("child")).unwrap();
        fs::create_dir_all(procfs.join("42")).unwrap();
        let fixtures = [
            ("group/cgroup.procs", "41\n"),
            ("group/child/cgroup.procs", "42\n"),
            ("group/memory.current", "60000\n"),
            ("group/memory.stat", "file 300\ninactive_file 12000\n"),
            ("group/memory.peak", "90000"),
            ("group/cpu.stat", "usage_usec 210"),
            ("group/memory.events", "oom_kill 3"),
            ("proc/42/status", "Uid:\t951 951 951 951\n"),
            ("proc/42/smaps_rollup", "Rss: 9 kB\nPss: 7 kB\n"),
        ];
        for (path, content) in fixtures {
            fs::write(root.join(path), content).unwrap();
        }
        let groups = accounts("root:x:0:0::/:/bin/sh\nlisa:x:951:951::/:/bin/sh").unwrap();
        let sample = snapshot(&group, &procfs, &groups).unwrap();
        assert_eq!(sample.group_pss_bytes["harness"], 7168);
        assert_eq!(sample.group_pss_bytes["base"], 0);
        assert_eq!(sample.working_set_bytes, 48000);
        assert_eq!(
            (sample.peak_bytes, sample.usage_usec, sample.oom_kill),
            (90000, 210, 3)
        );
        fs::remove_file(group.join("cpu.stat")).unwrap();
        assert!(snapshot(&group, &procfs, &groups).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

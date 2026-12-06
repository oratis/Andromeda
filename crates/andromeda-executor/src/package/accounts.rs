//! The account files are checked by meaning, not by hash (T06 §4.4.3):
//! packages legitimately append system users and groups, and nothing else
//! may change. Anything this module cannot read is a finding (fail closed).

use std::collections::{BTreeMap, BTreeSet};

/// The account files, in the order they are compared.
pub const PASSWD: &str = "/etc/passwd";
pub const GROUP: &str = "/etc/group";
pub const SHADOW: &str = "/etc/shadow";
pub const GSHADOW: &str = "/etc/gshadow";
/// Where the system ID range is configured.
pub const LOGIN_DEFS: &str = "/etc/login.defs";

/// Groups no new system user may join, whatever the deployment.
pub const PROTECTED_GROUPS: [&str; 14] = [
    "root",
    "sudo",
    "admin",
    "wheel",
    "adm",
    "shadow",
    "disk",
    "kmem",
    "docker",
    "staff",
    "lxd",
    "libvirt",
    "kvm",
    "systemd-journal",
];

/// The four files before or after a run. A missing file is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountFiles {
    pub passwd: Option<String>,
    pub group: Option<String>,
    pub shadow: Option<String>,
    pub gshadow: Option<String>,
}

/// One violation: the file and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub file: &'static str,
    pub change: String,
}

/// The system UID and GID ranges from `login.defs` (`SYS_UID_*`,
/// `SYS_GID_*`), 100..=999 when absent.
#[must_use]
pub fn system_ranges(login_defs: Option<&str>) -> ((u32, u32), (u32, u32)) {
    (
        system_range(login_defs),
        system_range_of(login_defs, "SYS_GID_MIN", "SYS_GID_MAX"),
    )
}

/// The system UID range from `login.defs`, 100..=999 when absent.
#[must_use]
pub fn system_range(login_defs: Option<&str>) -> (u32, u32) {
    system_range_of(login_defs, "SYS_UID_MIN", "SYS_UID_MAX")
}

fn system_range_of(login_defs: Option<&str>, min: &str, max: &str) -> (u32, u32) {
    let value = |key: &str, default: u32| {
        login_defs
            .and_then(|text| {
                text.lines().find_map(|line| {
                    let mut words = line.split_whitespace();
                    (words.next() == Some(key)).then(|| words.next()?.parse().ok())?
                })
            })
            .unwrap_or(default)
    };
    (value(min, 100), value(max, 999))
}

fn lines(text: &str) -> Vec<&str> {
    text.lines().collect()
}

fn fields(line: &str) -> Vec<&str> {
    line.split(':').collect()
}

fn members(field: &str) -> Vec<&str> {
    field.split(',').filter(|m| !m.is_empty()).collect()
}

/// A password field that allows no password login. An empty field is a
/// login without a password, not a locked one (#187 review).
fn locked(password: &str) -> bool {
    password.starts_with('!') || password == "*" || password == "x"
}

fn nologin(shell: &str) -> bool {
    shell.ends_with("/nologin") || shell.ends_with("/false")
}

/// The checker for one run.
pub struct Rules<'a> {
    /// Group names no new user may join, in addition to
    /// [`PROTECTED_GROUPS`] and every `andromeda*` group.
    pub protected: &'a BTreeSet<String>,
    /// System UIDs (`SYS_UID_MIN..=SYS_UID_MAX`).
    pub range: (u32, u32),
    /// System GIDs (`SYS_GID_MIN..=SYS_GID_MAX`).
    pub gid_range: (u32, u32),
}

impl Rules<'_> {
    fn protected_group(&self, name: &str) -> bool {
        PROTECTED_GROUPS.contains(&name)
            || name.starts_with("andromeda")
            || self.protected.contains(name)
    }

    /// Every violation between `before` and `after`.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one rule per file, in file order
    pub fn check(&self, before: &AccountFiles, after: &AccountFiles) -> Vec<Violation> {
        let mut out = Vec::new();
        let mut bad = |file: &'static str, change: String| out.push(Violation { file, change });
        let pairs = [
            (PASSWD, &before.passwd, &after.passwd),
            (GROUP, &before.group, &after.group),
            (SHADOW, &before.shadow, &after.shadow),
            (GSHADOW, &before.gshadow, &after.gshadow),
        ];
        for (file, b, a) in pairs {
            if b.is_some() != a.is_some() {
                bad(file, "created or removed".into());
            }
        }
        let (Some(pb), Some(pa)) = (&before.passwd, &after.passwd) else {
            return out;
        };
        let (Some(gb), Some(ga)) = (&before.group, &after.group) else {
            return out;
        };

        // passwd: the old lines unchanged and first; new lines are locked
        // system accounts with a unique name and UID, never UID 0.
        let (pb, pa) = (lines(pb), lines(pa));
        if pa.len() < pb.len() || pa[..pb.len()] != pb[..] {
            bad(PASSWD, "an existing account changed or was removed".into());
            return out;
        }
        let mut names: BTreeSet<&str> = BTreeSet::new();
        let mut uids: BTreeSet<&str> = BTreeSet::new();
        for line in &pb {
            let f = fields(line);
            names.insert(f[0]);
            if let Some(uid) = f.get(2) {
                uids.insert(uid);
            }
        }
        let mut new_users: BTreeSet<&str> = BTreeSet::new();
        let mut new_user_gids: Vec<(&str, u32)> = Vec::new();
        for line in &pa[pb.len()..] {
            let f = fields(line);
            if f.len() != 7 {
                bad(PASSWD, format!("malformed new line {line:?}"));
                continue;
            }
            let (name, uid, gid) = (f[0], f[2], f[3]);
            let uid_n = uid.parse::<u32>().ok();
            if !names.insert(name) || !uids.insert(uid) {
                bad(PASSWD, format!("duplicate account {name}"));
            }
            match uid_n {
                Some(0) | None => bad(PASSWD, format!("new account {name} has UID {uid}")),
                Some(n) if n < self.range.0 || n > self.range.1 => {
                    bad(
                        PASSWD,
                        format!("new account {name} is not a system account ({n})"),
                    );
                }
                Some(_) => {}
            }
            if !locked(f[1]) || !nologin(f[6]) {
                bad(PASSWD, format!("new account {name} can log in"));
            }
            match gid.parse::<u32>() {
                Ok(g) => new_user_gids.push((name, g)),
                Err(_) => bad(PASSWD, format!("new account {name} has GID {gid}")),
            }
            new_users.insert(name);
        }

        // group: old lines in place; an old line may only gain new users as
        // members, and only for an unprotected group; new groups are system
        // groups with a unique name and GID, never GID 0.
        self.check_groups(GROUP, &lines(gb), &lines(ga), &new_users, &mut bad);
        let all_groups: BTreeMap<&str, u32> = lines(ga)
            .iter()
            .map(|l| fields(l))
            .filter(|f| f.len() == 4)
            .filter_map(|f| Some((f[0], f[2].parse().ok()?)))
            .collect();
        for (name, gid) in new_user_gids {
            if gid == 0 {
                bad(PASSWD, format!("new account {name} has primary group 0"));
                continue;
            }
            let Some((group, _)) = all_groups.iter().find(|(_, g)| **g == gid) else {
                bad(
                    PASSWD,
                    format!("new account {name} has unknown primary group {gid}"),
                );
                continue;
            };
            if self.protected_group(group) {
                bad(
                    PASSWD,
                    format!("new account {name} joins protected group {group}"),
                );
            }
        }

        // shadow: old lines unchanged and first; new lines belong to new
        // accounts and are locked.
        if let (Some(sb), Some(sa)) = (&before.shadow, &after.shadow) {
            let (sb, sa) = (lines(sb), lines(sa));
            if sa.len() < sb.len() || sa[..sb.len()] != sb[..] {
                bad(SHADOW, "an existing entry changed or was removed".into());
            } else {
                for line in &sa[sb.len()..] {
                    let f = fields(line);
                    if f.len() < 2 || !new_users.contains(f[0]) || !locked(f[1]) || f[1] == "x" {
                        bad(SHADOW, format!("unexpected new entry for {:?}", f[0]));
                    }
                }
            }
        }
        if let (Some(sb), Some(sa)) = (&before.gshadow, &after.gshadow) {
            self.check_groups(GSHADOW, &lines(sb), &lines(sa), &new_users, &mut bad);
        }
        out
    }

    fn check_groups(
        &self,
        file: &'static str,
        before: &[&str],
        after: &[&str],
        new_users: &BTreeSet<&str>,
        bad: &mut impl FnMut(&'static str, String),
    ) {
        let gshadow = file == GSHADOW;
        if after.len() < before.len() {
            bad(file, "a group was removed".into());
            return;
        }
        let mut names: BTreeSet<&str> = BTreeSet::new();
        let mut gids: BTreeSet<&str> = BTreeSet::new();
        for (old, new) in before.iter().zip(after) {
            if old == new {
                let f = fields(old);
                names.insert(f[0]);
                if !gshadow && let Some(gid) = f.get(2) {
                    gids.insert(gid);
                }
                continue;
            }
            let (o, n) = (fields(old), fields(new));
            // group: name:x:gid:members; gshadow: name:password:admins:members.
            let member_field = 3;
            let same_head = o.len() == 4 && n.len() == 4 && o[..member_field] == n[..member_field];
            let (om, nm) = (
                members(o.get(member_field).unwrap_or(&"")),
                members(n.get(member_field).unwrap_or(&"")),
            );
            let only_new_users = nm.len() >= om.len()
                && nm[..om.len()] == om[..]
                && nm[om.len()..].iter().all(|m| new_users.contains(m));
            if !same_head || !only_new_users {
                bad(
                    file,
                    format!("existing group {:?} changed", o.first().unwrap_or(&"")),
                );
            } else if self.protected_group(o[0]) {
                bad(
                    file,
                    format!("a new account joined protected group {}", o[0]),
                );
            }
            names.insert(o[0]);
            // A changed line may have fewer fields: it was reported above,
            // and must not panic the check (#187 review).
            if !gshadow && let Some(gid) = o.get(2) {
                gids.insert(gid);
            }
        }
        for line in &after[before.len()..] {
            let f = fields(line);
            if f.len() != 4 {
                bad(file, format!("malformed new line {line:?}"));
                continue;
            }
            if !names.insert(f[0]) {
                bad(file, format!("duplicate group {}", f[0]));
            }
            if !members(f[3]).iter().all(|m| new_users.contains(m)) {
                bad(file, format!("new group {} has existing members", f[0]));
            }
            if gshadow {
                if !locked(f[1]) || f[1] == "x" {
                    bad(file, format!("new group {} has a password", f[0]));
                }
                continue;
            }
            match f[2].parse::<u32>() {
                Ok(0) | Err(_) => bad(file, format!("new group {} has GID {}", f[0], f[2])),
                Ok(g) if g < self.gid_range.0 || g > self.gid_range.1 => {
                    bad(
                        file,
                        format!("new group {} is not a system group ({g})", f[0]),
                    );
                }
                Ok(_) => {}
            }
            if !gids.insert(f[2]) {
                bad(file, format!("duplicate GID {}", f[2]));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD_0: &str =
        "root:x:0:0:root:/root:/bin/bash\nagent:x:1000:1000::/home/agent:/bin/bash\n";
    const GROUP_0: &str = "root:x:0:\nsudo:x:27:\nusers:x:100:\nagent:x:1000:\n";
    const SHADOW_0: &str = "root:*:19000:0:99999:7:::\nagent:!:19000:0:99999:7:::\n";
    const GSHADOW_0: &str = "root:*::\nsudo:*::\nusers:*::\nagent:!::\n";

    fn files(extra: [&str; 4]) -> AccountFiles {
        AccountFiles {
            passwd: Some(format!("{PASSWD_0}{}", extra[0])),
            group: Some(format!("{GROUP_0}{}", extra[1])),
            shadow: Some(format!("{SHADOW_0}{}", extra[2])),
            gshadow: Some(format!("{GSHADOW_0}{}", extra[3])),
        }
    }

    fn check(after: &AccountFiles) -> Vec<String> {
        let protected = BTreeSet::from(["agent".to_owned()]);
        let rules = Rules {
            protected: &protected,
            range: (100, 999),
            gid_range: (100, 499),
        };
        rules
            .check(&files(["", "", "", ""]), after)
            .into_iter()
            .map(|v| format!("{}: {}", v.file, v.change))
            .collect()
    }

    #[test]
    fn appended_system_accounts_and_groups_pass() {
        let after = files([
            "foo:x:120:120::/nonexistent:/usr/sbin/nologin\n",
            "foo:x:120:\n",
            "foo:!:19000::::::\n",
            "foo:!::\n",
        ]);
        assert_eq!(check(&after), Vec::<String>::new());
        assert_eq!(check(&files(["", "", "", ""])), Vec::<String>::new());
        // Joining an unprotected existing group as a new user is fine.
        let mut joined = after.clone();
        joined.group = Some(GROUP_0.replace("users:x:100:", "users:x:100:foo") + "foo:x:120:\n");
        joined.gshadow = Some(GSHADOW_0.replace("users:*::", "users:*::foo") + "foo:!::\n");
        assert_eq!(check(&joined), Vec::<String>::new());
    }

    #[test]
    fn everything_else_fails() {
        let cases: [(&str, [&str; 4]); 9] = [
            ("UID 0", ["evil:x:0:0::/:/bin/sh\n", "", "", ""]),
            (
                "can log in",
                ["foo:x:120:100::/:/bin/bash\n", "", "foo:!:1::::::\n", ""],
            ),
            (
                "not a system account",
                ["foo:x:5000:100::/:/bin/false\n", "", "", ""],
            ),
            ("duplicate", ["agent:x:121:100::/:/bin/false\n", "", "", ""]),
            (
                "primary group 0",
                ["foo:x:120:0::/:/bin/false\n", "", "", ""],
            ),
            (
                "protected group sudo",
                ["foo:x:120:27::/:/bin/false\n", "", "", ""],
            ),
            ("GID 0", ["", "evil:x:0:\n", "", ""]),
            ("has a password", ["", "", "", "foo:$6$x::\n"]),
            (
                "unexpected new entry",
                ["", "", "root2:$6$abc:1::::::\n", ""],
            ),
        ];
        for (needle, extra) in cases {
            let found = check(&files(extra));
            assert!(
                found.iter().any(|f| f.contains(needle)),
                "{needle}: {found:?}"
            );
        }
        // Changing an existing line, or an existing user's groups.
        let mut changed = files(["", "", "", ""]);
        changed.passwd = Some(PASSWD_0.replace("/bin/bash\nagent", "/bin/sh\nagent"));
        assert_ne!(check(&changed), Vec::<String>::new());
        let mut joined = files(["", "", "", ""]);
        joined.group = Some(GROUP_0.replace("sudo:x:27:", "sudo:x:27:agent"));
        assert!(check(&joined).iter().any(|f| f.contains("changed")));
        // A new user joining a protected group through the member list.
        let mut sudo = files(["foo:x:120:100::/:/bin/false\n", "", "", ""]);
        sudo.group = Some(GROUP_0.replace("sudo:x:27:", "sudo:x:27:foo"));
        assert!(
            check(&sudo)
                .iter()
                .any(|f| f.contains("protected group sudo"))
        );
        // A deployment's own account counts as protected.
        let mut agent = files(["foo:x:120:1000::/:/bin/false\n", "", "", ""]);
        agent.group = Some(GROUP_0.to_owned());
        assert!(
            check(&agent)
                .iter()
                .any(|f| f.contains("protected group agent"))
        );
        // A removed file.
        let mut gone = files(["", "", "", ""]);
        gone.shadow = None;
        assert!(check(&gone).iter().any(|f| f.contains("removed")));
    }

    /// The #187 review, minors 3 and 4: a shortened existing group line is
    /// a violation, not a panic; an empty password is a login without one;
    /// new groups use the GID range, not the UID range.
    #[test]
    fn short_lines_empty_passwords_and_gid_ranges() {
        let protected = BTreeSet::new();
        let rules = Rules {
            protected: &protected,
            range: (100, 999),
            gid_range: (100, 999),
        };
        let before = files(["", "broken:x\n", "", ""]);
        let after = files(["", "broken:x:5\n", "", ""]);
        assert_ne!(rules.check(&before, &after), []);
        let empty = files([
            "_svc:x:120:120::/nonexistent:/usr/sbin/nologin\n",
            "_svc:x:120:\n",
            "_svc::19000::::::\n",
            "_svc:!::\n",
        ]);
        assert!(
            check(&empty)
                .iter()
                .any(|v| v.contains("/etc/shadow: unexpected new entry")),
            "{:?}",
            check(&empty)
        );
        let high_gid = files([
            "_svc:x:120:600::/nonexistent:/usr/sbin/nologin\n",
            "_svc:x:600:\n",
            "_svc:!:19000::::::\n",
            "_svc:!::\n",
        ]);
        assert!(
            check(&high_gid)
                .iter()
                .any(|v| v.contains("not a system group")),
            "{:?}",
            check(&high_gid)
        );
        assert_eq!(
            system_ranges(Some(
                "SYS_UID_MIN 100\nSYS_UID_MAX 999\nSYS_GID_MIN 100\nSYS_GID_MAX 499\n"
            )),
            ((100, 999), (100, 499))
        );
    }

    #[test]
    fn the_system_range_comes_from_login_defs() {
        assert_eq!(system_range(None), (100, 999));
        assert_eq!(
            system_range(Some("# c\nSYS_UID_MIN  101\nSYS_UID_MAX\t499\n")),
            (101, 499)
        );
    }
}

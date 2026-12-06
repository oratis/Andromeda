//! Account resolution for the helper (T06 §4.4.1 step 2).
//!
//! The helper reads `/etc/passwd` and `/etc/group` directly instead of going
//! through NSS: it runs as root before any untrusted input arrives, and a
//! name service could otherwise inject identities. Requests name only the
//! role (`tool` or `harness`); the numeric identity always comes from here.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::proto::{Account, AccountsReport, KernelAccountInfo, SpawnAccountInfo};

/// Groups that would hand a spawned account root-equivalent power.
pub const FORBIDDEN_GROUPS: &[&str] = &[
    "sudo", "wheel", "adm", "docker", "disk", "shadow", "kmem", "lxd", "kvm",
];

/// One `/etc/passwd` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

/// One `/etc/group` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// A resolved account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAccount {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups, sorted, without the primary group.
    pub groups: Vec<u32>,
}

/// The three accounts the helper knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accounts {
    pub kernel: ResolvedAccount,
    pub harness: ResolvedAccount,
    pub tool: ResolvedAccount,
    /// The group of a spawn's terminal (T06-18): `tty`'s GID when the
    /// group exists and neither spawnable account is in it, so the slave
    /// can be `0620` (writable by the group, as `login` leaves it) without
    /// another identity being able to write to it. `None` otherwise: the
    /// slave is then `0600` in the target's primary group.
    pub terminal_group: Option<u32>,
}

/// The conventional group of terminals.
pub const TERMINAL_GROUP: &str = "tty";

/// Account names from the deployment configuration (`[accounts]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountNames {
    pub kernel: String,
    pub harness: String,
    pub tool: String,
    pub operators_group: String,
}

/// Why the account database cannot be used. The helper refuses to start.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AccountError {
    #[error("{file} line {line}: malformed entry")]
    Malformed { file: &'static str, line: usize },
    #[error("account {0:?} does not exist in /etc/passwd")]
    Missing(String),
    #[error("accounts {0:?} and {1:?} share UID {2}")]
    SharedUid(String, String, u32),
    #[error("account {0:?} has UID 0")]
    Root(String),
    #[error("account {account:?} is in group {group:?} ({gid}), which would grant it privileges")]
    PrivilegedGroup {
        account: String,
        group: String,
        gid: u32,
    },
}

fn fields<'a>(
    line: &'a str,
    n: usize,
    file: &'static str,
    number: usize,
) -> Result<Vec<&'a str>, AccountError> {
    let parts: Vec<&str> = line.split(':').collect();
    if parts.len() < n {
        return Err(AccountError::Malformed { file, line: number });
    }
    Ok(parts)
}

fn records(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim_end()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

/// Parse `/etc/passwd` text.
///
/// # Errors
/// Returns the first line that does not have numeric UID and GID fields.
pub fn parse_passwd(text: &str) -> Result<Vec<PasswdEntry>, AccountError> {
    records(text)
        .map(|(number, line)| {
            let parts = fields(line, 7, "/etc/passwd", number)?;
            let malformed = || AccountError::Malformed {
                file: "/etc/passwd",
                line: number,
            };
            Ok(PasswdEntry {
                name: parts[0].to_owned(),
                uid: parts[2].parse().map_err(|_| malformed())?,
                gid: parts[3].parse().map_err(|_| malformed())?,
            })
        })
        .collect()
}

/// Parse `/etc/group` text.
///
/// # Errors
/// Returns the first line without a numeric GID.
pub fn parse_group(text: &str) -> Result<Vec<GroupEntry>, AccountError> {
    records(text)
        .map(|(number, line)| {
            let parts = fields(line, 4, "/etc/group", number)?;
            Ok(GroupEntry {
                name: parts[0].to_owned(),
                gid: parts[2].parse().map_err(|_| AccountError::Malformed {
                    file: "/etc/group",
                    line: number,
                })?,
                members: parts[3]
                    .split(',')
                    .filter(|m| !m.is_empty())
                    .map(str::to_owned)
                    .collect(),
            })
        })
        .collect()
}

fn resolve_one(
    name: &str,
    passwd: &[PasswdEntry],
    groups: &[GroupEntry],
) -> Result<ResolvedAccount, AccountError> {
    let entry = passwd
        .iter()
        .find(|e| e.name == name)
        .ok_or_else(|| AccountError::Missing(name.to_owned()))?;
    let mut supplementary: Vec<u32> = groups
        .iter()
        .filter(|g| g.members.iter().any(|m| m == name) && g.gid != entry.gid)
        .map(|g| g.gid)
        .collect();
    supplementary.sort_unstable();
    supplementary.dedup();
    Ok(ResolvedAccount {
        name: name.to_owned(),
        uid: entry.uid,
        gid: entry.gid,
        groups: supplementary,
    })
}

/// Resolve and validate the three accounts (T06 §4.4.1 step 2): the UIDs
/// are pairwise different and non-zero, and neither spawnable account is in
/// GID 0, the operators group, the kernel account's primary group or any
/// group in [`FORBIDDEN_GROUPS`].
///
/// # Errors
/// Names the account and the offending group or UID.
pub fn resolve(
    names: &AccountNames,
    passwd_text: &str,
    group_text: &str,
) -> Result<Accounts, AccountError> {
    let passwd = parse_passwd(passwd_text)?;
    let groups = parse_group(group_text)?;
    let kernel = resolve_one(&names.kernel, &passwd, &groups)?;
    let harness = resolve_one(&names.harness, &passwd, &groups)?;
    let tool = resolve_one(&names.tool, &passwd, &groups)?;
    for account in [&kernel, &harness, &tool] {
        if account.uid == 0 {
            return Err(AccountError::Root(account.name.clone()));
        }
    }
    for (a, b) in [(&kernel, &harness), (&kernel, &tool), (&harness, &tool)] {
        if a.uid == b.uid {
            return Err(AccountError::SharedUid(
                a.name.clone(),
                b.name.clone(),
                a.uid,
            ));
        }
    }
    let group_name: BTreeMap<u32, &str> = groups.iter().map(|g| (g.gid, g.name.as_str())).collect();
    // A GID is forbidden if ANY group line with that GID has a forbidden
    // name: `docker:x:998:` followed by `svc:x:998:agent` must not let
    // `agent` hold docker's GID under another name.
    let forbidden_gids: std::collections::BTreeSet<u32> = groups
        .iter()
        .filter(|g| g.name == names.operators_group || FORBIDDEN_GROUPS.contains(&g.name.as_str()))
        .map(|g| g.gid)
        .collect();
    let forbidden = |gid: u32| gid == 0 || gid == kernel.gid || forbidden_gids.contains(&gid);
    for account in [&harness, &tool] {
        if let Some(gid) = std::iter::once(account.gid)
            .chain(account.groups.iter().copied())
            .find(|gid| forbidden(*gid))
        {
            return Err(AccountError::PrivilegedGroup {
                account: account.name.clone(),
                group: group_name.get(&gid).copied().unwrap_or("?").to_owned(),
                gid,
            });
        }
    }
    // Every GID named `tty`, as for the forbidden groups: one of them
    // held by a spawnable account under another name still counts.
    let tty_gids: Vec<u32> = groups
        .iter()
        .filter(|g| g.name == TERMINAL_GROUP)
        .map(|g| g.gid)
        .collect();
    let in_tty = [&harness, &tool].iter().any(|account| {
        std::iter::once(account.gid)
            .chain(account.groups.iter().copied())
            .any(|gid| tty_gids.contains(&gid))
    });
    let terminal_group = match tty_gids.as_slice() {
        [gid] if !in_tty && *gid != 0 => Some(*gid),
        _ => None,
    };
    Ok(Accounts {
        kernel,
        harness,
        tool,
        terminal_group,
    })
}

impl Accounts {
    /// The account a request's role resolves to.
    #[must_use]
    pub const fn spawnable(&self, account: Account) -> &ResolvedAccount {
        match account {
            Account::Tool => &self.tool,
            Account::Harness => &self.harness,
        }
    }

    /// The `accounts` part of the capability report.
    #[must_use]
    pub fn report(&self) -> AccountsReport {
        let spawn = |a: &ResolvedAccount| SpawnAccountInfo {
            name: a.name.clone(),
            uid: a.uid,
            gid: a.gid,
            groups: a.groups.clone(),
        };
        AccountsReport {
            kernel: KernelAccountInfo {
                name: self.kernel.name.clone(),
                uid: self.kernel.uid,
            },
            harness: spawn(&self.harness),
            tool: spawn(&self.tool),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash
# comment
andromeda:x:950:950::/nonexistent:/usr/sbin/nologin
lisa:x:951:951::/var/lib/andromeda/lisa/.home:/usr/sbin/nologin
agent:x:1000:1000::/workspace/.home:/bin/bash
";
    const GROUP: &str = "root:x:0:
sudo:x:27:
andromeda:x:950:
lisa:x:951:andromeda
andromeda-operators:x:952:
andromeda-ws:x:953:andromeda,lisa,agent
agent:x:1000:
";

    fn names() -> AccountNames {
        AccountNames {
            kernel: "andromeda".into(),
            harness: "lisa".into(),
            tool: "agent".into(),
            operators_group: "andromeda-operators".into(),
        }
    }

    #[test]
    fn the_image_accounts_resolve() {
        let accounts = resolve(&names(), PASSWD, GROUP).unwrap();
        assert_eq!(accounts.kernel.groups, [951, 953]);
        assert_eq!(
            accounts.spawnable(Account::Tool),
            &ResolvedAccount {
                name: "agent".into(),
                uid: 1000,
                gid: 1000,
                groups: vec![953],
            }
        );
        assert_eq!(accounts.report().harness.groups, [953]);
        assert_eq!(accounts.terminal_group, None);
    }

    /// T06-18: a terminal is group-writable for `tty` only while neither
    /// spawnable account is in that group, under any spelling of its GID.
    #[test]
    fn the_terminal_group_excludes_the_spawnable_accounts() {
        let with_tty = format!("{GROUP}tty:x:5:\n");
        let accounts = resolve(&names(), PASSWD, &with_tty).unwrap();
        assert_eq!(accounts.terminal_group, Some(5));
        // The kernel account may be in it: it never runs a spawn.
        let kernel = format!("{GROUP}tty:x:5:andromeda\n");
        assert_eq!(
            resolve(&names(), PASSWD, &kernel).unwrap().terminal_group,
            Some(5)
        );
        for group in [
            format!("{GROUP}tty:x:5:agent\n"),
            format!("{GROUP}tty:x:5:lisa\n"),
            format!("{GROUP}tty:x:5:\nterm:x:5:agent\n"),
            format!("{GROUP}term:x:5:lisa\ntty:x:5:\n"),
        ] {
            assert_eq!(
                resolve(&names(), PASSWD, &group).unwrap().terminal_group,
                None,
                "{group}"
            );
        }
        let primary = PASSWD.replace("agent:x:1000:1000", "agent:x:1000:5");
        assert_eq!(
            resolve(&names(), &primary, &with_tty)
                .unwrap()
                .terminal_group,
            None
        );
        // Two lines named tty: which one devpts uses is not ours to guess.
        let twice = format!("{GROUP}tty:x:5:\ntty:x:6:\n");
        assert_eq!(
            resolve(&names(), PASSWD, &twice).unwrap().terminal_group,
            None
        );
    }

    #[test]
    fn privileged_or_ambiguous_accounts_are_refused() {
        let with_group = |group: &str, member: &str| {
            GROUP
                .lines()
                .map(|l| match l.strip_prefix(&format!("{group}:")) {
                    Some(_) if l.ends_with(':') => format!("{l}{member}"),
                    Some(_) => format!("{l},{member}"),
                    None => l.to_owned(),
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        for (group, member) in [
            ("sudo", "agent"),
            ("root", "lisa"),
            ("andromeda-operators", "agent"),
            ("andromeda", "lisa"),
        ] {
            let err = resolve(&names(), PASSWD, &with_group(group, member)).unwrap_err();
            assert!(
                matches!(err, AccountError::PrivilegedGroup { .. }),
                "{group}: {err}"
            );
        }
        let shared = PASSWD.replace("agent:x:1000", "agent:x:951");
        assert!(matches!(
            resolve(&names(), &shared, GROUP),
            Err(AccountError::SharedUid(..))
        ));
        let root = PASSWD.replace("agent:x:1000", "agent:x:0");
        assert!(matches!(
            resolve(&names(), &root, GROUP),
            Err(AccountError::Root(_))
        ));
        let gone = PASSWD.replace("lisa:", "lisb:");
        assert_eq!(
            resolve(&names(), &gone, GROUP),
            Err(AccountError::Missing("lisa".into()))
        );
        // A second group line reusing docker's GID under another name does
        // not launder the GID.
        let aliased = format!("{GROUP}docker:x:998:\nsvc:x:998:agent\n");
        assert!(matches!(
            resolve(&names(), PASSWD, &aliased),
            Err(AccountError::PrivilegedGroup { gid: 998, .. })
        ));
        let aliased = format!("{GROUP}svc:x:998:agent\ndocker:x:998:\n");
        assert!(matches!(
            resolve(&names(), PASSWD, &aliased),
            Err(AccountError::PrivilegedGroup { gid: 998, .. })
        ));
        let primary_root = PASSWD.replace("agent:x:1000:1000", "agent:x:1000:0");
        assert!(matches!(
            resolve(&names(), &primary_root, GROUP),
            Err(AccountError::PrivilegedGroup { gid: 0, .. })
        ));
        assert!(matches!(
            resolve(&names(), "agent:x:a:1:::\n", GROUP),
            Err(AccountError::Malformed { line: 1, .. })
        ));
    }
}

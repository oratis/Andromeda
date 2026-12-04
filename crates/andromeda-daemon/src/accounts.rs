//! Account resolution (startup step 2) and operator group membership (T04 §4.4).
//!
//! Names come from the deployment configuration and are resolved at start;
//! numeric IDs are never compiled in (00 §2.2). The images use files-only
//! account databases, so the resolver reads `passwd` and `group` directly
//! instead of going through NSS (which would need `unsafe` FFI).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::Accounts;
use crate::startup::{StartupFailure, Step};

/// How long a group-membership answer is reused (T04 §4.4, §9 question 1).
pub const MEMBERSHIP_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// Read access to the account database. Each call reflects the current contents.
pub trait AccountDb: Send + Sync {
    /// # Errors
    /// The database cannot be read.
    fn users(&self) -> std::io::Result<Vec<User>>;
    /// # Errors
    /// The database cannot be read.
    fn groups(&self) -> std::io::Result<Vec<Group>>;

    /// First entry with this name, as the C library resolves duplicates.
    ///
    /// # Errors
    /// The database cannot be read.
    fn user(&self, name: &str) -> std::io::Result<Option<User>> {
        Ok(self.users()?.into_iter().find(|u| u.name == name))
    }

    /// # Errors
    /// The database cannot be read.
    fn user_by_uid(&self, uid: u32) -> std::io::Result<Option<User>> {
        Ok(self.users()?.into_iter().find(|u| u.uid == uid))
    }

    /// # Errors
    /// The database cannot be read.
    fn group(&self, name: &str) -> std::io::Result<Option<Group>> {
        Ok(self.groups()?.into_iter().find(|g| g.name == name))
    }
}

/// `passwd(5)` and `group(5)` files.
#[derive(Debug, Clone)]
pub struct FileAccountDb {
    pub passwd: PathBuf,
    pub group: PathBuf,
}

impl FileAccountDb {
    /// The system databases.
    #[must_use]
    pub fn system() -> Self {
        Self {
            passwd: PathBuf::from("/etc/passwd"),
            group: PathBuf::from("/etc/group"),
        }
    }
}

fn records(path: &Path) -> std::io::Result<Vec<Vec<String>>> {
    let text = std::fs::read_to_string(path)?;
    Ok(text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(['+', '-']))
        .map(|l| l.split(':').map(str::to_owned).collect())
        .collect())
}

impl AccountDb for FileAccountDb {
    fn users(&self) -> std::io::Result<Vec<User>> {
        Ok(records(&self.passwd)?
            .into_iter()
            .filter_map(|f| {
                (f.len() == 7 && !f[0].is_empty()).then_some(())?;
                Some(User {
                    name: f[0].clone(),
                    uid: f[2].parse().ok()?,
                    gid: f[3].parse().ok()?,
                })
            })
            .collect())
    }

    fn groups(&self) -> std::io::Result<Vec<Group>> {
        Ok(records(&self.group)?
            .into_iter()
            .filter_map(|f| {
                (f.len() == 4 && !f[0].is_empty()).then_some(())?;
                Some(Group {
                    name: f[0].clone(),
                    gid: f[2].parse().ok()?,
                    members: f[3]
                        .split(',')
                        .filter(|m| !m.is_empty())
                        .map(str::to_owned)
                        .collect(),
                })
            })
            .collect())
    }
}

/// Answers "does this UID belong to the operators group", cached for [`MEMBERSHIP_TTL`].
pub struct OperatorGroup {
    gid: u32,
    db: Box<dyn AccountDb>,
    cache: Mutex<HashMap<u32, (Instant, bool)>>,
}

impl std::fmt::Debug for OperatorGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorGroup")
            .field("gid", &self.gid)
            .finish_non_exhaustive()
    }
}

impl OperatorGroup {
    #[must_use]
    pub fn new(gid: u32, db: Box<dyn AccountDb>) -> Self {
        Self {
            gid,
            db,
            cache: Mutex::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn gid(&self) -> u32 {
        self.gid
    }

    /// Membership as of now.
    #[must_use]
    pub fn contains(&self, uid: u32) -> bool {
        self.contains_at(uid, Instant::now())
    }

    /// Membership as of `now`. A database read error counts as "not a member".
    #[must_use]
    pub fn contains_at(&self, uid: u32, now: Instant) -> bool {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, member)) = cache.get(&uid)
            && now.saturating_duration_since(*at) < MEMBERSHIP_TTL
        {
            return *member;
        }
        // At run time an unreadable database means "not an operator".
        let member = self.lookup(uid).unwrap_or(false);
        cache.insert(uid, (now, member));
        member
    }

    /// Uncached membership. The UID's name must resolve back to the same UID,
    /// so a duplicate entry with another account's name cannot borrow its groups.
    ///
    /// # Errors
    /// The account database cannot be read.
    pub fn lookup(&self, uid: u32) -> std::io::Result<bool> {
        let Some(user) = self.db.user_by_uid(uid)? else {
            return Ok(false);
        };
        if self.db.user(&user.name)?.is_none_or(|u| u.uid != uid) {
            return Ok(false);
        }
        if user.gid == self.gid {
            return Ok(true);
        }
        Ok(self
            .db
            .groups()?
            .iter()
            .any(|g| g.gid == self.gid && g.members.contains(&user.name)))
    }
}

/// Numeric identities of the configured accounts.
#[derive(Debug)]
pub struct ResolvedAccounts {
    pub kernel: u32,
    pub harness: u32,
    pub tool: u32,
    pub workspace_gid: u32,
    pub operators: OperatorGroup,
}

fn missing(name: &str, field: &str, what: &str) -> StartupFailure {
    StartupFailure::new(
        Step::Accounts,
        "account_missing",
        format!("{what} \"{name}\" (accounts.{field}) does not exist"),
        "the image must create the account and group set (T12)",
    )
}

fn unreadable(error: &std::io::Error) -> StartupFailure {
    StartupFailure::new(
        Step::Accounts,
        "account_missing",
        format!("cannot read the account database: {error}"),
        "check /etc/passwd and /etc/group",
    )
}

/// Startup step 2 without the "who am I" part: every account and group must
/// exist, the three users must be distinct and unprivileged, and neither the
/// harness nor the tool account may be an operator.
///
/// # Errors
/// `account_missing`, `account_collision` or `tool_is_operator`.
pub fn resolve(
    names: &Accounts,
    db: Box<dyn AccountDb>,
) -> Result<ResolvedAccounts, StartupFailure> {
    let user = |name: &str, field: &str| -> Result<User, StartupFailure> {
        db.user(name)
            .map_err(|e| unreadable(&e))?
            .ok_or_else(|| missing(name, field, "account"))
    };
    let group = |name: &str, field: &str| -> Result<Group, StartupFailure> {
        db.group(name)
            .map_err(|e| unreadable(&e))?
            .ok_or_else(|| missing(name, field, "group"))
    };
    let kernel = user(&names.kernel, "kernel")?;
    let harness = user(&names.harness, "harness")?;
    let tool = user(&names.tool, "tool")?;
    let operators = group(&names.operators_group, "operators_group")?;
    let workspace = group(&names.workspace_group, "workspace_group")?;

    for (a, b) in [(&kernel, &harness), (&kernel, &tool), (&harness, &tool)] {
        if a.uid == b.uid {
            return Err(StartupFailure::new(
                Step::Accounts,
                "account_collision",
                format!(
                    "accounts \"{}\" and \"{}\" share uid {}; kernel, harness and tool must be separate users",
                    a.name, b.name, a.uid
                ),
                "give each account its own uid (T12)",
            ));
        }
    }
    if operators.gid == workspace.gid {
        return Err(StartupFailure::new(
            Step::Accounts,
            "account_collision",
            format!(
                "groups \"{}\" and \"{}\" share gid {}",
                operators.name, workspace.name, operators.gid
            ),
            "give each group its own gid (T12)",
        ));
    }
    let operators = OperatorGroup::new(operators.gid, db);
    for (account, field) in [(&harness, "harness"), (&tool, "tool"), (&kernel, "kernel")] {
        // Fail closed: this start-up check must not treat a read error as "no".
        let member = operators.lookup(account.uid).map_err(|e| unreadable(&e))?;
        if account.uid == 0 || member {
            return Err(StartupFailure::new(
                Step::Accounts,
                "tool_is_operator",
                format!(
                    "account \"{}\" (accounts.{field}) {}; kernel, tool and harness accounts must never be operators",
                    account.name,
                    if account.uid == 0 {
                        "has uid 0".to_owned()
                    } else {
                        format!("is a member of \"{}\"", names.operators_group)
                    }
                ),
                format!("gpasswd -d {} {}", account.name, names.operators_group),
            ));
        }
    }
    Ok(ResolvedAccounts {
        kernel: kernel.uid,
        harness: harness.uid,
        tool: tool.uid,
        workspace_gid: workspace.gid,
        operators,
    })
}

/// The "who am I" part of step 2: never root, and exactly the kernel account.
///
/// # Errors
/// `running_as_root` or `wrong_account`.
pub fn check_own_uid(
    own: u32,
    accounts: &ResolvedAccounts,
    kernel_name: &str,
) -> Result<(), StartupFailure> {
    if own == 0 {
        return Err(StartupFailure::new(
            Step::Accounts,
            "running_as_root",
            format!("refusing to run as root; start andromedad as account \"{kernel_name}\""),
            "start through andromeda-init or systemd",
        ));
    }
    if own != accounts.kernel {
        return Err(StartupFailure::new(
            Step::Accounts,
            "wrong_account",
            format!(
                "running as uid {own}; start andromedad as account \"{kernel_name}\" (uid {})",
                accounts.kernel
            ),
            "start through andromeda-init or systemd",
        ));
    }
    Ok(())
}

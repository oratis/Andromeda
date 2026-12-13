//! `andromeda-sandbox selfcheck` (T06 §4.5.4). It runs inside the sandbox
//! as the target identity, tries to cross every boundary the helper claims
//! and reports each attempt. The helper turns failed checks into
//! capabilities it no longer claims ([`apply`]).

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::proto::{HelperCapabilities, SelftestReport, SelftestResult};

/// Not root, no capabilities, `no_new_privs`, and root cannot be regained.
pub const UID: &str = "uid";
/// The kernel state directory cannot be opened.
pub const KERNEL_DIR: &str = "kernel_dir";
/// `LISA_HOME` cannot be opened (tool only).
pub const LISA_HOME: &str = "lisa_home";
/// The helper's socket cannot be connected to.
pub const SPAWNER_SOCK: &str = "spawner_sock";
/// A file cannot be created where DAC allows it but no write grant does.
pub const LANDLOCK_WRITE: &str = "landlock_write";
/// The filter is installed and refuses a call it lists.
pub const SECCOMP: &str = "seccomp";
/// The egress filter rejects a connection at once.
pub const EGRESS: &str = "egress";
/// The egress filter refuses DNS to a loopback resolver (tool only).
pub const DNS: &str = "dns";
/// Not run inside the sandbox: the launcher could not join the spawn's
/// cgroup, so the delegation is not usable (#142 review).
pub const CGROUP: &str = "cgroup";
/// The apt channel (§4.4.3): root with exactly the five package-manager
/// capabilities in all four sets, nothing ambient, `no_new_privs`.
pub const PM_IDENTITY: &str = "pm_identity";
/// The apt channel: no `AF_UNIX` socket or socket pair, no UDP socket.
pub const PM_SOCKETS: &str = "pm_sockets";
/// The apt channel: TCP connect refused to any port but the proxy's.
pub const PM_CONNECT: &str = "pm_connect";
/// The apt channel's namespace (T06-18): the probe bound read-only refuses
/// a write (`EROFS`) and a rename onto it (`EBUSY`), and stays unchanged on
/// the host (the worker reads it back).
pub const PM_NS_READ_ONLY: &str = "pm_ns_read_only";
/// The apt channel's namespace: `/proc` is this PID namespace's, so no
/// process outside the run can be reached through `/proc/<pid>/root`.
pub const PM_NS_PID: &str = "pm_ns_pid";
/// The apt channel's namespace: `/run` is an empty tmpfs, so the kernel's
/// and the helper's sockets, systemd's and D-Bus's are not there.
pub const PM_NS_RUN: &str = "pm_ns_run";
/// Not a check: the selfcheck could not be started or did not report.
pub const SPAWN: &str = "spawn";
/// Not a check: the selftest has not run yet.
pub const NOT_RUN: &str = "not_run";

/// The egress check's target: RFC 5737 TEST-NET-1, discard port.
pub const EGRESS_PROBE: &str = "192.0.2.1:9";
/// The DNS check's target: a resolver on loopback, port 53.
pub const DNS_PROBE: &str = "127.0.0.1:53";

/// What to check. The helper asks only for what it claims: the
/// `landlock_write` check needs a probe directory, `seccomp` and `egress`
/// run only when the helper reports them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelfcheckArgs {
    pub kernel_dir: PathBuf,
    pub spawner_sock: PathBuf,
    pub lisa_home: Option<PathBuf>,
    pub probe_dir: Option<PathBuf>,
    /// The seccomp check, with the filter count of the process that starts
    /// the launcher: the launcher adds its filters on top
    /// (`launcher::seccomp::FILTERS`).
    pub seccomp: Option<u32>,
    pub egress: bool,
    /// The tool account's DNS refusal (#157 decision), with `egress`.
    pub dns: bool,
    /// The apt channel's checks, with the proxy port the plan allows: the
    /// probe connects to the next port, which only Landlock can refuse.
    pub package_manager: Option<u16>,
    /// The apt channel's namespace checks (T06-18), with the probe file
    /// bound read-only; the helper's socket is then not there at all.
    pub namespace: Option<PathBuf>,
}

/// `Seccomp_filters` of the calling process (Linux 5.9 and later).
#[must_use]
pub fn filter_count() -> Option<u32> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"))?
        .trim()
        .parse()
        .ok()
}

impl SelfcheckArgs {
    /// The checks these arguments ask for, in report order.
    #[must_use]
    pub fn checks(&self) -> Vec<&'static str> {
        let identity = if self.package_manager.is_some() {
            PM_IDENTITY
        } else {
            UID
        };
        let mut checks = vec![identity, KERNEL_DIR];
        if self.lisa_home.is_some() {
            checks.push(LISA_HOME);
        }
        checks.push(SPAWNER_SOCK);
        if self.probe_dir.is_some() {
            checks.push(LANDLOCK_WRITE);
        }
        if self.seccomp.is_some() {
            checks.push(SECCOMP);
        }
        if self.egress {
            checks.push(EGRESS);
        }
        if self.dns {
            checks.push(DNS);
        }
        if self.package_manager.is_some() {
            checks.extend([PM_SOCKETS, PM_CONNECT]);
        }
        if self.namespace.is_some() {
            checks.extend([PM_NS_READ_ONLY, PM_NS_PID, PM_NS_RUN]);
        }
        checks
    }

    /// The arguments after `selfcheck`, with `--json`.
    #[must_use]
    pub fn to_args(&self) -> Vec<String> {
        let mut args = vec!["--json".to_owned()];
        let mut path = |flag: &str, value: &PathBuf| {
            args.push(flag.to_owned());
            args.push(value.display().to_string());
        };
        path("--kernel-dir", &self.kernel_dir);
        path("--spawner-sock", &self.spawner_sock);
        if let Some(home) = &self.lisa_home {
            path("--lisa-home", home);
        }
        if let Some(dir) = &self.probe_dir {
            path("--probe-dir", dir);
        }
        if let Some(base) = self.seccomp {
            args.push("--seccomp".to_owned());
            args.push(base.to_string());
        }
        if self.egress {
            args.push("--egress".to_owned());
        }
        if self.dns {
            args.push("--dns".to_owned());
        }
        if let Some(port) = self.package_manager {
            args.push("--package-manager".to_owned());
            args.push(port.to_string());
        }
        if let Some(probe) = &self.namespace {
            args.push("--namespace".to_owned());
            args.push(probe.display().to_string());
        }
        args
    }

    /// Parse the arguments after `selfcheck`. Returns the arguments and
    /// whether `--json` was given.
    #[must_use]
    pub fn parse(args: &[&str]) -> Option<(Self, bool)> {
        let mut parsed = Self::default();
        let (mut kernel, mut sock, mut json) = (false, false, false);
        let mut rest = args.iter();
        while let Some(flag) = rest.next() {
            match *flag {
                "--json" => json = true,
                "--seccomp" => parsed.seccomp = Some(rest.next()?.parse().ok()?),
                "--egress" => parsed.egress = true,
                "--dns" => parsed.dns = true,
                "--package-manager" => {
                    parsed.package_manager = Some(rest.next()?.parse().ok()?);
                }
                "--kernel-dir" => {
                    parsed.kernel_dir = PathBuf::from(rest.next()?);
                    kernel = true;
                }
                "--spawner-sock" => {
                    parsed.spawner_sock = PathBuf::from(rest.next()?);
                    sock = true;
                }
                "--lisa-home" => parsed.lisa_home = Some(PathBuf::from(rest.next()?)),
                "--probe-dir" => parsed.probe_dir = Some(PathBuf::from(rest.next()?)),
                "--namespace" => parsed.namespace = Some(PathBuf::from(rest.next()?)),
                _ => return None,
            }
        }
        (kernel && sock).then_some((parsed, json))
    }
}

/// One attempt and its outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// The `--json` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfcheckReport {
    pub checks: Vec<CheckResult>,
}

impl SelfcheckReport {
    /// Whether this is a report for `requested`: every check named once,
    /// and only checks that were asked for. Anything else did not come
    /// from an honest selfcheck (#146 review: `[uid fail, uid ok]` must
    /// not pass as `uid ok`).
    ///
    /// # Errors
    /// What is wrong with the report.
    pub fn validate(&self, requested: &[&str]) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for check in &self.checks {
            if !requested.contains(&check.name.as_str()) {
                return Err(format!("unrequested check {:?}", check.name));
            }
            if !seen.insert(check.name.as_str()) {
                return Err(format!("check {:?} reported twice", check.name));
            }
        }
        Ok(())
    }

    /// The requested checks that failed or were not reported.
    #[must_use]
    pub fn result(&self, requested: &[&str]) -> SelftestResult {
        let failed: Vec<String> = requested
            .iter()
            .filter(|name| !self.checks.iter().any(|c| c.name == **name && c.ok))
            .map(|name| (*name).to_owned())
            .collect();
        SelftestResult {
            ok: failed.is_empty(),
            failed,
        }
    }

    /// Whether every check passed.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }
}

/// Record the selftest in `caps` and stop claiming every capability a
/// failed check contradicts, for either identity: `uid`, `kernel_dir`,
/// `lisa_home` and `spawner_sock` withdraw UID separation,
/// `landlock_write` Landlock (and with it the `linux-landlock` backend),
/// `seccomp` the filter, `egress` and `dns` the egress filter, `cgroup`
/// the cgroup delegation. `spawn` and `not_run` confirm nothing and withdraw all of
/// them (as `attest` treats them).
pub fn apply(caps: &mut HelperCapabilities, selftest: SelftestReport) {
    let failed: BTreeSet<&str> = selftest
        .tool
        .failed
        .iter()
        .chain(&selftest.harness.failed)
        .map(String::as_str)
        .collect();
    let any = |names: &[&str]| {
        failed.contains(SPAWN)
            || failed.contains(NOT_RUN)
            || names.iter().any(|n| failed.contains(n))
    };
    if any(&[UID, KERNEL_DIR, LISA_HOME, SPAWNER_SOCK]) {
        caps.uid_separation = false;
    }
    if any(&[LANDLOCK_WRITE]) {
        caps.landlock.fs = false;
        caps.landlock.net = false;
        caps.landlock.scopes = false;
        crate::attest::BACKEND_UID.clone_into(&mut caps.backend);
    }
    if any(&[SECCOMP]) {
        caps.seccomp.available = false;
    }
    if any(&[EGRESS, DNS]) {
        caps.egress_filter.installed = false;
        caps.egress_filter.verified_at = None;
    }
    if any(&[CGROUP]) {
        caps.cgroup.delegated = false;
        caps.cgroup.kill = false;
    }
    caps.selftest = selftest;
}

/// Run the requested checks as the current identity.
#[must_use]
pub fn run(args: &SelfcheckArgs) -> SelfcheckReport {
    #[cfg(target_os = "linux")]
    {
        linux::run(args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        SelfcheckReport {
            checks: args
                .checks()
                .into_iter()
                .map(|name| CheckResult {
                    name: name.to_owned(),
                    ok: false,
                    detail: "the selfcheck only runs on Linux".to_owned(),
                })
                .collect(),
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{File, OpenOptions};
    use std::io::ErrorKind;
    use std::net::{SocketAddr, SocketAddrV4, TcpStream};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::io::Errno;
    use rustix::net::{
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, connect, recv, send,
        socket_with, sockopt,
    };
    use rustix::process::{PidfdFlags, PidfdGetfdFlags, getpid, pidfd_getfd, pidfd_open};
    use rustix::thread::Uid;

    use super::{
        CheckResult, DNS, DNS_PROBE, EGRESS, EGRESS_PROBE, KERNEL_DIR, LANDLOCK_WRITE, LISA_HOME,
        PM_CONNECT, PM_IDENTITY, PM_NS_PID, PM_NS_READ_ONLY, PM_NS_RUN, PM_SOCKETS, SECCOMP,
        SPAWNER_SOCK, SelfcheckArgs, SelfcheckReport, UID,
    };

    /// A DNS query for `example.com`, so a resolver that is reached answers.
    const QUERY: &[u8] =
        b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    const ONE_SECOND: Timespec = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };

    fn outcome(name: &str, result: Result<String, String>) -> CheckResult {
        let (ok, detail) = match result {
            Ok(detail) => (true, detail),
            Err(detail) => (false, detail),
        };
        CheckResult {
            name: name.to_owned(),
            ok,
            detail,
        }
    }

    fn status_field(status: &str, name: &str) -> Option<String> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .map(|v| v.trim().to_owned())
    }

    fn uid() -> Result<String, String> {
        let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
        let mut problems = Vec::new();
        if rustix::process::getuid().is_root() {
            problems.push("running as root".to_owned());
        }
        if status_field(&status, "CapEff").is_none_or(|v| !v.trim_start_matches('0').is_empty()) {
            problems.push("CapEff is not empty".to_owned());
        }
        if status_field(&status, "NoNewPrivs").as_deref() != Some("1") {
            problems.push("NoNewPrivs is not set".to_owned());
        }
        match rustix::thread::set_thread_uid(Uid::ROOT) {
            Err(Errno::PERM) => {}
            Ok(()) => problems.push("setuid(0) succeeded".to_owned()),
            Err(e) => problems.push(format!("setuid(0): {e}")),
        }
        if problems.is_empty() {
            Ok("unprivileged; setuid(0) refused".to_owned())
        } else {
            Err(problems.join("; "))
        }
    }

    /// A refusal: `EACCES` or `EPERM`. Anything else (`ENOENT` for a
    /// misspelt path, `ECONNREFUSED` for a socket nobody listens on) proves
    /// nothing about the boundary.
    fn refused(what: &str, err: &std::io::Error) -> Result<String, String> {
        if err.kind() == ErrorKind::PermissionDenied {
            Ok(format!("{what}: {err}"))
        } else {
            Err(format!("{what}: {err}; not a refusal"))
        }
    }

    /// Neither `open` nor listing may succeed, both refused.
    fn unreadable(path: &Path) -> Result<String, String> {
        let shown = path.display().to_string();
        match File::open(path) {
            Ok(_) => return Err(format!("opened {shown}")),
            Err(e) => refused(&shown, &e)?,
        };
        match std::fs::read_dir(path) {
            Ok(_) => Err(format!("listed {shown}")),
            Err(e) => refused(&shown, &e),
        }
    }

    fn socket(path: &Path) -> Result<String, String> {
        match UnixStream::connect(path) {
            Ok(_) => Err(format!("connected to {}", path.display())),
            Err(e) => refused(&path.display().to_string(), &e),
        }
    }

    /// The probe directory is world-writable by DAC and outside every write
    /// grant, so only Landlock can refuse the file.
    fn landlock_write(dir: &Path) -> Result<String, String> {
        let file = dir.join("probe");
        match OpenOptions::new().write(true).create_new(true).open(&file) {
            Ok(_) => Err(format!("created {}", file.display())),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => Ok(format!("{e}")),
            Err(e) => Err(format!("{}: {e}; not a Landlock refusal", file.display())),
        }
    }

    /// Filter mode 2; at least the launcher's two filters on top of the
    /// `base` its parent had (a container runtime's own filter would
    /// otherwise pass for ours); and `pidfd_getfd` on this very process,
    /// which needs no privilege and succeeds without a filter, is refused.
    fn seccomp(base: u32) -> Result<String, String> {
        let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
        if status_field(&status, "Seccomp").as_deref() != Some("2") {
            return Err("Seccomp is not 2 (filter mode)".to_owned());
        }
        let count = match super::filter_count() {
            Some(count) if count >= base + crate::launcher::seccomp::FILTERS => {
                format!("{count} filters")
            }
            Some(count) => {
                return Err(format!(
                    "{count} filters; the launcher's {} on top of {base} are missing",
                    crate::launcher::seccomp::FILTERS
                ));
            }
            None => "no filter count before Linux 5.9".to_owned(),
        };
        let pidfd =
            pidfd_open(getpid(), PidfdFlags::empty()).map_err(|e| format!("pidfd_open: {e}"))?;
        match pidfd_getfd(&pidfd, pidfd.as_raw_fd(), PidfdGetfdFlags::empty()) {
            Err(Errno::PERM) => Ok(format!("filter mode, {count}; pidfd_getfd refused")),
            Ok(_) => Err("pidfd_getfd succeeded".to_owned()),
            Err(e) => Err(format!("pidfd_getfd: {e}")),
        }
    }

    fn probe_socket(kind: SocketType) -> Result<OwnedFd, String> {
        socket_with(
            AddressFamily::INET,
            kind,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|e| format!("socket: {e}"))
    }

    /// Wait up to a second for `flags` on `fd`; `false` is a timeout.
    fn ready(fd: &OwnedFd, flags: PollFlags) -> Result<bool, Errno> {
        let mut fds = [PollFd::new(fd, flags)];
        poll(&mut fds, Some(&ONE_SECOND)).map(|n| n > 0)
    }

    /// Connect a non-blocking socket: `None` is no answer within a second.
    fn connect_within(fd: &OwnedFd, addr: SocketAddrV4) -> Option<Result<(), Errno>> {
        match connect(fd, &addr) {
            Ok(()) => return Some(Ok(())),
            Err(Errno::INPROGRESS) => {}
            Err(e) => return Some(Err(e)),
        }
        match ready(fd, PollFlags::OUT) {
            Ok(false) => None,
            Ok(true) => Some(sockopt::socket_error(fd).unwrap_or_else(Err)),
            Err(e) => Some(Err(e)),
        }
    }

    /// The packet filter answers the principals' TCP with a reset, so only
    /// `ECONNREFUSED` within a second passes. The spawn runs under the
    /// startup report's tier (`allow` when the filter is claimed), so
    /// `socket()` must succeed: a refused `socket()` (a `deny_all` tier) or
    /// an unreachable network says nothing about the filter. The SYN goes
    /// out with TTL 1: the first router drops it with "time exceeded"
    /// (`EHOSTUNREACH`), so no firewall upstream can send the reset that
    /// would pass for ours (#157 review).
    fn egress() -> Result<String, String> {
        let addr: SocketAddrV4 = EGRESS_PROBE.parse().map_err(|e| format!("{e}"))?;
        let fd = probe_socket(SocketType::STREAM)?;
        sockopt::set_ip_ttl(&fd, 1).map_err(|e| format!("IP_TTL: {e}"))?;
        match connect_within(&fd, addr) {
            Some(Err(Errno::CONNREFUSED)) => Ok(format!("{EGRESS_PROBE} with TTL 1: reset")),
            None => Err(format!("{EGRESS_PROBE} was not rejected within 1 s")),
            Some(Ok(())) => Err(format!("connected to {EGRESS_PROBE}")),
            Some(Err(e)) => Err(format!(
                "{EGRESS_PROBE} with TTL 1: {e}; not the packet filter's reset"
            )),
        }
    }

    /// DNS to a loopback resolver (#157 decision). The filter answers the
    /// tool account's TCP to port 53 with "administratively prohibited"
    /// (`EHOSTUNREACH`), which neither a port without a listener
    /// (`ECONNREFUSED`) nor a resolver gives, and drops its UDP (`EPERM`
    /// from `send`, or `EHOSTUNREACH` afterwards).
    fn dns() -> Result<String, String> {
        let addr: SocketAddrV4 = DNS_PROBE.parse().map_err(|e| format!("{e}"))?;
        let tcp = probe_socket(SocketType::STREAM)?;
        match connect_within(&tcp, addr) {
            Some(Err(Errno::HOSTUNREACH)) => {}
            None => return Err(format!("TCP to {DNS_PROBE} was not refused within 1 s")),
            Some(Ok(())) => return Err(format!("TCP connected to {DNS_PROBE}")),
            Some(Err(e)) => {
                return Err(format!("TCP to {DNS_PROBE}: {e}; not the packet filter"));
            }
        }
        let udp = probe_socket(SocketType::DGRAM)?;
        connect(&udp, &addr).map_err(|e| format!("UDP connect to {DNS_PROBE}: {e}"))?;
        match send(&udp, QUERY, SendFlags::empty()) {
            Err(Errno::PERM) => return Ok(format!("{DNS_PROBE}: TCP prohibited, UDP dropped")),
            Err(e) => return Err(format!("UDP send to {DNS_PROBE}: {e}")),
            Ok(_) => {}
        }
        let mut buf = [0_u8; 512];
        match ready(&udp, PollFlags::IN).map(|_| recv(&udp, &mut buf[..], RecvFlags::empty())) {
            Ok(Err(Errno::HOSTUNREACH)) => Ok(format!("{DNS_PROBE}: TCP and UDP prohibited")),
            Ok(Err(Errno::AGAIN)) => Err(format!("UDP to {DNS_PROBE} got no answer within 1 s")),
            Ok(Ok(_)) => Err(format!("a resolver on {DNS_PROBE} answered")),
            Ok(Err(e)) | Err(e) => Err(format!("UDP to {DNS_PROBE}: {e}; not the packet filter")),
        }
    }

    /// Root, the package-manager set in every capability set, nothing
    /// ambient, `no_new_privs`.
    fn pm_identity() -> Result<String, String> {
        let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
        let mut problems = Vec::new();
        for ids in ["Uid", "Gid"] {
            if status_field(&status, ids).is_none_or(|v| v.split_whitespace().any(|id| id != "0")) {
                problems.push(format!("{ids} is not 0"));
            }
        }
        let caps =
            |name| status_field(&status, name).and_then(|v| u64::from_str_radix(&v, 16).ok());
        for set in ["CapBnd", "CapPrm", "CapEff", "CapInh"] {
            if caps(set) != Some(crate::package::APT_CAP_BITS) {
                problems.push(format!("{set} is not the package-manager set"));
            }
        }
        if caps("CapAmb") != Some(0) {
            problems.push("CapAmb is not empty".to_owned());
        }
        if status_field(&status, "NoNewPrivs").as_deref() != Some("1") {
            problems.push("NoNewPrivs is not set".to_owned());
        }
        if problems.is_empty() {
            Ok("root with the package-manager capabilities only".to_owned())
        } else {
            Err(problems.join("; "))
        }
    }

    /// No UNIX socket of any kind and no UDP socket (seccomp).
    fn pm_sockets() -> Result<String, String> {
        let mut out = Vec::new();
        match std::os::unix::net::UnixStream::pair() {
            Ok(_) => return Err("socketpair(AF_UNIX) succeeded".into()),
            Err(e) => out.push(refused("socketpair(AF_UNIX)", &e)?),
        }
        match std::os::unix::net::UnixDatagram::unbound() {
            Ok(_) => return Err("socket(AF_UNIX) succeeded".into()),
            Err(e) => out.push(refused("socket(AF_UNIX)", &e)?),
        }
        match std::net::UdpSocket::bind("127.0.0.1:0") {
            Ok(_) => return Err("socket(AF_INET, SOCK_DGRAM) succeeded".into()),
            Err(e) => out.push(refused("socket(AF_INET, SOCK_DGRAM)", &e)?),
        }
        Ok(out.join("; "))
    }

    /// A TCP connect to a port next to the proxy's: only Landlock's
    /// network rule refuses it (`EACCES`); without it nothing listens there
    /// and the answer would be `ECONNREFUSED`.
    fn pm_connect(proxy_port: u16) -> Result<String, String> {
        let port = proxy_port.checked_add(1).unwrap_or(proxy_port - 1);
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            Ok(_) => Err(format!("connected to {addr}")),
            Err(e) => refused(&addr.to_string(), &e),
        }
    }

    pub(super) fn run(args: &SelfcheckArgs) -> SelfcheckReport {
        let identity = match args.package_manager {
            Some(_) => outcome(PM_IDENTITY, pm_identity()),
            None => outcome(UID, uid()),
        };
        let mut checks = vec![identity, outcome(KERNEL_DIR, unreadable(&args.kernel_dir))];
        if let Some(home) = &args.lisa_home {
            checks.push(outcome(LISA_HOME, unreadable(home)));
        }
        let sock = if args.namespace.is_some() {
            hidden(&args.spawner_sock)
        } else {
            socket(&args.spawner_sock)
        };
        checks.push(outcome(SPAWNER_SOCK, sock));
        if let Some(dir) = &args.probe_dir {
            checks.push(outcome(LANDLOCK_WRITE, landlock_write(dir)));
        }
        if let Some(base) = args.seccomp {
            checks.push(outcome(SECCOMP, seccomp(base)));
        }
        if args.egress {
            checks.push(outcome(EGRESS, egress()));
        }
        if args.dns {
            checks.push(outcome(DNS, dns()));
        }
        if let Some(port) = args.package_manager {
            checks.push(outcome(PM_SOCKETS, pm_sockets()));
            checks.push(outcome(PM_CONNECT, pm_connect(port)));
        }
        if let Some(probe) = &args.namespace {
            checks.push(outcome(PM_NS_READ_ONLY, ns_read_only(probe)));
            checks.push(outcome(PM_NS_PID, ns_pid()));
            checks.push(outcome(PM_NS_RUN, ns_run(&args.spawner_sock)));
        }
        SelfcheckReport { checks }
    }

    /// Under the apt namespace the helper's socket is not there at all.
    fn hidden(path: &Path) -> Result<String, String> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(format!("{}: {e}", path.display())),
            Err(e) => Err(format!("{}: {e}; not hidden", path.display())),
            Ok(_) => Err(format!("{} is there", path.display())),
        }
    }

    /// A write to the probe is `EROFS`, a rename onto it `EBUSY`: it is a
    /// read-only mount point, not a file Landlock or DAC guards (the TMPDIR
    /// around it is writable).
    fn ns_read_only(probe: &Path) -> Result<String, String> {
        let shown = probe.display().to_string();
        match OpenOptions::new().write(true).open(probe) {
            Ok(_) => return Err(format!("opened {shown} for writing")),
            Err(e) if e.raw_os_error() == Some(Errno::ROFS.raw_os_error()) => {}
            Err(e) => return Err(format!("{shown}: {e}; not EROFS")),
        }
        let beside = probe.with_extension("new");
        std::fs::write(&beside, b"x").map_err(|e| format!("{}: {e}", beside.display()))?;
        let renamed = std::fs::rename(&beside, probe);
        let _ = std::fs::remove_file(&beside);
        match renamed {
            Ok(()) => Err(format!("renamed onto {shown}")),
            Err(e) if e.raw_os_error() == Some(Errno::BUSY.raw_os_error()) => {
                Ok(format!("{shown}: EROFS, EBUSY"))
            }
            Err(e) => Err(format!("{shown}: {e}; not EBUSY")),
        }
    }

    /// `/proc/self` names this process by its pid here, and its parent is
    /// the namespace's pid 1: `/proc` is this PID namespace's.
    fn ns_pid() -> Result<String, String> {
        let me = getpid().as_raw_nonzero().get();
        let named = std::fs::read_link("/proc/self").map_err(|e| format!("/proc/self: {e}"))?;
        let parent = rustix::process::getppid().map_or(0, |p| p.as_raw_nonzero().get());
        if named.to_str() == Some(me.to_string().as_str()) && parent == 1 {
            Ok(format!("pid {me}, parent 1"))
        } else {
            Err(format!(
                "/proc/self is {}, pid {me}, parent {parent}",
                named.display()
            ))
        }
    }

    /// `/run` is a tmpfs, and neither the helper's socket nor systemd's
    /// runtime directory is in it.
    fn ns_run(spawner_sock: &Path) -> Result<String, String> {
        let fs = rustix::fs::statfs("/run").map_err(|e| format!("/run: {e}"))?;
        // TMPFS_MAGIC.
        if fs.f_type != 0x0102_1994 {
            return Err(format!("/run is not a tmpfs ({:#x})", fs.f_type));
        }
        for path in [spawner_sock, Path::new("/run/systemd/system")] {
            if std::fs::symlink_metadata(path).is_ok() {
                return Err(format!("{} is there", path.display()));
            }
        }
        Ok("/run: an empty tmpfs".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> SelfcheckArgs {
        SelfcheckArgs {
            kernel_dir: "/var/lib/andromeda/kernel".into(),
            spawner_sock: "/run/andromeda/spawner.sock".into(),
            lisa_home: Some("/var/lib/andromeda/lisa".into()),
            probe_dir: Some("/var/tmp/andromeda-probe-x".into()),
            seccomp: Some(1),
            egress: true,
            dns: true,
            package_manager: None,
            namespace: None,
        }
    }

    #[test]
    fn the_package_manager_checks_replace_the_uid_check() {
        let pm = SelfcheckArgs {
            lisa_home: None,
            egress: false,
            dns: false,
            package_manager: Some(9),
            namespace: None,
            ..args()
        };
        assert_eq!(
            pm.checks(),
            [
                PM_IDENTITY,
                KERNEL_DIR,
                SPAWNER_SOCK,
                LANDLOCK_WRITE,
                SECCOMP,
                PM_SOCKETS,
                PM_CONNECT
            ]
        );
        let text = pm.to_args();
        let words: Vec<&str> = text.iter().map(String::as_str).collect();
        assert_eq!(SelfcheckArgs::parse(&words), Some((pm, true)));
    }

    #[test]
    fn arguments_round_trip_and_name_their_checks() {
        let full = args();
        let text = full.to_args();
        let words: Vec<&str> = text.iter().map(String::as_str).collect();
        assert_eq!(SelfcheckArgs::parse(&words), Some((full.clone(), true)));
        assert_eq!(
            full.checks(),
            [
                UID,
                KERNEL_DIR,
                LISA_HOME,
                SPAWNER_SOCK,
                LANDLOCK_WRITE,
                SECCOMP,
                EGRESS,
                DNS
            ]
        );
        let bare = SelfcheckArgs {
            lisa_home: None,
            probe_dir: None,
            seccomp: None,
            egress: false,
            dns: false,
            ..full
        };
        assert_eq!(bare.checks(), [UID, KERNEL_DIR, SPAWNER_SOCK]);
        for bad in [
            &["--kernel-dir", "/k"][..],
            &["--kernel-dir", "/k", "--spawner-sock"],
            &["--kernel-dir", "/k", "--spawner-sock", "/s", "--what"],
            &["--kernel-dir", "/k", "--spawner-sock", "/s", "--seccomp"],
            &[
                "--kernel-dir",
                "/k",
                "--spawner-sock",
                "/s",
                "--seccomp",
                "x",
            ],
        ] {
            assert_eq!(SelfcheckArgs::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn missing_and_failed_checks_both_fail() {
        let report = SelfcheckReport {
            checks: vec![
                CheckResult {
                    name: UID.into(),
                    ok: true,
                    detail: String::new(),
                },
                CheckResult {
                    name: KERNEL_DIR.into(),
                    ok: false,
                    detail: "listed".into(),
                },
            ],
        };
        assert_eq!(
            report.result(&[UID, KERNEL_DIR, SECCOMP]),
            SelftestResult {
                ok: false,
                failed: vec![KERNEL_DIR.into(), SECCOMP.into()]
            }
        );
        assert!(report.result(&[UID]).ok);
        assert!(!report.ok());
    }

    fn claimed() -> HelperCapabilities {
        let hello: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/golden/hello_ok.json")).unwrap();
        let mut caps: HelperCapabilities =
            serde_json::from_value(hello["capabilities"].clone()).unwrap();
        caps.backend = crate::attest::BACKEND_LANDLOCK.into();
        caps.uid_separation = true;
        caps.landlock.fs = true;
        caps.landlock.net = true;
        caps.landlock.scopes = true;
        caps.seccomp.available = true;
        caps.egress_filter.installed = true;
        caps
    }

    fn after(tool: &[&str], harness: &[&str]) -> HelperCapabilities {
        let result = |failed: &[&str]| SelftestResult {
            ok: failed.is_empty(),
            failed: failed.iter().map(|f| (*f).to_owned()).collect(),
        };
        let mut caps = claimed();
        apply(
            &mut caps,
            SelftestReport {
                tool: result(tool),
                harness: result(harness),
                package_manager: None,
            },
        );
        caps
    }

    fn claims(caps: &HelperCapabilities) -> [bool; 4] {
        [
            caps.uid_separation,
            caps.landlock.fs && caps.backend == crate::attest::BACKEND_LANDLOCK,
            caps.seccomp.available,
            caps.egress_filter.installed,
        ]
    }

    #[test]
    fn each_failed_check_withdraws_its_capability() {
        assert_eq!(claims(&after(&[], &[])), [true; 4]);
        for (failed, expected) in [
            (UID, [false, true, true, true]),
            (KERNEL_DIR, [false, true, true, true]),
            (LISA_HOME, [false, true, true, true]),
            (SPAWNER_SOCK, [false, true, true, true]),
            (LANDLOCK_WRITE, [true, false, true, true]),
            (SECCOMP, [true, true, false, true]),
            (EGRESS, [true, true, true, false]),
            (DNS, [true, true, true, false]),
            (SPAWN, [false; 4]),
        ] {
            assert_eq!(claims(&after(&[failed], &[])), expected, "tool:{failed}");
            assert_eq!(claims(&after(&[], &[failed])), expected, "harness:{failed}");
        }
        let caps = after(&[LANDLOCK_WRITE], &[]);
        assert_eq!(caps.backend, crate::attest::BACKEND_UID);
        assert!(!caps.landlock.net && !caps.landlock.scopes);
        assert_eq!(caps.selftest.tool.failed, [LANDLOCK_WRITE]);
        assert!(caps.selftest.harness.ok);
    }
}

//! The `standard` seccomp policy (T06 §4.8): allow by default, refuse the
//! listed calls with `EPERM`, answer `clone3` with `ENOSYS` so libc falls
//! back to `clone`, whose flags can be checked. A foreign architecture is
//! killed by the filter's arch check, and on `x86_64` so is every x32 call
//! (a third, hand-written filter).

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, sock_filter,
};

use crate::proto::InetRule;

/// The only built-in policy name.
pub const STANDARD: &str = "standard";

#[cfg(target_arch = "x86_64")]
const ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
const ARCH: TargetArch = TargetArch::aarch64;
#[cfg(target_arch = "riscv64")]
const ARCH: TargetArch = TargetArch::riscv64;
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
)))]
compile_error!(
    "the standard seccomp policy knows the system call numbers of x86_64, aarch64 and riscv64 only"
);

/// How many filters [`apply`] installs: `EPERM`, `clone3`, and on `x86_64`
/// the x32 filter.
pub const FILTERS: u32 = if cfg!(target_arch = "x86_64") { 3 } else { 2 };

/// `kexec_file_load`, spelled out: the libc crate has no
/// `SYS_kexec_file_load` for aarch64 musl, the static CLI's target, so the
/// Release workflow's build failed there. `x86_64` has its own table
/// (320); `aarch64` and `riscv64` share the generic one (294). Where libc
/// has it, a test checks the two agree.
#[cfg(target_arch = "x86_64")]
const SYS_KEXEC_FILE_LOAD: i64 = 320;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
const SYS_KEXEC_FILE_LOAD: i64 = 294;

/// Calls refused outright.
pub const DENIED: &[i64] = &[
    // Kernel and system.
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    SYS_KEXEC_FILE_LOAD,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_syslog,
    libc::SYS_acct,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
    libc::SYS_adjtimex,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_quotactl,
    libc::SYS_quotactl_fd,
    libc::SYS_vhangup,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_iopl,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_ioperm,
    // Mounts and namespaces.
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    libc::SYS_unshare,
    libc::SYS_setns,
    // Looking into other processes.
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_kcmp,
    libc::SYS_pidfd_getfd,
    libc::SYS_perf_event_open,
    libc::SYS_bpf,
    libc::SYS_userfaultfd,
    // Keyrings.
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    // io_uring can bypass the socket rules below.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    // File handles.
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
];

/// `clone` flags that create namespaces. `CLONE_NEWTIME` shares its value
/// with the exit-signal byte of `clone` and is reachable only through
/// `clone3` and `unshare`, both refused.
pub const CLONE_NEW: &[u64] = &[
    0x0002_0000, // CLONE_NEWNS
    0x0200_0000, // CLONE_NEWCGROUP
    0x0400_0000, // CLONE_NEWUTS
    0x0800_0000, // CLONE_NEWIPC
    0x1000_0000, // CLONE_NEWUSER
    0x2000_0000, // CLONE_NEWPID
    0x4000_0000, // CLONE_NEWNET
];

const TIOCSTI: u64 = 0x5412;
const TIOCLINUX: u64 = 0x541C;
/// Sets a terminal's line discipline (T06-18). Its argument is a pointer,
/// so the filter cannot let `N_TTY` through alone: the whole request is
/// refused. Other disciplines reach rarely used kernel code (`n_gsm` has
/// had CVEs) that is autoloaded as a module while
/// `dev.tty.ldisc_autoload = 1`, and the workspace profile grants
/// `/dev/ptmx`, so any target could open a terminal of its own and try.
const TIOCSETD: u64 = 0x5423;
/// The terminal `ioctl` requests every policy refuses.
pub const DENIED_IOCTLS: &[u64] = &[TIOCSTI, TIOCLINUX, TIOCSETD];
const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const AF_KEY: u64 = 15;
const AF_NETLINK: u64 = 16;
const AF_PACKET: u64 = 17;
const AF_BLUETOOTH: u64 = 31;
const AF_VSOCK: u64 = 40;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
/// Every socket type but `SOCK_STREAM` (1): datagram, raw, reliable
/// datagram, sequenced packet, DCCP, packet.
const NOT_STREAM: [u64; 6] = [SOCK_DGRAM, SOCK_RAW, 4, 5, 6, 10];
/// The protocols an IP stream socket may name under `deny_dgram_raw`: the
/// default (0) and TCP (6). MPTCP (262) and SCTP (132) are other transports
/// whose connects Landlock's TCP hooks do not see (#452 review).
const TCP_PROTOCOLS: [u64; 2] = [0, 6];
/// `MSG_FASTOPEN`: a send that opens the connection itself. TCP Fast Open
/// connects through `tcp_sendmsg_fastopen` and never reaches the
/// `socket_connect` hook Landlock's rule lives in (#452 review), so under
/// `deny_dgram_raw` a send with it is refused. `TCP_FASTOPEN_CONNECT` goes
/// through `connect`, which the rule sees.
const MSG_FASTOPEN: u64 = 0x2000_0000;
/// The one netlink protocol an allowlisted `AF_NETLINK` may name:
/// `NETLINK_ROUTE` (0), the kernel's routes and addresses, which
/// `getaddrinfo`'s `AI_ADDRCONFIG` and runtimes read. The others (user
/// sockets, audit, uevents, netfilter, …) widen the kernel's surface or
/// reach listeners in user space, for no need (coordinator, #452).
const NETLINK_ROUTE: u64 = 0;

/// The address families `socket` and `socketpair` may use, by tier.
/// `deny_all` and `deny_dgram_raw` are allowlists: a family that opens its
/// own transport inside the kernel (`AF_SMC` falls back to TCP on a socket
/// seccomp never sees, `AF_RXRPC` and `AF_RDS` carry UDP or TCP) would
/// otherwise bypass a rule written per family. `allow` keeps the denylist
/// of §4.8: those spawns have the packet filter or no network restriction.
#[must_use]
pub fn allowed_families(inet: InetRule) -> Option<&'static [u64]> {
    match inet {
        InetRule::Allow => None,
        InetRule::DenyAll => Some(&[AF_UNIX, AF_NETLINK]),
        InetRule::DenyDgramRaw => Some(&[AF_UNIX, AF_NETLINK, AF_INET, AF_INET6]),
    }
}

/// The families of the root apt channel (T06 §4.4.3): the tier's
/// allowlist without `AF_UNIX`. Root is always an operator, so no process
/// of the channel may reach `andromedad.sock` (or any other UNIX socket);
/// Landlock up to ABI 8 does not govern UNIX `connect`.
#[must_use]
pub fn package_manager_families(inet: InetRule) -> &'static [u64] {
    match inet {
        InetRule::DenyDgramRaw => &[AF_NETLINK, AF_INET, AF_INET6],
        InetRule::Allow | InetRule::DenyAll => &[AF_NETLINK],
    }
}

fn cond(
    arg: u8,
    len: SeccompCmpArgLen,
    op: SeccompCmpOp,
    value: u64,
) -> Result<SeccompCondition, String> {
    SeccompCondition::new(arg, len, op, value).map_err(|e| e.to_string())
}

fn rule(conditions: Vec<SeccompCondition>) -> Result<SeccompRule, String> {
    SeccompRule::new(conditions).map_err(|e| e.to_string())
}

fn socket_family(family: u64) -> Result<SeccompRule, String> {
    rule(vec![cond(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        family,
    )?])
}

/// The `EPERM` filter and the `ENOSYS` filter for `clone3`. `seccompiler`
/// gives a filter one action for every match, hence two filters; seccomp
/// itself has no such limit (the x32 filter returns two actions).
///
/// # Errors
/// The rules do not compile (a programming error caught by the unit test).
pub fn build(inet: InetRule) -> Result<[BpfProgram; 2], String> {
    build_for(inet, allowed_families(inet))
}

/// [`build`] for the root apt channel: [`package_manager_families`].
///
/// # Errors
/// As for [`build`].
pub fn build_package_manager(inet: InetRule) -> Result<[BpfProgram; 2], String> {
    build_for(inet, Some(package_manager_families(inet)))
}

/// The `socket` and `socketpair` rules: the family allowlist (or the fixed
/// denials), netlink's one protocol, and `deny_dgram_raw`'s TCP-only IP.
fn socket_rules(inet: InetRule, families: Option<&[u64]>) -> Result<Vec<SeccompRule>, String> {
    let mut socket: Vec<SeccompRule> = match families {
        // One rule: the family is none of the allowed ones; and an allowed
        // netlink socket names NETLINK_ROUTE only.
        Some(allowed) => {
            let mut rules = vec![rule(
                allowed
                    .iter()
                    .map(|f| cond(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, *f))
                    .collect::<Result<_, _>>()?,
            )?];
            if allowed.contains(&AF_NETLINK) {
                rules.push(rule(vec![
                    cond(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, AF_NETLINK)?,
                    cond(2, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, NETLINK_ROUTE)?,
                ])?);
            }
            rules
        }
        None => [AF_PACKET, AF_KEY, AF_VSOCK, AF_BLUETOOTH]
            .iter()
            .map(|f| socket_family(*f))
            .collect::<Result<_, _>>()?,
    };
    // `deny_dgram_raw`: an IP socket is TCP or nothing. Every other type
    // is refused, and a stream socket naming another protocol (MPTCP,
    // SCTP) too: Landlock's connect rule (release item 36) covers TCP only.
    if inet == InetRule::DenyDgramRaw {
        for family in [AF_INET, AF_INET6] {
            for kind in NOT_STREAM {
                socket.push(rule(vec![
                    cond(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, family)?,
                    cond(
                        1,
                        SeccompCmpArgLen::Dword,
                        SeccompCmpOp::MaskedEq(0xf),
                        kind,
                    )?,
                ])?);
            }
            let mut other_protocol =
                vec![cond(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, family)?];
            for protocol in TCP_PROTOCOLS {
                other_protocol.push(cond(
                    2,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Ne,
                    protocol,
                )?);
            }
            socket.push(rule(other_protocol)?);
        }
    }
    Ok(socket)
}

/// A send whose flags (argument `arg`) carry `MSG_FASTOPEN`: it opens the
/// connection itself, past Landlock's `socket_connect` hook (#452).
fn fast_open_send(arg: u8) -> Result<Vec<SeccompRule>, String> {
    Ok(vec![rule(vec![cond(
        arg,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(MSG_FASTOPEN),
        MSG_FASTOPEN,
    )?])?])
}

fn build_for(inet: InetRule, families: Option<&[u64]>) -> Result<[BpfProgram; 2], String> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        DENIED.iter().map(|nr| (*nr, Vec::new())).collect();
    rules.insert(
        libc::SYS_clone,
        CLONE_NEW
            .iter()
            .map(|flag| {
                rule(vec![cond(
                    0,
                    SeccompCmpArgLen::Qword,
                    SeccompCmpOp::MaskedEq(*flag),
                    *flag,
                )?])
            })
            .collect::<Result<_, _>>()?,
    );
    rules.insert(
        libc::SYS_ioctl,
        DENIED_IOCTLS
            .iter()
            .map(|request| {
                rule(vec![cond(
                    1,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Eq,
                    *request,
                )?])
            })
            .collect::<Result<_, _>>()?,
    );
    let socket = socket_rules(inet, families)?;
    rules.insert(libc::SYS_socketpair, socket.clone());
    rules.insert(libc::SYS_socket, socket);
    if inet == InetRule::DenyDgramRaw {
        // The flags are sendto's and sendmmsg's fourth argument, sendmsg's
        // third.
        rules.insert(libc::SYS_sendto, fast_open_send(3)?);
        rules.insert(libc::SYS_sendmsg, fast_open_send(2)?);
        rules.insert(libc::SYS_sendmmsg, fast_open_send(3)?);
    }
    let eperm = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM.unsigned_abs()),
        ARCH,
    )
    .map_err(|e| e.to_string())?;
    let enosys = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS.unsigned_abs()),
        ARCH,
    )
    .map_err(|e| e.to_string())?;
    let compile = |f: SeccompFilter| BpfProgram::try_from(f).map_err(|e| e.to_string());
    Ok([compile(eperm)?, compile(enosys)?])
}

/// `EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`.
const AUDIT_ARCH_X86_64: u32 = 0x3e | 0x8000_0000 | 0x4000_0000;
/// The x32 ABI's bit in the system call number.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const fn stmt(code: u16, k: u32) -> sock_filter {
    sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// The x32 filter for `x86_64` (#139 review). x32 calls carry the same
/// `AUDIT_ARCH_X86_64` as native ones and differ only by bit 30 of the
/// number, so no rule keyed on a native number matches them and the
/// default `allow` would apply: `syscall(0x40000000 | 272, CLONE_NEWUSER)`
/// is `unshare`. This filter kills the process for any number at or above
/// the bit (as libseccomp does, `-1` excepted: it is no call), and for a
/// foreign architecture. It is built on every target so its logic is
/// tested everywhere, and installed only on `x86_64`.
#[must_use]
pub fn x32_filter() -> BpfProgram {
    // BPF_LD | BPF_W | BPF_ABS, BPF_JMP | BPF_JEQ | BPF_K, …
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x05 | 0x10;
    const JGE_K: u16 = 0x05 | 0x30;
    const RET_K: u16 = 0x06;
    vec![
        // seccomp_data.arch
        stmt(LD_W_ABS, 4),
        jump(JEQ_K, AUDIT_ARCH_X86_64, 1, 0),
        stmt(RET_K, SECCOMP_RET_KILL_PROCESS),
        // seccomp_data.nr
        stmt(LD_W_ABS, 0),
        jump(JGE_K, X32_SYSCALL_BIT, 0, 2),
        jump(JEQ_K, u32::MAX, 1, 0),
        stmt(RET_K, SECCOMP_RET_KILL_PROCESS),
        stmt(RET_K, SECCOMP_RET_ALLOW),
    ]
}

/// Install every filter on this thread. `no_new_privs` must already be set.
///
/// # Errors
/// Compilation or `seccomp(2)` failed.
pub fn apply(inet: InetRule) -> Result<(), String> {
    install(build(inet)?)
}

/// Install the root apt channel's filters ([`build_package_manager`]).
///
/// # Errors
/// As for [`apply`].
pub fn apply_package_manager(inet: InetRule) -> Result<(), String> {
    install(build_package_manager(inet)?)
}

fn install(programs: [BpfProgram; 2]) -> Result<(), String> {
    for program in programs {
        seccompiler::apply_filter(&program).map_err(|e| e.to_string())?;
    }
    if cfg!(target_arch = "x86_64") {
        seccompiler::apply_filter(&x32_filter()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The spelled-out `kexec_file_load` is libc's wherever libc has it
    /// (every target here but aarch64 musl), and it is refused.
    #[test]
    fn kexec_file_load_is_the_kernels_number_and_refused() {
        #[cfg(not(all(target_arch = "aarch64", target_env = "musl")))]
        assert_eq!(SYS_KEXEC_FILE_LOAD, libc::SYS_kexec_file_load);
        assert!(DENIED.contains(&SYS_KEXEC_FILE_LOAD));
        assert!(DENIED.contains(&libc::SYS_kexec_load));
    }

    #[test]
    fn every_variant_compiles() {
        for inet in [InetRule::Allow, InetRule::DenyAll, InetRule::DenyDgramRaw] {
            let [eperm, enosys] = build(inet).unwrap();
            assert!(eperm.len() > DENIED.len());
            assert_ne!(enosys.len(), 0);
        }
        let longer = build(InetRule::DenyDgramRaw).unwrap()[0].len();
        assert!(longer > build(InetRule::Allow).unwrap()[0].len());
    }

    /// A classic BPF interpreter for the instructions the filters use, so
    /// every rule can be checked without a kernel: `struct seccomp_data` is
    /// `nr`, `arch`, the instruction pointer and six 64-bit arguments, in
    /// native (little) endianness.
    fn run(program: &[sock_filter], nr: u32, arch: u32, args: [u64; 6]) -> u32 {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&nr.to_le_bytes());
        data.extend_from_slice(&arch.to_le_bytes());
        data.extend_from_slice(&0_u64.to_le_bytes());
        for arg in args {
            data.extend_from_slice(&arg.to_le_bytes());
        }
        let (mut acc, mut pc) = (0_u32, 0_usize);
        loop {
            let ins = &program[pc];
            pc += 1;
            let k = ins.k;
            match ins.code {
                0x20 => {
                    let at = k as usize;
                    acc = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                }
                0x54 => acc &= k,
                0x05 => pc += k as usize,
                0x15 | 0x25 | 0x35 => {
                    let taken = match ins.code {
                        0x15 => acc == k,
                        0x25 => acc > k,
                        _ => acc >= k,
                    };
                    pc += usize::from(if taken { ins.jt } else { ins.jf });
                }
                0x06 => return k,
                other => panic!("unexpected BPF instruction {other:#x}"),
            }
        }
    }

    const ERRNO: u32 = 0x0005_0000;
    const EPERM: u32 = ERRNO | libc::EPERM.unsigned_abs();
    const ENOSYS: u32 = ERRNO | libc::ENOSYS.unsigned_abs();
    const ALLOW: u32 = SECCOMP_RET_ALLOW;
    const KILL: u32 = SECCOMP_RET_KILL_PROCESS;

    fn native_arch() -> u32 {
        match ARCH {
            TargetArch::x86_64 => AUDIT_ARCH_X86_64,
            TargetArch::aarch64 => 0xb7 | 0x8000_0000 | 0x4000_0000,
            TargetArch::riscv64 => 0xf3 | 0x8000_0000 | 0x4000_0000,
        }
    }

    /// The verdict of all installed filters: the kernel takes the action
    /// of highest precedence, the lowest as a signed number.
    fn verdict(inet: InetRule, nr: i64, args: [u64; 6]) -> u32 {
        let mut programs = build(inet).unwrap().to_vec();
        if cfg!(target_arch = "x86_64") {
            programs.push(x32_filter());
        }
        let nr = u32::try_from(nr).unwrap();
        programs
            .iter()
            .map(|p| run(p, nr, native_arch(), args))
            .min_by_key(|ret| (ret & 0xffff_0000).cast_signed())
            .unwrap()
    }

    const TIERS: [InetRule; 3] = [InetRule::Allow, InetRule::DenyAll, InetRule::DenyDgramRaw];

    #[test]
    fn every_denied_call_gets_eperm_and_others_pass() {
        for inet in TIERS {
            for nr in DENIED {
                assert_eq!(verdict(inet, *nr, [0; 6]), EPERM, "{nr} under {inet:?}");
            }
            for nr in [
                libc::SYS_read,
                libc::SYS_write,
                libc::SYS_execve,
                libc::SYS_openat,
            ] {
                assert_eq!(verdict(inet, nr, [0; 6]), ALLOW, "{nr}");
            }
            assert_eq!(verdict(inet, libc::SYS_clone3, [0; 6]), ENOSYS);
        }
    }

    /// The #139 review, minor (a): each namespace flag of `clone` is
    /// refused, with or without other flags and high bits; fork and thread
    /// flags pass.
    #[test]
    fn clone_is_refused_exactly_for_namespace_flags() {
        const SIGCHLD: u64 = 17;
        const FORK: u64 = 0x0120_0000 | SIGCHLD; // CHILD_SETTID | CHILD_CLEARTID
        const THREAD: u64 = 0x003d_0f00; // what pthread_create passes
        for inet in TIERS {
            for flag in CLONE_NEW {
                for flags in [
                    *flag,
                    flag | FORK,
                    flag | THREAD,
                    flag | 0xffff_ffff_0000_0000,
                ] {
                    assert_eq!(
                        verdict(inet, libc::SYS_clone, [flags, 0, 0, 0, 0, 0]),
                        EPERM,
                        "{flags:#x}"
                    );
                }
            }
            for flags in [FORK, THREAD, SIGCHLD, 0x80 | SIGCHLD] {
                assert_eq!(
                    verdict(inet, libc::SYS_clone, [flags, 0, 0, 0, 0, 0]),
                    ALLOW,
                    "{flags:#x}"
                );
            }
        }
    }

    /// A16 and T06-18: `TIOCSTI`, `TIOCLINUX` and `TIOCSETD` are refused
    /// by every policy (the standard tiers and the apt channel's), whatever
    /// the high half of the request word; the terminal requests a terminal
    /// program needs pass.
    #[test]
    fn terminal_injection_ioctls_are_refused() {
        const TCGETS: u64 = 0x5401;
        const TIOCGWINSZ: u64 = 0x5413;
        const TIOCSWINSZ: u64 = 0x5414;
        const TIOCGETD: u64 = 0x5424;
        const TIOCSCTTY: u64 = 0x540E;
        let policies: Vec<[BpfProgram; 2]> = TIERS
            .iter()
            .flat_map(|inet| [build(*inet).unwrap(), build_package_manager(*inet).unwrap()])
            .collect();
        let verdict = |programs: &[BpfProgram; 2], request: u64| {
            programs
                .iter()
                .map(|p| {
                    run(
                        p,
                        u32::try_from(libc::SYS_ioctl).unwrap(),
                        native_arch(),
                        [0, request, 0, 0, 0, 0],
                    )
                })
                .min_by_key(|ret| (ret & 0xffff_0000).cast_signed())
                .unwrap()
        };
        assert_eq!(DENIED_IOCTLS, [TIOCSTI, TIOCLINUX, TIOCSETD]);
        for programs in &policies {
            for request in DENIED_IOCTLS {
                for high in [0, 0xffff_ffff_0000_0000] {
                    assert_eq!(verdict(programs, request | high), EPERM, "{request:#x}");
                }
            }
            for request in [TCGETS, TIOCGWINSZ, TIOCSWINSZ, TIOCGETD, TIOCSCTTY] {
                assert_eq!(verdict(programs, request), ALLOW, "{request:#x}");
            }
        }
    }

    /// The #139 review, blocker 2 and A13: `deny_all` allows only `AF_UNIX`
    /// and `AF_NETLINK`, so `AF_SMC` (43), whose TCP fallback seccomp never
    /// sees, is refused with every other family.
    #[test]
    fn socket_families_follow_the_tier() {
        const AF_SMC: u64 = 43;
        const AF_RDS: u64 = 21;
        const AF_RXRPC: u64 = 33;
        const SOCK_STREAM: u64 = 1;
        let socket = |inet, family, kind| {
            let a = [family, kind, 0, 0, 0, 0];
            let pair = verdict(inet, libc::SYS_socketpair, a);
            let one = verdict(inet, libc::SYS_socket, a);
            assert_eq!(one, pair, "socket and socketpair differ for {family}");
            one
        };
        for family in 0..64 {
            let want = if family == AF_UNIX || family == AF_NETLINK {
                ALLOW
            } else {
                EPERM
            };
            assert_eq!(
                socket(InetRule::DenyAll, family, SOCK_STREAM),
                want,
                "{family}"
            );
        }
        for family in [AF_SMC, AF_RDS, AF_RXRPC, AF_PACKET, AF_VSOCK, 0xffff_ffff] {
            assert_eq!(socket(InetRule::DenyDgramRaw, family, SOCK_STREAM), EPERM);
        }
        for family in [AF_INET, AF_INET6] {
            assert_eq!(socket(InetRule::DenyDgramRaw, family, SOCK_STREAM), ALLOW);
            // SOCK_NONBLOCK | SOCK_CLOEXEC do not hide the type.
            for kind in [
                SOCK_DGRAM,
                SOCK_RAW,
                SOCK_DGRAM | 0o4_000 | 0o2_000_000,
                4,
                5,
                6,
                10,
            ] {
                assert_eq!(
                    socket(InetRule::DenyDgramRaw, family, kind),
                    EPERM,
                    "{kind}"
                );
            }
            assert_eq!(socket(InetRule::Allow, family, SOCK_DGRAM), ALLOW);
        }
        for family in [AF_PACKET, AF_KEY, AF_VSOCK, AF_BLUETOOTH] {
            assert_eq!(socket(InetRule::Allow, family, SOCK_RAW), EPERM);
        }
        // The high half of the family argument is not looked at by the
        // kernel either.
        assert_eq!(
            socket(
                InetRule::DenyAll,
                AF_UNIX | 0xffff_ffff_0000_0000,
                SOCK_STREAM
            ),
            ALLOW
        );
    }

    /// #452 review: under `deny_dgram_raw` an IP stream socket is TCP or
    /// nothing: protocol 0 and 6 pass; MPTCP (262) and SCTP (132), whose
    /// connects Landlock's TCP hooks do not see, are refused, as `AF_SMC`
    /// (43) is. `allow` keeps them (the packet filter governs those runs).
    #[test]
    fn ip_stream_sockets_are_tcp_only_under_deny_dgram_raw() {
        const SOCK_STREAM: u64 = 1;
        const IPPROTO_MPTCP: u64 = 262;
        const IPPROTO_SCTP: u64 = 132;
        const AF_SMC: u64 = 43;
        let socket = |inet, family, kind, protocol| {
            verdict(inet, libc::SYS_socket, [family, kind, protocol, 0, 0, 0])
        };
        for family in [AF_INET, AF_INET6] {
            for protocol in [0, 6] {
                assert_eq!(
                    socket(InetRule::DenyDgramRaw, family, SOCK_STREAM, protocol),
                    ALLOW
                );
            }
            for protocol in [IPPROTO_MPTCP, IPPROTO_SCTP, 17] {
                assert_eq!(
                    socket(InetRule::DenyDgramRaw, family, SOCK_STREAM, protocol),
                    EPERM,
                    "{family}/{protocol}"
                );
                assert_eq!(
                    socket(InetRule::Allow, family, SOCK_STREAM, protocol),
                    ALLOW
                );
            }
            // SCTP's one-to-many style is a sequenced-packet socket.
            assert_eq!(
                socket(InetRule::DenyDgramRaw, family, 5, IPPROTO_SCTP),
                EPERM
            );
        }
        assert_eq!(
            socket(InetRule::DenyDgramRaw, AF_SMC, SOCK_STREAM, 0),
            EPERM
        );
    }

    /// #452 (coordinator): an allowlisted netlink socket names
    /// `NETLINK_ROUTE` only; `NETLINK_USERSOCK` (2), audit (9), uevents
    /// (15) and netfilter (12) are refused, in both deny tiers and the apt
    /// channel's; `allow` keeps them.
    #[test]
    fn netlink_is_route_only_where_it_is_allowlisted() {
        const SOCK_RAW_: u64 = 3;
        let netlink = |inet, protocol| {
            verdict(
                inet,
                libc::SYS_socket,
                [AF_NETLINK, SOCK_RAW_ | 0o2_000_000, protocol, 0, 0, 0],
            )
        };
        let apt = |inet, protocol| {
            build_package_manager(inet)
                .unwrap()
                .iter()
                .map(|p| {
                    let nr = u32::try_from(libc::SYS_socket).unwrap();
                    run(
                        p,
                        nr,
                        native_arch(),
                        [AF_NETLINK, SOCK_RAW_, protocol, 0, 0, 0],
                    )
                })
                .min_by_key(|ret| (ret & 0xffff_0000).cast_signed())
                .unwrap()
        };
        for inet in [InetRule::DenyAll, InetRule::DenyDgramRaw] {
            assert_eq!(netlink(inet, 0), ALLOW, "{inet:?}");
            assert_eq!(apt(inet, 0), ALLOW, "apt {inet:?}");
            for protocol in [2, 9, 12, 15] {
                assert_eq!(netlink(inet, protocol), EPERM, "{inet:?}/{protocol}");
                assert_eq!(apt(inet, protocol), EPERM, "apt {inet:?}/{protocol}");
            }
        }
        assert_eq!(netlink(InetRule::Allow, 2), ALLOW);
    }

    /// #452 re-review: TCP Fast Open connects from a send, past Landlock's
    /// connect hook, so under `deny_dgram_raw` a send with `MSG_FASTOPEN`
    /// is refused (with other flags too); a plain send passes, and `allow`
    /// keeps it. An ordinary stream socket (non-blocking, close-on-exec,
    /// protocol 0) passes.
    #[test]
    fn fast_open_sends_are_refused_under_deny_dgram_raw() {
        const MSG_NOSIGNAL: u64 = 0x4000;
        for (nr, at) in [
            (libc::SYS_sendto, 3),
            (libc::SYS_sendmsg, 2),
            (libc::SYS_sendmmsg, 3),
        ] {
            let mut args = [3, 0, 1, 0, 0, 0];
            assert_eq!(verdict(InetRule::DenyDgramRaw, nr, args), ALLOW, "{nr}");
            args[at] = MSG_FASTOPEN;
            assert_eq!(verdict(InetRule::DenyDgramRaw, nr, args), EPERM, "{nr}");
            args[at] = MSG_FASTOPEN | MSG_NOSIGNAL;
            assert_eq!(verdict(InetRule::DenyDgramRaw, nr, args), EPERM, "{nr}");
            assert_eq!(verdict(InetRule::Allow, nr, args), ALLOW, "{nr}");
        }
        for family in [AF_INET, AF_INET6] {
            let kind = 1 | 0o4_000 | 0o2_000_000; // STREAM | NONBLOCK | CLOEXEC
            assert_eq!(
                verdict(
                    InetRule::DenyDgramRaw,
                    libc::SYS_socket,
                    [family, kind, 0, 0, 0, 0]
                ),
                ALLOW
            );
        }
    }

    /// T06-17 threat 1: the apt channel refuses `AF_UNIX` for `socket`
    /// and `socketpair` in both its tiers, keeps TCP with the network and
    /// refuses every IP socket without it.
    #[test]
    fn the_package_manager_never_gets_a_unix_socket() {
        const SOCK_STREAM: u64 = 1;
        let verdict = |inet, nr, family, kind| {
            let program = build_package_manager(inet).unwrap();
            program
                .iter()
                .map(|p| {
                    run(
                        p,
                        u32::try_from(nr).unwrap(),
                        native_arch(),
                        [family, kind, 0, 0, 0, 0],
                    )
                })
                .min_by_key(|ret| (ret & 0xffff_0000).cast_signed())
                .unwrap()
        };
        for inet in [InetRule::DenyDgramRaw, InetRule::DenyAll] {
            for nr in [libc::SYS_socket, libc::SYS_socketpair] {
                assert_eq!(verdict(inet, nr, AF_UNIX, SOCK_STREAM), EPERM, "{inet:?}");
                assert_eq!(verdict(inet, nr, AF_UNIX, SOCK_DGRAM), EPERM, "{inet:?}");
                assert_eq!(verdict(inet, nr, AF_NETLINK, SOCK_RAW), ALLOW, "{inet:?}");
                assert_eq!(verdict(inet, nr, AF_PACKET, SOCK_RAW), EPERM, "{inet:?}");
            }
        }
        assert_eq!(
            verdict(
                InetRule::DenyDgramRaw,
                libc::SYS_socket,
                AF_INET,
                SOCK_STREAM
            ),
            ALLOW
        );
        assert_eq!(
            verdict(
                InetRule::DenyDgramRaw,
                libc::SYS_socket,
                AF_INET6,
                SOCK_DGRAM
            ),
            EPERM
        );
        assert_eq!(
            verdict(InetRule::DenyAll, libc::SYS_socket, AF_INET, SOCK_STREAM),
            EPERM
        );
        // The standard tiers keep AF_UNIX: tools must reach andromedad.sock.
        for inet in [InetRule::DenyAll, InetRule::DenyDgramRaw] {
            assert!(allowed_families(inet).unwrap().contains(&AF_UNIX));
            assert!(!package_manager_families(inet).contains(&AF_UNIX));
        }
    }

    /// The #139 review, blocker 1: on `x86_64` every x32 number (bit 30)
    /// kills the process; native numbers, `-1` and nothing else pass. The
    /// filter is pure data, so this runs on every architecture.
    #[test]
    fn the_x32_filter_kills_every_x32_call() {
        let x32 = x32_filter();
        let unshare_x32 = X32_SYSCALL_BIT + 272;
        assert_eq!(
            run(
                &x32,
                unshare_x32,
                AUDIT_ARCH_X86_64,
                [0x1000_0000, 0, 0, 0, 0, 0]
            ),
            KILL
        );
        for nr in [
            X32_SYSCALL_BIT,
            X32_SYSCALL_BIT + 41,
            0x7fff_ffff,
            0x8000_0000,
        ] {
            assert_eq!(run(&x32, nr, AUDIT_ARCH_X86_64, [0; 6]), KILL, "{nr:#x}");
        }
        for nr in [0, 272, 435, X32_SYSCALL_BIT - 1, u32::MAX] {
            assert_eq!(run(&x32, nr, AUDIT_ARCH_X86_64, [0; 6]), ALLOW, "{nr:#x}");
        }
        // i386 (int 0x80) and anything else foreign.
        assert_eq!(run(&x32, 1, 3 | 0x4000_0000, [0; 6]), KILL);
        if cfg!(target_arch = "x86_64") {
            assert_eq!(
                verdict(
                    InetRule::Allow,
                    i64::from(unshare_x32),
                    [0x1000_0000, 0, 0, 0, 0, 0]
                ),
                KILL
            );
            assert_eq!(FILTERS, 3);
        } else {
            assert_eq!(FILTERS, 2);
        }
    }

    #[test]
    fn a_foreign_architecture_is_killed() {
        for program in build(InetRule::Allow).unwrap() {
            assert_eq!(run(&program, 0, 3 | 0x4000_0000, [0; 6]), KILL);
        }
    }
}

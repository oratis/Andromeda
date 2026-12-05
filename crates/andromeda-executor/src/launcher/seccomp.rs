//! The `standard` seccomp policy (T06 §4.8): allow by default, refuse the
//! listed calls with `EPERM`, answer `clone3` with `ENOSYS` so libc falls
//! back to `clone`, whose flags can be checked. A foreign architecture is
//! killed by the filter's arch check.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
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

/// Calls refused outright.
const DENIED: &[i64] = &[
    // Kernel and system.
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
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
const CLONE_NEW: &[u64] = &[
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
const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const AF_KEY: u64 = 15;
const AF_PACKET: u64 = 17;
const AF_BLUETOOTH: u64 = 31;
const AF_VSOCK: u64 = 40;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;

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

/// The `EPERM` filter and the `ENOSYS` filter for `clone3`.
///
/// # Errors
/// The rules do not compile (a programming error caught by the unit test).
pub fn build(inet: InetRule) -> Result<[BpfProgram; 2], String> {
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
        [TIOCSTI, TIOCLINUX]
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
    let mut socket: Vec<SeccompRule> = [AF_PACKET, AF_KEY, AF_VSOCK, AF_BLUETOOTH]
        .iter()
        .map(|f| socket_family(*f))
        .collect::<Result<_, _>>()?;
    match inet {
        InetRule::Allow => {}
        InetRule::DenyAll => {
            socket.push(socket_family(AF_INET)?);
            socket.push(socket_family(AF_INET6)?);
        }
        InetRule::DenyDgramRaw => {
            for family in [AF_INET, AF_INET6] {
                for kind in [SOCK_DGRAM, SOCK_RAW] {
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
            }
        }
    }
    rules.insert(libc::SYS_socket, socket);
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

/// Install both filters on this thread. `no_new_privs` must already be set.
///
/// # Errors
/// Compilation or `seccomp(2)` failed.
pub fn apply(inet: InetRule) -> Result<(), String> {
    for program in build(inet)? {
        seccompiler::apply_filter(&program).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

//! Collecting an `EnvReport` (T07 §4.11). `collect` never fails: what
//! cannot be read is `None` and the reason goes into `notes`.

use std::path::PathBuf;

use andromeda_core::IsolationAttestation;
use chrono::{DateTime, Utc};

use crate::hostfs::{HostFs, SysQuery};
use crate::linux::boundary::{self, BoundaryContext};
use crate::linux::{cgroup, kernel, mounts};
use crate::overrides::DeployPosture;
use crate::report::{
    BoundaryFinding, ENV_REPORT_SCHEMA, EnvReport, IdentityFinding, Platform, SandboxFacts,
};

/// Everything a probe may use.
pub struct ProbeContext<'a> {
    pub fs: &'a dyn HostFs,
    pub sys: &'a dyn SysQuery,
    /// Converted from the helper's handshake; `None` without a helper.
    pub sandbox: Option<&'a SandboxFacts>,
    pub harness_attestation: Option<&'a IsolationAttestation>,
    pub egress_proxy_running: bool,
    /// Deployment configuration `host_channel.kind = "vsock"`.
    pub host_channel_vsock: bool,
    pub deploy: &'a DeployPosture,
    /// The three account UIDs resolved at startup (T04 step 2). The report
    /// keeps `kernel_uid` only when `sys.euid()` confirms it.
    pub identity: IdentityFinding,
    /// `ANDROMEDA_HOME` and every spelling of the workspace (rule M5).
    pub ours: Vec<PathBuf>,
    /// Every spelling of the workspace, also in `ours`: looked into for a
    /// home or a host root (rule M5h).
    pub workspace: Vec<PathBuf>,
    pub arch: &'a str,
    pub now: DateTime<Utc>,
}

/// The kernel's UID counts only when this process's effective UID confirms
/// the account resolved at startup; otherwise it is unknown, and an unknown
/// UID never makes principal separation full (T07 §4.5).
fn confirmed_identity(ctx: &ProbeContext<'_>, notes: &mut Vec<String>) -> IdentityFinding {
    let mut identity = ctx.identity.clone();
    let euid = ctx.sys.euid();
    if euid.is_none() || euid != identity.kernel_uid {
        notes.push(euid.map_or_else(
            || "the effective UID could not be read; the kernel UID is unknown".to_owned(),
            |e| {
                format!(
                    "the effective UID {e} does not confirm the kernel account; the kernel UID is unknown"
                )
            },
        ));
        identity.kernel_uid = None;
    }
    identity
}

/// A platform's collector. `determine` is the same for every platform.
pub trait EnvProbe: Send + Sync {
    fn platform(&self) -> Platform;
    fn collect(&self, ctx: &ProbeContext<'_>) -> EnvReport;
}

/// The Linux collector (T07 §4.3).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxProbe;

impl EnvProbe for LinuxProbe {
    fn platform(&self) -> Platform {
        Platform::Linux
    }

    fn collect(&self, ctx: &ProbeContext<'_>) -> EnvReport {
        let mut notes = Vec::new();
        let signals = boundary::signals(
            ctx.fs,
            &BoundaryContext {
                arch: ctx.arch,
                host_channel_vsock: ctx.host_channel_vsock,
            },
            &mut notes,
        );
        let detected = boundary::decide(&signals, ctx.arch);
        let identity = confirmed_identity(ctx, &mut notes);
        let resources = cgroup::resources(ctx.fs, ctx.sys, &mut notes);
        let kernel = kernel::kernel(ctx.fs, ctx.sys, &mut notes);
        let declared = mounts::normalized_declared(&ctx.deploy.personal_mounts);
        let mounts = mounts::mounts(
            ctx.fs,
            &mounts::MountContext {
                declared_personal: declared.clone(),
                ours: ctx.ours.clone(),
                workspace: ctx.workspace.clone(),
                // The agent account's home is `.home` in the workspace
                // (00 §2), in every spelling of it.
                tool_home: ctx.workspace.iter().map(|w| w.join(".home")).collect(),
            },
            &mut notes,
        );
        let mut declared_unhideable = Vec::new();
        for path in declared {
            if let Some(why) = mounts::declared_unhideable(ctx.fs, &path) {
                notes.push(format!(
                    "declared personal path {} {why}; it cannot be hidden, so personal data is not known to be hidden",
                    path.display()
                ));
                declared_unhideable.push(path);
            }
        }
        if let (Some(sandbox), Some(own)) = (ctx.sandbox, kernel.landlock_abi)
            && sandbox.landlock_abi.is_some_and(|helper| helper != own)
        {
            notes.push(format!(
                "Landlock ABI {own} inferred from files differs from the helper's {}; the helper's value applies",
                sandbox.landlock_abi.unwrap_or_default()
            ));
        }
        let os = kernel::os_info(ctx.fs, ctx.arch, &mut notes);
        EnvReport {
            schema: ENV_REPORT_SCHEMA,
            collected_at: ctx.now,
            platform: Platform::Linux,
            os,
            boundary: BoundaryFinding { detected, signals },
            resources,
            kernel,
            sandbox: ctx.sandbox.cloned(),
            harness_attestation: ctx.harness_attestation.cloned(),
            egress_proxy_running: ctx.egress_proxy_running,
            mounts,
            declared_unhideable,
            identity,
            notes,
        }
    }
}

/// The collector for this build's platform. The FreeBSD, Android and
/// macOS-guest collectors (T07-13) are outside v0.2.0; until they exist
/// every build uses the Linux collector, which reports what it cannot read
/// as unknown.
#[must_use]
pub fn probe_for_current_platform() -> Box<dyn EnvProbe> {
    Box::new(LinuxProbe)
}

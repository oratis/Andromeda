//! Host environment probing and the machine posture (T07). Reports omit
//! serial numbers and stable device identifiers.
//!
//! `probe_host` and `HardwareReport` are the v0.1 hardware probe, kept until
//! `andromeda doctor --probe` (T10) replaces `andromeda hardware probe`; the
//! posture modules below do not use them.

pub mod collect;
pub mod decide;
pub mod evaluate;
pub mod footprint;
mod hardware;
pub mod hostfs;
pub mod linux;
pub mod overrides;
mod probe;
pub mod registry;
pub mod report;

pub use collect::{EnvProbe, LinuxProbe, ProbeContext, probe_for_current_platform};
pub use decide::{Explain, OwnerIsolation, PostureDecision, determine};
pub use evaluate::{
    Determined, Evaluated, Evaluator, MountWatch, Outcome, PostureDetermined, PostureView, Trigger,
    view,
};
pub use hardware::{
    BootInfo, CpuInfo, DeviceInfo, HardwareIdentity, HardwareReport, MemoryInfo, OsFamily,
};
pub use probe::{ProbeError, probe_host};

#[cfg(test)]
mod report_compatibility {
    use super::HardwareReport;

    #[test]
    fn report_v1_round_trip_preserves_every_field() {
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../tests/report-v1.json")).unwrap();
        let report: HardwareReport = serde_json::from_value(expected.clone()).unwrap();
        assert_eq!(serde_json::to_value(report).unwrap(), expected);
    }
}

//! Host environment probing. Reports omit serial numbers and stable device identifiers.

pub mod footprint;
mod probe;
mod report;

pub use probe::{ProbeError, probe_host};
pub use report::{
    BootInfo, CpuInfo, DeviceInfo, HardwareIdentity, HardwareReport, MemoryInfo, OsFamily,
};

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

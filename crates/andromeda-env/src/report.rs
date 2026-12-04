use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Linux,
    Macos,
    Windows,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareIdentity {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub board: Option<String>,
    pub firmware_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuInfo {
    pub architecture: String,
    pub model: Option<String>,
    pub logical_cores: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub bytes: Option<u64>,
}

/// Boot-security capabilities of the probed host.
///
/// Every field is tri-state: `None` means "could not be verified" (for
/// example a probe running without the privileges the platform needs), which
/// is deliberately distinct from `Some(false)` ("verified absent").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootInfo {
    pub uefi: Option<bool>,
    pub secure_boot: Option<bool>,
    pub tpm2: Option<bool>,
    pub virtualization: Option<bool>,
}

/// A probed device.
///
/// Every optional field relies on serde's built-in behavior for missing
/// `Option` fields (absent input deserializes to `None`); no field carries a
/// redundant `#[serde(default)]`. `DeviceInfo` deliberately does *not* use
/// `deny_unknown_fields`: reports come from the local probe and must stay
/// forward-compatible when a newer probe adds fields, unlike the untrusted
/// manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub bus: String,
    pub address: Option<String>,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
    pub subsystem_vendor_id: Option<String>,
    pub subsystem_product_id: Option<String>,
    pub revision: Option<String>,
    pub class: Option<String>,
    pub driver: Option<String>,
    pub name: Option<String>,
    pub modalias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareReport {
    pub schema_version: u32,
    pub collected_at: DateTime<Utc>,
    pub os_family: OsFamily,
    pub identity: HardwareIdentity,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub boot: BootInfo,
    #[serde(default)]
    pub devices: Vec<DeviceInfo>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl HardwareReport {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;
}

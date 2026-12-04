//! The on-disk profile format, exactly as written (T06 §4.2). Every table
//! rejects unknown keys; every key except `[env]` is required.

use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawProfile {
    pub schema: u32,
    pub name: String,
    pub description: String,
    pub accounts: Vec<String>,
    pub kinds: Vec<String>,
    pub filesystem: RawFilesystem,
    pub network: RawNetwork,
    pub syscalls: RawSyscalls,
    pub process: RawProcess,
    #[serde(default)]
    pub env: RawEnv,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawFilesystem {
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub extra_write_under: Vec<String>,
    pub devices: Vec<String>,
    pub deny: Vec<String>,
    pub hide_personal_mounts: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawNetwork {
    pub default: String,
    pub max: String,
    pub landlock_net: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSyscalls {
    pub policy: String,
    pub landlock_scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawProcess {
    pub oom_score_adj: i32,
    pub nofile: u64,
    pub memory_fallback: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawEnv {
    #[serde(default)]
    pub set: BTreeMap<String, String>,
}

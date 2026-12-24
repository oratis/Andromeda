//! Spawn protocol between `andromedad` and `andromeda-sandbox spawner`
//! (T06 §4.3), shared by both ends and by the launcher.
//!
//! Every control message is a JSON object whose `type` field selects the
//! variant. Unknown fields are rejected on every object. [`ClientMessage`]
//! travels from `andromedad` to the helper and [`HelperMessage`] in the
//! opposite direction; a message of the wrong direction fails to decode.

mod frame;
pub(crate) mod validate;

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use andromeda_core::NetworkNeed;
use andromeda_core::encoding::{canonical_json, hex};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub use frame::{
    Direction, Frame, FrameDecoder, FrameError, FrameType, MAX_CONTROL_PAYLOAD, MAX_DATA_PAYLOAD,
    MAX_FRAME_LEN, ReadFrameError, StreamMode, read_frame, read_frame_in, write_frame,
};
pub use validate::{
    HARD_MAX_MEMORY_BYTES, HARD_MAX_PROCESSES, HARD_MAX_SECONDS, MAX_ENV_BYTES, MAX_ENV_ENTRIES,
    MAX_LABEL_BYTES, ShapeError,
};

/// The only protocol version this build speaks.
pub const PROTOCOL_VERSION: u32 = 1;
/// Domain separator of [`SpawnRequest::launch_digest`].
pub const LAUNCH_DIGEST_DOMAIN: &str = "andromeda.launch.v1";

// Scalar enums have exactly one JSON form: a string. Serde's derived unit
// enums also accept `{"variant": null}`, which this protocol rejects.
macro_rules! string_enum {
    ($(#[$attr:meta])* pub enum $name:ident {
        $($(#[$vattr:meta])* $variant:ident => $tag:literal),+ $(,)?
    }) => {
        $(#[$attr])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub enum $name {
            $($(#[$vattr])* #[serde(rename = $tag)] $variant),+
        }

        impl $name {
            /// The wire spelling.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $tag),+
                }
            }
        }

        impl TryFrom<String> for $name {
            type Error = serde::de::value::Error;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                match value.as_str() {
                    $($tag => Ok(Self::$variant),)+
                    other => Err(serde::de::Error::unknown_variant(other, &[$($tag),+])),
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

mod apt;

pub use apt::{
    AnchorMode, AppliedMountNs, AptDone, AptOperation, AptOutcome, AptPhase, AptPhaseStarted,
    AptRequest, ChannelWithdrawn, IntegrityFinding, MAX_APT_PACKAGES, PackageManagerMode,
    PackageManagerReport, PreflightFinding, PrivilegedFile, debian_package_name, proxy_port,
};

string_enum! {
    /// Role a connection declares in its `hello`.
    pub enum Role { Control => "control", Process => "process" }
}

string_enum! {
    /// Which configured account a process runs as. The helper resolves the
    /// role to a UID from the deployment configuration; requests never carry
    /// numeric identities. `kernel` names the `andromeda` account and is
    /// valid only in the spec `andromeda-init` writes to start `andromedad`
    /// (T04 §4.11 step 5, T06-15); the helper refuses it (H3).
    pub enum Account { Tool => "tool", Harness => "harness", Kernel => "kernel" }
}

string_enum! {
    /// What kind of process is spawned.
    pub enum SpawnKind { Exec => "exec", Service => "service" }
}

string_enum! {
    /// What happens to a process when its connection closes first.
    pub enum OnDisconnect { Kill => "kill", Detach => "detach" }
}

/// How a standard stream is connected.
///
/// `Pty` is the spawn's terminal, not a choice per stream: a plan that
/// names it names the same terminal for all three streams, and its wire
/// form `{"pty":{"rows":…,"cols":…}}` replaces the three stream modes
/// (T06 §4.3.4). On the wire a stream mode is only `"null"` or `"pipe"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StdioMode {
    Null,
    Pipe,
    /// A new pseudo-terminal of this size in character cells; both in
    /// `1..=`[`MAX_PTY_CELLS`].
    Pty {
        rows: u16,
        cols: u16,
    },
}

impl StdioMode {
    /// The wire spelling of a stream mode; `None` for `Pty`, which only
    /// exists as a whole plan.
    #[must_use]
    pub const fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Null => Some("null"),
            Self::Pipe => Some("pipe"),
            Self::Pty { .. } => None,
        }
    }
}

impl Serialize for StdioMode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.as_str() {
            Some(text) => serializer.serialize_str(text),
            None => Err(serde::ser::Error::custom(
                "a terminal is a stdio plan, not the mode of one stream",
            )),
        }
    }
}

impl<'de> Deserialize<'de> for StdioMode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "null" => Ok(Self::Null),
            "pipe" => Ok(Self::Pipe),
            other => Err(serde::de::Error::unknown_variant(other, &["null", "pipe"])),
        }
    }
}

/// Largest terminal dimension, in rows or columns (T06 §4.3.4).
pub const MAX_PTY_CELLS: u16 = 4096;

/// Keyboard input frames (`0x06` to the helper) a client may have sent and
/// not yet seen answered by `pty_written` (T06 §4.3.6). The helper refuses
/// one more (`invalid_request`, H1) after hanging the terminal up; it
/// never drops input.
pub const PTY_INPUT_WINDOW: usize = 4;

/// A terminal size in character cells: the `pty` of a stdio plan and the
/// `resize` message. Both values are in `1..=`[`MAX_PTY_CELLS`]; anything
/// else fails to decode (`invalid_request`, H1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawPtySize")]
pub struct PtySize {
    pub rows: u16,
    pub cols: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPtySize {
    rows: u16,
    cols: u16,
}

/// A terminal size outside `1..=4096`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("terminal rows and cols must be within 1..={MAX_PTY_CELLS}")]
pub struct InvalidPtySize;

impl PtySize {
    /// # Errors
    /// [`InvalidPtySize`] unless both values are in `1..=4096`.
    pub const fn new(rows: u16, cols: u16) -> Result<Self, InvalidPtySize> {
        if rows == 0 || rows > MAX_PTY_CELLS || cols == 0 || cols > MAX_PTY_CELLS {
            Err(InvalidPtySize)
        } else {
            Ok(Self { rows, cols })
        }
    }
}

impl TryFrom<RawPtySize> for PtySize {
    type Error = InvalidPtySize;

    fn try_from(raw: RawPtySize) -> Result<Self, Self::Error> {
        Self::new(raw.rows, raw.cols)
    }
}

string_enum! {
    /// Signals the protocol can deliver.
    pub enum Signal {
        Term => "TERM", Int => "INT", Hup => "HUP", Quit => "QUIT", Kill => "KILL",
        Usr1 => "USR1", Usr2 => "USR2", Stop => "STOP", Cont => "CONT", Winch => "WINCH",
    }
}

string_enum! {
    /// Who receives a signal: the whole cgroup (or process group without a
    /// cgroup), or only the main process.
    #[derive(Default)]
    pub enum SignalTarget {
        #[default]
        Group => "group",
        Process => "process",
    }
}

string_enum! {
    /// Lifecycle state reported by `list`.
    pub enum SpawnState { Running => "running", Exited => "exited" }
}

string_enum! {
    /// Landlock enforcement as reported by the landlock crate.
    pub enum LandlockStatus {
        FullyEnforced => "fully_enforced",
        PartiallyEnforced => "partially_enforced",
        NotEnforced => "not_enforced",
    }
}

string_enum! {
    /// Additional seccomp rule on IP sockets (T06 §4.9.2).
    pub enum InetRule { Allow => "allow", DenyAll => "deny_all", DenyDgramRaw => "deny_dgram_raw" }
}

string_enum! {
    /// Stable error codes of the `error` message (T06 §4.3.5–§4.3.6).
    pub enum ErrorCode {
        BadFrame => "bad_frame",
        InvalidRequest => "invalid_request",
        ProtocolMismatch => "protocol_mismatch",
        SpawnIdInUse => "spawn_id_in_use",
        AccountForbidden => "account_forbidden",
        Blocked => "blocked",
        ProfileUnknown => "profile_unknown",
        ProfileMismatch => "profile_mismatch",
        LimitExceeded => "limit_exceeded",
        TooManySpawns => "too_many_spawns",
        AlreadyAttached => "already_attached",
        NotFound => "not_found",
        /// The root apt channel is off or not available (H13, §4.4.3).
        PackageManagerUnavailable => "package_manager_unavailable",
        /// The end of an execution's output was dropped (§4.3.6). The
        /// `exit` still follows.
        OutputDropped => "output_dropped",
        Internal => "internal",
    }
}

/// Identifier of one spawn: a lowercase hyphenated UUID v4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SpawnId(Uuid);

/// A value that is not a lowercase hyphenated UUID v4.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("spawn_id must be a lowercase hyphenated UUID v4")]
pub struct InvalidSpawnId;

impl SpawnId {
    /// A fresh random identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    #[must_use]
    pub const fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl Default for SpawnId {
    fn default() -> Self {
        Self::new()
    }
}

impl FromStr for SpawnId {
    type Err = InvalidSpawnId;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let uuid = Uuid::parse_str(value).map_err(|_| InvalidSpawnId)?;
        let canonical = uuid.hyphenated().to_string();
        if uuid.get_version_num() == 4
            && uuid.get_variant() == uuid::Variant::RFC4122
            && canonical == value
        {
            Ok(Self(uuid))
        } else {
            Err(InvalidSpawnId)
        }
    }
}

impl TryFrom<String> for SpawnId {
    type Error = InvalidSpawnId;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<SpawnId> for String {
    fn from(id: SpawnId) -> Self {
        id.to_string()
    }
}

impl fmt::Display for SpawnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0.hyphenated(), f)
    }
}

/// Sandbox profile name: `^[a-z][a-z0-9-]{0,31}$` (T06 §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProfileName(String);

/// A string that is not a valid profile name.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("profile names match ^[a-z][a-z0-9-]{{0,31}}$")]
pub struct InvalidProfileName;

impl ProfileName {
    /// # Errors
    /// Returns [`InvalidProfileName`] unless `name` matches the profile name pattern.
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidProfileName> {
        let name = name.into();
        let bytes = name.as_bytes();
        let valid = bytes.len() <= 32
            && bytes.first().is_some_and(u8::is_ascii_lowercase)
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        if valid {
            Ok(Self(name))
        } else {
            Err(InvalidProfileName)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The reserved `kernel-daemon` name (not a profile file).
    pub(crate) fn kernel_daemon() -> Self {
        Self(crate::profile::builtin::KERNEL_DAEMON.to_owned())
    }
}

impl TryFrom<String> for ProfileName {
    type Error = InvalidProfileName;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ProfileName> for String {
    fn from(name: ProfileName) -> Self {
        name.0
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

// ---------------------------------------------------------------------------
// Client → helper
// ---------------------------------------------------------------------------

/// First frame on every connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// Any number is accepted here so that a mismatch can be answered with
    /// `protocol_mismatch` instead of a decoding error.
    pub protocol: u32,
    /// Free-form client identification, for example `andromedad/0.2.0`.
    pub client: String,
    pub role: Role,
}

/// Resource limits the helper and launcher apply. `output_bytes` is not
/// here: `andromedad` truncates output itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnLimits {
    /// Measured by `andromedad`; the helper only derives its backstop from it.
    pub wall_seconds: u32,
    pub cpu_seconds: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
}

/// How the three standard streams are connected: one mode per stream,
/// `{"stdin":…,"stdout":…,"stderr":…}`, or one terminal for all three,
/// `{"pty":{"rows":…,"cols":…}}` (T06 §4.3.4, T06-18). In Rust a terminal
/// is [`StdioMode::Pty`] with the same size in all three fields
/// ([`StdioPlan::pty`]); any other use of `Pty` cannot be serialized and
/// fails `validate_shape`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioPlan {
    pub stdin: StdioMode,
    pub stdout: StdioMode,
    pub stderr: StdioMode,
}

impl StdioPlan {
    /// One new terminal of `size` as standard input, output and error.
    #[must_use]
    pub const fn pty(size: PtySize) -> Self {
        let mode = StdioMode::Pty {
            rows: size.rows,
            cols: size.cols,
        };
        Self {
            stdin: mode,
            stdout: mode,
            stderr: mode,
        }
    }

    /// The terminal's size when the plan is a terminal: the same `Pty` on
    /// all three streams. `None` for a plan without one, and for an
    /// inconsistent plan (see [`StdioPlan::is_consistent`]).
    #[must_use]
    pub fn terminal(&self) -> Option<PtySize> {
        match (self.stdin, self.stdout, self.stderr) {
            (StdioMode::Pty { rows, cols }, out, err) if out == self.stdin && err == self.stdin => {
                Some(PtySize { rows, cols })
            }
            _ => None,
        }
    }

    /// Whether any stream names a terminal (consistently or not).
    #[must_use]
    pub const fn names_pty(&self) -> bool {
        matches!(self.stdin, StdioMode::Pty { .. })
            || matches!(self.stdout, StdioMode::Pty { .. })
            || matches!(self.stderr, StdioMode::Pty { .. })
    }

    /// Either no stream is a terminal, or all three are the same terminal
    /// with a size in `1..=4096`.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        if !self.names_pty() {
            return true;
        }
        self.terminal()
            .is_some_and(|size| PtySize::new(size.rows, size.cols).is_ok())
    }

    /// The data frames this plan's process connection carries.
    #[must_use]
    pub fn stream_mode(&self) -> StreamMode {
        if self.names_pty() {
            StreamMode::Pty
        } else {
            StreamMode::Pipe
        }
    }
}

impl Serialize for StdioPlan {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        if let Some(size) = self.terminal() {
            let mut plan = serializer.serialize_struct("StdioPlan", 1)?;
            plan.serialize_field("pty", &size)?;
            return plan.end();
        }
        if self.names_pty() {
            return Err(serde::ser::Error::custom(
                "a terminal must be standard input, output and error alike",
            ));
        }
        let mut plan = serializer.serialize_struct("StdioPlan", 3)?;
        plan.serialize_field("stdin", &self.stdin)?;
        plan.serialize_field("stdout", &self.stdout)?;
        plan.serialize_field("stderr", &self.stderr)?;
        plan.end()
    }
}

impl<'de> Deserialize<'de> for StdioPlan {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(StdioPlanVisitor)
    }
}

/// The keys of a stdio plan, in either form.
const STDIO_KEYS: &[&str] = &["stdin", "stdout", "stderr", "pty"];

/// Decodes a stdio plan key by key, as the derived decoders do: a repeated
/// key is refused (`duplicate field`) instead of the last one winning, and
/// each value is decoded straight into its type, so the same holds inside
/// `pty`.
struct StdioPlanVisitor;

impl<'de> serde::de::Visitor<'de> for StdioPlanVisitor {
    type Value = StdioPlan;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("stdio as {\"stdin\",\"stdout\",\"stderr\"} or {\"pty\"}")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<StdioPlan, A::Error> {
        use serde::de::Error as _;
        let mut pty: Option<PtySize> = None;
        let mut modes: [Option<StdioMode>; 3] = [None, None, None];
        while let Some(key) = map.next_key::<String>()? {
            let Some(index) = STDIO_KEYS.iter().position(|name| *name == key.as_str()) else {
                return Err(A::Error::unknown_field(&key, STDIO_KEYS));
            };
            let name = STDIO_KEYS[index];
            if index == 3 {
                if pty.is_some() {
                    return Err(A::Error::duplicate_field(name));
                }
                pty = Some(map.next_value()?);
            } else {
                if modes[index].is_some() {
                    return Err(A::Error::duplicate_field(name));
                }
                modes[index] = Some(map.next_value()?);
            }
        }
        // Exactly one of the two key sets, nothing else: `{"pty":…,
        // "stdin":"null"}` is as malformed as an unknown key.
        match (pty, modes) {
            (Some(size), [None, None, None]) => Ok(StdioPlan::pty(size)),
            (None, [Some(stdin), Some(stdout), Some(stderr)]) => Ok(StdioPlan {
                stdin,
                stdout,
                stderr,
            }),
            _ => Err(A::Error::custom(
                "stdio is {\"stdin\",\"stdout\",\"stderr\"} or {\"pty\"}",
            )),
        }
    }
}

/// Mechanisms that must be enforced. `andromedad` sets every mechanism the
/// handshake reported as available, so a mechanism that fails at launch
/// fails closed instead of silently degrading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirements {
    pub landlock: bool,
    pub seccomp: bool,
    pub cgroup: bool,
}

/// `spawn` (T06 §4.3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnRequest {
    pub spawn_id: SpawnId,
    pub kind: SpawnKind,
    pub account: Account,
    pub profile: ProfileName,
    /// Absolute path, or a name resolved against `env.PATH` by the launcher.
    pub program: String,
    pub args: Vec<String>,
    /// The final environment. Neither the helper nor the launcher adds or
    /// removes entries.
    pub env: BTreeMap<String, String>,
    pub cwd: PathBuf,
    pub write_roots: Vec<PathBuf>,
    pub hidden_paths: Vec<PathBuf>,
    pub network: NetworkNeed,
    pub limits: SpawnLimits,
    pub stdio: StdioPlan,
    pub on_disconnect: OnDisconnect,
    pub require: Requirements,
    pub label: String,
}

impl SpawnRequest {
    /// `sha256_hex("andromeda.launch.v1\n" + canonical_json(request))`, where
    /// the request is serialized without its `type` tag. `andromedad`, the
    /// helper and the launcher compute it independently and must agree.
    ///
    /// # Errors
    /// Fails only when a path is not valid UTF-8 and so cannot be serialized.
    pub fn launch_digest(&self) -> Result<String, serde_json::Error> {
        let value = serde_json::to_value(self)?;
        let mut hasher = Sha256::new();
        hasher.update(LAUNCH_DIGEST_DOMAIN.as_bytes());
        hasher.update(b"\n");
        hasher.update(canonical_json::to_string(&value).as_bytes());
        Ok(hex::encode(&hasher.finalize()))
    }
}

/// `capabilities`: return the cached report, or rerun the selfcheck first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesQuery {
    #[serde(default)]
    pub refresh: bool,
}

/// `kill_all` (T06 §4.12.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillAll {
    pub accounts: Vec<Account>,
    pub block_new: bool,
}

/// `unblock`: lift a `kill_all{block_new: true}` freeze.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unblock {
    pub accounts: Vec<Account>,
}

/// `attach`: reclaim a detached service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attach {
    pub spawn_id: SpawnId,
}

/// `signal` on a process connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalRequest {
    pub signal: Signal,
    #[serde(default)]
    pub target: SignalTarget,
}

/// Control messages from `andromedad` to the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    Hello(Hello),
    Capabilities(CapabilitiesQuery),
    List {},
    KillAll(KillAll),
    Unblock(Unblock),
    Ping {},
    Spawn(Box<SpawnRequest>),
    Attach(Attach),
    /// The root apt channel (§4.4.3), in place of `spawn`.
    Apt(Box<AptRequest>),
    Signal(SignalRequest),
    /// New size of the terminal of a process connection whose `spawn`
    /// asked for one (T06-18): `{"type":"resize","rows":…,"cols":…}`.
    Resize(PtySize),
    /// Hang that terminal up, as when the client leaves, but keep the
    /// connection for the `exit` (T06-18: the output budget is used up).
    Hangup {},
}

// ---------------------------------------------------------------------------
// Helper → client
// ---------------------------------------------------------------------------

/// Identification of the running helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperInfo {
    pub version: String,
    pub pid: u32,
    /// Random per helper start; changes when the helper restarts.
    pub boot_id: String,
}

/// `hello_ok`. Only control connections receive the capability report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloOk {
    pub protocol: u32,
    pub helper: HelperInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Box<HelperCapabilities>>,
}

/// The kernel account as resolved from the account database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelAccountInfo {
    pub name: String,
    pub uid: u32,
}

/// A spawnable account as resolved from the account database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnAccountInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountsReport {
    pub kernel: KernelAccountInfo,
    pub harness: SpawnAccountInfo,
    pub tool: SpawnAccountInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsReport {
    /// Lowercase capability names without the `CAP_` prefix.
    pub effective: Vec<String>,
    pub dropped_after_startup: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LandlockReport {
    /// `None` when the kernel does not support Landlock.
    pub abi: Option<u8>,
    pub fs: bool,
    pub net: bool,
    pub scopes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeccompReport {
    pub available: bool,
    /// Filters inherited from the environment (for example the container runtime).
    pub preexisting_filters: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupReport {
    /// `Some(2)` for cgroup v2, `Some(1)` for v1 or hybrid, `None` when absent.
    pub version: Option<u8>,
    pub delegated: bool,
    /// Delegated: the base of the spawn tree (`<base>/{supervisor,lisa,
    /// exec,services}`). Not delegated: the helper's own cgroup, where
    /// spawns stay with everything else started there (`/sys/fs/cgroup`,
    /// the root, in a default container); never a spawn root then.
    /// `None` off a cgroup v2 hierarchy.
    pub base: Option<PathBuf>,
    pub controllers: Vec<String>,
    pub kill: bool,
    pub exec_pool_memory_max_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressFilterReport {
    pub installed: bool,
    pub mechanism: Option<String>,
    pub verified_at: Option<DateTime<Utc>>,
}

impl EgressFilterReport {
    /// Whether the filter counts as present: loaded and read back. The
    /// helper picks the seccomp tier and the Landlock ports from this, and
    /// `andromedad` claims kernel enforcement from it, so the two never
    /// disagree about an unverified filter (T06 §4.9.2).
    #[must_use]
    pub const fn in_effect(&self) -> bool {
        self.installed && self.verified_at.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespacesReport {
    pub user: bool,
    pub mount: bool,
    pub network: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelftestResult {
    pub ok: bool,
    /// Names of failed checks (T06 §4.5.4).
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelftestReport {
    pub tool: SelftestResult,
    pub harness: SelftestResult,
    /// The root apt channel's selfcheck; absent while it is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_manager: Option<SelftestResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperLimits {
    pub max_live_spawns: u32,
    pub spawn_rate_per_second: u32,
}

/// The handshake capability report (T06 §4.3.3). `andromedad` converts it
/// into T07's `SandboxFacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperCapabilities {
    /// `linux-landlock` or `linux-uid`.
    pub backend: String,
    pub kernel_release: Option<String>,
    pub accounts: AccountsReport,
    pub uid_separation: bool,
    pub caps: CapsReport,
    pub no_new_privs: bool,
    pub landlock: LandlockReport,
    pub seccomp: SeccompReport,
    pub cgroup: CgroupReport,
    pub egress_filter: EgressFilterReport,
    pub namespaces: NamespacesReport,
    /// The root apt channel: its configured mode and whether it can run
    /// (§4.4.3).
    pub root_package_manager: PackageManagerReport,
    pub selftest: SelftestReport,
    pub limits: HelperLimits,
}

/// Resource limits the launcher set, in the units of `setrlimit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedRlimits {
    pub core: u64,
    pub nofile: u64,
    pub cpu: Option<u64>,
    pub nproc: Option<u64>,
    #[serde(rename = "as")]
    pub address_space: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedLandlock {
    pub status: LandlockStatus,
    pub abi: Option<u8>,
    pub rules: u32,
    pub net: bool,
    pub scopes: Vec<String>,
    /// Subtrees left ungranted because their children could not be listed.
    pub skipped: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedSeccomp {
    pub policy: String,
    pub inet: InetRule,
}

/// What the launcher actually enforced before `execve` (T06 §4.5.3). This
/// is the only input of the isolation attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Applied {
    pub spawn_id: SpawnId,
    pub launch_digest: String,
    pub program_resolved: String,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub no_new_privs: bool,
    pub rlimits: AppliedRlimits,
    pub landlock: AppliedLandlock,
    /// `None` when no filter was installed.
    pub seccomp: Option<AppliedSeccomp>,
    pub cgroup: bool,
    pub hidden_ok: bool,
    /// Capabilities the target holds, lowercase without `CAP_`: empty for
    /// every spawn, the package-manager set for an apt phase (§4.4.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caps: Vec<String>,
    /// The mount and PID namespace an apt phase ran in (T06-18); absent
    /// for every spawn and for an apt phase under detection only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_ns: Option<AppliedMountNs>,
}

/// `spawned`: the launcher process exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spawned {
    pub spawn_id: SpawnId,
    pub pid: u32,
    pub cgroup: Option<PathBuf>,
    pub launch_digest: String,
}

/// `started`: `execve` succeeded with the recorded restrictions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Started {
    pub spawn_id: SpawnId,
    pub program_resolved: String,
    pub applied: Box<Applied>,
    pub launch_digest: String,
}

/// `spawn_failed`: a launcher step failed; the target never ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnFailed {
    pub spawn_id: SpawnId,
    pub step: String,
    pub errno: Option<i32>,
    pub message: String,
    /// 125 (launcher failure), 126 (not executable) or 127 (not found).
    pub exit_code: u8,
}

/// Resource usage read from the cgroup. All fields are `None` without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitUsage {
    pub cpu_user_ms: Option<u64>,
    pub cpu_sys_ms: Option<u64>,
    pub memory_peak_bytes: Option<u64>,
}

/// `exit`: the main process ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exit {
    pub spawn_id: SpawnId,
    pub exit_code: Option<i32>,
    /// Name of the terminating signal without the `SIG` prefix, such as `KILL` or `SEGV`.
    pub signal: Option<String>,
    pub usage: ExitUsage,
    pub oom_kill: bool,
    pub leftovers_killed: u32,
    /// The helper's own wall-clock backstop fired.
    pub backstop: bool,
}

/// One row of `list_ok`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveSpawn {
    pub spawn_id: SpawnId,
    pub label: String,
    pub kind: SpawnKind,
    pub account: Account,
    pub pid: u32,
    pub state: SpawnState,
    pub started_at: DateTime<Utc>,
    pub attached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListOk {
    pub spawns: Vec<LiveSpawn>,
}

/// `kill_all_ok` (T06 §4.12.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillAllOk {
    pub accounts: Vec<Account>,
    pub killed_spawns: u32,
    /// `None` when `/proc` cannot show the accounts' processes (not
    /// readable, or mounted with `hidepid`): unknown, not zero.
    pub swept_pids: Option<u32>,
    /// `None` as for `swept_pids`.
    pub remaining: Option<u32>,
    pub blocked: bool,
}

/// `attached`: the connection now owns a detached service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attached {
    pub spawn_id: SpawnId,
    pub pid: u32,
    pub state: SpawnState,
}

/// `capabilities_ok` and `capabilities_changed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesUpdate {
    pub capabilities: Box<HelperCapabilities>,
}

/// `error`. The helper closes the connection after sending it, except for
/// `already_attached` and `not_found` answers to `attach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorMessage {
    pub code: ErrorCode,
    /// Validation rule number such as `H6`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub message: String,
}

/// `pty_written` (T06-18): one keyboard input frame of `bytes` bytes was
/// written to the terminal in full, in the order sent. Only on a process
/// connection with a terminal; the client keeps at most
/// [`PTY_INPUT_WINDOW`] frames unanswered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtyWritten {
    pub bytes: u32,
}

/// Control messages from the helper to `andromedad`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperMessage {
    HelloOk(HelloOk),
    CapabilitiesOk(CapabilitiesUpdate),
    CapabilitiesChanged(CapabilitiesUpdate),
    Pong {},
    Ok {},
    ListOk(ListOk),
    KillAllOk(KillAllOk),
    Spawned(Spawned),
    Started(Started),
    SpawnFailed(SpawnFailed),
    Exit(Exit),
    Attached(Attached),
    AptPhase(AptPhaseStarted),
    AptDone(Box<AptDone>),
    PtyWritten(PtyWritten),
    Error(ErrorMessage),
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

pub(crate) const CLIENT_TYPES: &[&str] = &[
    "hello",
    "capabilities",
    "list",
    "kill_all",
    "unblock",
    "ping",
    "spawn",
    "attach",
    "apt",
    "signal",
    "resize",
    "hangup",
];
pub(crate) const HELPER_TYPES: &[&str] = &[
    "hello_ok",
    "capabilities_ok",
    "capabilities_changed",
    "pong",
    "ok",
    "list_ok",
    "kill_all_ok",
    "spawned",
    "started",
    "spawn_failed",
    "exit",
    "attached",
    "apt_phase",
    "apt_done",
    "pty_written",
    "error",
];

/// A control payload that cannot be accepted, with the wire code to answer.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {message}")]
pub struct DecodeError {
    pub code: ErrorCode,
    pub message: String,
}

impl DecodeError {
    /// The `error` message to send before closing.
    #[must_use]
    pub fn to_message(&self) -> ErrorMessage {
        ErrorMessage {
            code: self.code,
            rule: Some("H1".to_owned()),
            message: self.message.clone(),
        }
    }
}

fn decode<T: for<'de> Deserialize<'de>>(
    text: &str,
    own: &[&str],
    other: &[&str],
) -> Result<T, DecodeError> {
    // A message type that belongs to the opposite direction is a framing
    // violation; everything else that fails to decode is a bad request.
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(text)
        && let Some(serde_json::Value::String(kind)) = map.get("type")
        && other.contains(&kind.as_str())
        && !own.contains(&kind.as_str())
    {
        return Err(DecodeError {
            code: ErrorCode::BadFrame,
            message: format!("message type {kind:?} may not travel in this direction"),
        });
    }
    serde_json::from_str(text).map_err(|err| DecodeError {
        code: ErrorCode::InvalidRequest,
        message: err.to_string(),
    })
}

impl ClientMessage {
    /// Decode a control payload received by the helper.
    ///
    /// # Errors
    /// `bad_frame` for a helper-to-client message type; `invalid_request`
    /// for malformed JSON, unknown types or fields, and invalid values.
    pub fn decode(text: &str) -> Result<Self, DecodeError> {
        decode(text, CLIENT_TYPES, HELPER_TYPES)
    }

    /// Encode as a control frame.
    ///
    /// # Errors
    /// Fails when a path is not UTF-8 or the encoding exceeds the frame limit.
    pub fn to_frame(&self) -> Result<Frame, EncodeError> {
        to_frame(self)
    }

    /// The wire `type` of this message.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Hello(_) => "hello",
            Self::Capabilities(_) => "capabilities",
            Self::List {} => "list",
            Self::KillAll(_) => "kill_all",
            Self::Unblock(_) => "unblock",
            Self::Ping {} => "ping",
            Self::Spawn(_) => "spawn",
            Self::Attach(_) => "attach",
            Self::Apt(_) => "apt",
            Self::Signal(_) => "signal",
            Self::Resize(_) => "resize",
            Self::Hangup {} => "hangup",
        }
    }
}

impl HelperMessage {
    /// Decode a control payload received by `andromedad`.
    ///
    /// # Errors
    /// `bad_frame` for a client-to-helper message type; `invalid_request`
    /// for anything else that does not decode.
    pub fn decode(text: &str) -> Result<Self, DecodeError> {
        decode(text, HELPER_TYPES, CLIENT_TYPES)
    }

    /// Encode as a control frame.
    ///
    /// # Errors
    /// Fails when a path is not UTF-8 or the encoding exceeds the frame limit.
    pub fn to_frame(&self) -> Result<Frame, EncodeError> {
        to_frame(self)
    }

    /// Build an `error` message.
    #[must_use]
    pub fn error(code: ErrorCode, rule: Option<&str>, message: impl Into<String>) -> Self {
        Self::Error(ErrorMessage {
            code,
            rule: rule.map(str::to_owned),
            message: message.into(),
        })
    }
}

/// A control message that cannot be put on the wire.
#[derive(Debug, Error)]
pub enum EncodeError {
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("control message of {0} bytes exceeds the frame limit")]
    TooLarge(usize),
}

fn to_frame<T: Serialize>(message: &T) -> Result<Frame, EncodeError> {
    let text = serde_json::to_string(message)?;
    if text.len() > MAX_CONTROL_PAYLOAD {
        return Err(EncodeError::TooLarge(text.len()));
    }
    Ok(Frame::Control(text))
}

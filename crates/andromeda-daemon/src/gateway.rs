//! Startup steps 10 and 11 (T04 §4.3; T05 §4.6–§4.10; T04-4): the model
//! gateway on `[listen] gateway`, the egress proxy on the same listener
//! (T06 §4.9.3), and LISA's gateway token.
//!
//! - **Step 10** ([`ModelGateway::start`]) binds the listener
//!   (`gateway_bind`, 69, when it cannot) and builds the request pipeline:
//!   `Upstream` (the system roots, or `[gateway] ca_bundle`) inside
//!   `Metering` (T03's ledger through [`KernelLedger`], the current
//!   generation's `harness.toml` budgets) with the audit pipe over T03's
//!   audit log ([`KernelAudit`]). Requests that are not origin-form
//!   (`CONNECT`, absolute URIs) go to T06's egress proxy ([`EgressHandoff`],
//!   [`RulesEgress`]). `Booted::serve` serves the listener once the control
//!   socket is bound, before step 13 starts LISA, stops accepting with the
//!   control socket at shutdown, and drains the ledger and audit queues
//!   before `daemon.stopping`.
//! - **Step 11** happens before every start of `lisa` ([`LisaTokens`],
//!   step 13's `LisaEnvSource`): LISA's previous tokens are revoked, a new
//!   one is issued bound to the harness account, and T05's `LisaModelEnv`
//!   is resolved with it, together with the kernel secret `lisa_web_token`.
//!   An error refuses that start of `lisa` and never the kernel's: F07
//!   lists no failure code for step 11. Each scheduled run (step 14's
//!   `RunEnvSource`) gets a `heartbeat` token of its own: the run's budget,
//!   its wall time as expiry, its session recorded, revoked when it ends.
//!
//! Not wired yet, and closed until it is: mode A (`Metering::with_sessions`,
//! T05-16), so every model request is unattributed; `EgressGrant::Live`
//! (decided from the current generation and live envelopes), refused until
//! step 7 issues the `harness-*` and `svc-*` credentials; reloads (T04-11).

use std::collections::BTreeMap;
use std::future::Future;
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use andromeda_core::{Budget, GenerationId, HostPattern, Paths, Principal, SessionId, Usage};
use andromeda_executor::egress::{
    CredentialKind, CredentialTable, Decision, EgressGrant, EgressPolicy, EgressProxy, Holder,
    Route, route,
};
use andromeda_gateway::audit::{
    AuditEntry, AuditError, AuditFuture, AuditPipe, GatewayAudit, clip,
};
use andromeda_gateway::meter::{
    Attribution, Budgets, LedgerError, LedgerFuture, LedgerKey, Metering, ModelUsageRecord,
    UsageBy, UsageLedger, UsageQuery, UsageRow,
};
use andromeda_gateway::probe::{ProbeResult, Prober};
use andromeda_gateway::proxy::{ConnectionSlot, Forward, Gateway, GatewayParts, Handoff};
use andromeda_gateway::registry::{CompiledModels, Finding, LisaModelEnv};
use andromeda_gateway::secrets::api::{ApiError, Reply};
use andromeda_gateway::upstream::{
    Client, Roots, StopSwitch, SystemResolver, TappedForward, Upstream,
};
use andromeda_gateway::{GatewayConfig, GatewayDeploy, SecretStore, TokenLabel, TokenStore};
use andromeda_harness::manifest::harness::{BudgetWindow, HarnessToml};
use andromeda_policy::{
    EgressDecision, RuleSet, decide_egress, denied_address, generation_egress_hosts,
    harness_egress_hosts,
};
use andromeda_runtime::sessions::{ContextSnapshot, KernelContext};
use andromeda_runtime::usage::{self, Reservation, Source};
use andromeda_runtime::{AuditEvent, AuditLog, Durability, UsageStore};
use chrono::{DateTime, Utc};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::config::DeploymentConfig;
use crate::startup::{StartupFailure, Step};
pub use crate::supervisor::BoxFut;

/// LISA's environment for one start (T11 §4.2.3): T05's `LisaModelEnv`
/// resolved with a token issued for this start, and the kernel secret
/// `lisa_web_token`. `Debug` shows the names only: the values hold the
/// gateway token.
#[derive(Clone, PartialEq, Eq)]
pub struct LisaEnv {
    pub set: Vec<(String, String)>,
    pub unset: Vec<String>,
    pub web_token: String,
}

impl std::fmt::Debug for LisaEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.set.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("LisaEnv")
            .field("set", &names)
            .field("unset", &self.unset)
            .finish_non_exhaustive()
    }
}

/// Why [`LisaEnvSource::for_next_start`] gave no environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LisaEnvError {
    /// A wait (no gateway, an emergency stop, a full disk): that start
    /// waits at the longest backoff and is not counted as a crash.
    Unavailable(String),
    /// Something that will not fix itself (a corrupt `lisa_web_token`, a
    /// token file the kernel account cannot write): a counted failure,
    /// which for `lisa` ends in `failed` and safe mode.
    Broken(String),
}

impl std::fmt::Display for LisaEnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(why) | Self::Broken(why) => f.write_str(why),
        }
    }
}

impl LisaEnvError {
    /// An I/O error: a wait when it may pass by itself (space, a busy or
    /// interrupted call), broken otherwise (permissions, a damaged file).
    fn io(error: &std::io::Error, what: String) -> Self {
        use std::io::ErrorKind as K;
        match error.kind() {
            K::StorageFull
            | K::QuotaExceeded
            | K::Interrupted
            | K::WouldBlock
            | K::TimedOut
            | K::ResourceBusy => Self::Unavailable(what),
            _ => Self::Broken(what),
        }
    }

    /// A token store error, as [`LisaEnvError::io`] for its I/O.
    fn secret(error: &andromeda_gateway::SecretError, what: &str) -> Self {
        let shown = format!("{what}: {error}");
        match error {
            andromeda_gateway::SecretError::Io { source, .. } => Self::io(source, shown),
            _ => Self::Broken(shown),
        }
    }
}

/// Steps 10–11's part for step 13.
pub trait LisaEnvSource: Send + Sync + 'static {
    /// Before **every** start of `lisa`: a new gateway token (the previous
    /// one revoked) and the model environment resolved with it.
    ///
    /// # Errors
    /// [`LisaEnvError::Unavailable`]: the gateway cannot issue one now and
    /// that start waits (not a crash). [`LisaEnvError::Broken`]: it never
    /// will as things are (a counted failure).
    fn for_next_start(&self) -> BoxFut<'_, Result<LisaEnv, LisaEnvError>>;

    /// LISA stopped, failed or is held (T11 §4.2.2): revoke the token the
    /// last [`LisaEnvSource::for_next_start`] issued. Idempotent; called
    /// after every attempt, also when none was issued.
    ///
    /// # Errors
    /// The revocation could not be recorded.
    fn revoke(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// One scheduled run's model environment (T04 §4.7, T11 §4.3): LISA's
/// `LisaModelEnv` resolved with a `heartbeat` token issued for this run.
/// `Debug` shows the names and the token's id only.
#[derive(Clone, PartialEq, Eq)]
pub struct RunEnv {
    pub set: Vec<(String, String)>,
    pub unset: Vec<String>,
    /// The token's id, for [`RunEnvSource::end_run`]. Not the secret.
    pub token: Uuid,
}

impl std::fmt::Debug for RunEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.set.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("RunEnv")
            .field("set", &names)
            .field("unset", &self.unset)
            .field("token", &self.token)
            .finish()
    }
}

/// Steps 10–11's part for the scheduler (step 14, T04-9).
pub trait RunEnvSource: Send + Sync + 'static {
    /// A `heartbeat` token for one run of a schedule: the run's `session`
    /// is the only one it may name, `budget` (the manifest's `[budget]`)
    /// limits it on top of the session's, and it expires after `ttl` (the
    /// run's wall time). LISA's model environment resolved with it.
    ///
    /// # Errors
    /// The gateway cannot issue one now (an emergency stop, the token file
    /// unwritable, a zero or out-of-range `ttl`): that run is skipped.
    fn for_run(
        &self,
        session: SessionId,
        budget: Option<Budget>,
        ttl: Duration,
    ) -> BoxFut<'_, Result<RunEnv, String>>;

    /// The run ended: revoke its token. Idempotent.
    ///
    /// # Errors
    /// The revocation could not be written; the token is revoked in memory
    /// anyway and expires with its `ttl`.
    fn end_run(&self, token: Uuid) -> BoxFut<'_, Result<(), String>>;
}

/// No gateway, so LISA does not start and no run gets a token (tests).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoGateway;

impl LisaEnvSource for NoGateway {
    fn for_next_start(&self) -> BoxFut<'_, Result<LisaEnv, LisaEnvError>> {
        Box::pin(async {
            Err(LisaEnvError::Unavailable(
                "the model gateway is not started (steps 10–11)".into(),
            ))
        })
    }
}

impl RunEnvSource for NoGateway {
    fn for_run(
        &self,
        _: SessionId,
        _: Option<Budget>,
        _: Duration,
    ) -> BoxFut<'_, Result<RunEnv, String>> {
        Box::pin(async { Err("the model gateway is not started (steps 10–11)".into()) })
    }

    fn end_run(&self, _: Uuid) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// Steps 10–11's result for steps 13 and 14: [`LisaTokens`] before every
/// start of `lisa` and every scheduled run.
#[derive(Clone)]
pub struct GatewayStart {
    pub lisa: Arc<dyn LisaEnvSource>,
    pub runs: Arc<dyn RunEnvSource>,
}

impl std::fmt::Debug for GatewayStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayStart").finish_non_exhaustive()
    }
}

impl GatewayStart {
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            lisa: Arc::new(NoGateway),
            runs: Arc::new(NoGateway),
        }
    }
}

/// The kernel secret LISA's web interface checks (T11 §4.2.3), under
/// `kernel/secrets/`: 64 lowercase hex characters and a newline, 0600.
pub const WEB_TOKEN_FILE: &str = "lisa_web_token";

/// How long shutdown waits for the gateway's queued usage records, and
/// then for its queued audit records.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(2);

/// T05's ledger over T03's `UsageStore` (T05 §4.8.4).
pub struct KernelLedger(pub UsageStore);

impl UsageLedger for KernelLedger {
    fn record_model(&self, record: ModelUsageRecord) -> LedgerFuture<'_> {
        let (session, grant, principal) = match &record.attribution {
            Attribution::Unattributed { label } => (
                None,
                None,
                // A probe is the gateway's own request (T05 §4.11.3).
                if *label == TokenLabel::Probe {
                    Principal::Kernel
                } else {
                    Principal::Harness
                },
            ),
            // Mode A (T05-16): T03 keeps one grant per record.
            Attribution::Session {
                session, grants, ..
            } => (Some(*session), grants.first().copied(), Principal::Harness),
            // A kind this build does not know: counted, unattributed.
            _ => (None, None, Principal::Harness),
        };
        let charge = Reservation {
            session,
            grant,
            principal,
            source: Source::Model,
            origin: record.origin,
            provider: Some(record.provider),
            model: record.model,
            usage: record.usage,
            unpriced: record.unpriced,
        };
        let at = record.at;
        Box::pin(async move {
            self.0
                .record(charge, at)
                .await
                .map_err(|e| LedgerError(e.to_string()))
        })
    }

    fn totals(&self, keys: &[LedgerKey]) -> Vec<Usage> {
        let keys: Vec<usage::LedgerKey> = keys
            .iter()
            .map(|key| match key {
                LedgerKey::Day(day) => usage::LedgerKey::Day(*day),
                LedgerKey::Month { year, month } => usage::LedgerKey::Month {
                    year: *year,
                    month: *month,
                },
                LedgerKey::UnattributedDay(day) => usage::LedgerKey::UnattributedDay(*day),
                LedgerKey::OriginDay(origin, day) => {
                    usage::LedgerKey::OriginDay(origin.clone(), *day)
                }
            })
            .collect();
        self.0.totals(&keys)
    }

    fn query(&self, query: &UsageQuery) -> Result<Vec<UsageRow>, LedgerError> {
        usage_rows(&self.0, query)
    }

    /// T03's hourly buckets have no session (v0.2.0).
    fn records_sessions(&self) -> bool {
        false
    }
}

/// The longest window `usage_rows` walks, day by day.
pub const MAX_USAGE_DAYS: i64 = 400;

/// Why `usage_rows` refuses a question by session: v0.2.0 does not record
/// per-session usage history (T03's buckets have no session; recording it
/// is a v0.2.x item). `KernelLedger::records_sessions` says so, so
/// `GET /v2/usage` answers such a question 400
/// `per_session_usage_not_recorded` before it asks (coordinator,
/// 2026-12-14; ADR 0007); this refusal stays as the ledger's own guard.
const PER_SESSION_NOT_RECORDED: &str =
    "per-session usage is not recorded in this version (the ledger keeps hourly totals only)";

/// `GET /v2/usage`'s rows from T03's hourly buckets (T05 §4.8.4): model
/// requests whose hour starts in `since..until`. The buckets hold `Usage`
/// only, so `failed`, the cache counts and `estimated_requests` stay
/// `None`. They have no session: by session is not answered from them.
fn usage_rows(store: &UsageStore, query: &UsageQuery) -> Result<Vec<UsageRow>, LedgerError> {
    if query.by == UsageBy::Session || query.session.is_some() {
        return Err(LedgerError(PER_SESSION_NOT_RECORDED.into()));
    }
    let mut rows: BTreeMap<BTreeMap<String, String>, UsageRow> = BTreeMap::new();
    let last = query.until.date_naive();
    let mut day = query.since.date_naive();
    if (last - day).num_days() > MAX_USAGE_DAYS {
        return Err(LedgerError(format!(
            "a usage window is at most {MAX_USAGE_DAYS} days"
        )));
    }
    while day <= last {
        let totals = store.day(day);
        for (key, used) in totals.hours {
            let unpriced = totals.unpriced.get(&key).copied().unwrap_or(0);
            let Some(start) = day.and_hms_opt(u32::from(key.hour), 0, 0) else {
                continue;
            };
            let start = start.and_utc();
            if key.source != Source::Model || start < query.since || start >= query.until {
                continue;
            }
            let provider = key.provider.unwrap_or_default();
            let group: BTreeMap<String, String> = match query.by {
                UsageBy::Provider => [("provider".to_owned(), provider)].into(),
                UsageBy::Model => {
                    let mut group = BTreeMap::from([("provider".to_owned(), provider)]);
                    if let Some(model) = key.model {
                        group.insert("model".to_owned(), model);
                    }
                    group
                }
                UsageBy::Day | UsageBy::Session => [("day".to_owned(), day.to_string())].into(),
            };
            let row = rows.entry(group.clone()).or_insert_with(|| UsageRow {
                key: group,
                // T03's hourly buckets count it.
                unpriced_requests: Some(0),
                ..UsageRow::default()
            });
            row.unpriced_requests = row.unpriced_requests.map(|n| n.saturating_add(unpriced));
            row.requests = row.requests.saturating_add(used.requests);
            row.tokens_in = row.tokens_in.saturating_add(used.tokens_in);
            row.tokens_out = row.tokens_out.saturating_add(used.tokens_out);
            row.cost_usd_micros = row.cost_usd_micros.saturating_add(used.cost_usd_micros);
        }
        let Some(next) = day.succ_opt() else {
            break;
        };
        day = next;
    }
    Ok(rows.into_values().collect())
}

/// The gateway's audit records through T03's audit log. `model.request`
/// is batched, anything else (`budget.exceeded`) synced (T03 §4.9).
pub struct KernelAudit(pub AuditLog);

impl GatewayAudit for KernelAudit {
    fn record(&self, entry: AuditEntry) -> AuditFuture<'_> {
        let durability = if entry.kind == "model.request" {
            Durability::Batched
        } else {
            Durability::Sync
        };
        let mut event = AuditEvent::new(entry.kind, entry.principal, entry.summary);
        event.session = entry.session;
        event.data = entry.data;
        Box::pin(async move {
            self.0
                .append(event, durability, Utc::now())
                .await
                .map(|_| ())
                .map_err(|e| AuditError(e.to_string()))
        })
    }
}

/// T02's answer for one proxied connection (T06 §4.9.3): `deny_host` of
/// Ring 0 and Ring 1, then the credential's grant. The rules are the ones
/// in force in the kernel context at each connection, so a reload's new
/// `deny_host` holds for the next connection (T04-11, #340 review): a copy
/// taken at step 10 would let a tightening go silently unenforced.
pub struct RulesEgress {
    context: Arc<dyn KernelContext>,
    harness: Option<HarnessEgress>,
}

impl RulesEgress {
    /// Without LISA's list: a `harness-*` `Live` grant is refused
    /// ([`LIVE_GRANT_PENDING`]).
    #[must_use]
    pub fn new(context: Arc<dyn KernelContext>) -> Self {
        Self {
            context,
            harness: None,
        }
    }

    /// With what LISA's `harness-*` `Live` list is built from.
    #[must_use]
    pub fn with_harness(mut self, harness: HarnessEgress) -> Self {
        self.harness = Some(harness);
        self
    }

    fn rules(&self) -> Arc<RuleSet> {
        Arc::clone(&self.context.snapshot().rules)
    }
}

/// What LISA's `harness-*` list may add from the session envelopes. In
/// v0.2.0 it adds nothing ([`NoApproved`], release item 56): LISA has one
/// proxy credential for every session, so a union of the live envelopes'
/// `Approval` grants would open a host approved in one session to all of
/// LISA's traffic. The target is per-session scoping (ADR 0014, v0.2.x).
pub trait ApprovedNetwork: Send + Sync {
    fn approved_network(&self, now: DateTime<Utc>) -> Arc<[(HostPattern, Option<u16>)]>;
}

/// v0.2.0's: no envelope grant, so LISA's list is the generation's part
/// alone; an approved `Network` grant reaches only executions (`exec-*`).
pub struct NoApproved;

impl ApprovedNetwork for NoApproved {
    fn approved_network(&self, _: DateTime<Utc>) -> Arc<[(HostPattern, Option<u16>)]> {
        Arc::from(Vec::new())
    }
}

/// What LISA's `harness-*` `Live` list is built from (T06 §4.9.3): T02's
/// `harness_egress_hosts` over the current generation's manifest hosts
/// (T08 V9 `generation_hosts`: provider upstreams, channels, tools'
/// `requires.network`, HTTP MCP servers; read once per generation) and the
/// posture, plus what [`ApprovedNetwork`] adds (nothing in v0.2.0).
pub struct HarnessEgress {
    paths: Paths,
    secrets: Arc<SecretStore>,
    approved: Arc<dyn ApprovedNetwork>,
    manifest: Mutex<Option<(GenerationId, Arc<Vec<HostPattern>>)>>,
}

impl HarnessEgress {
    #[must_use]
    pub fn new(
        paths: Paths,
        secrets: Arc<SecretStore>,
        approved: Arc<dyn ApprovedNetwork>,
    ) -> Self {
        Self {
            paths,
            secrets,
            approved,
            manifest: Mutex::new(None),
        }
    }

    /// The generation's declared hosts, read once per generation.
    fn manifest(&self, generation: GenerationId) -> Result<Arc<Vec<HostPattern>>, String> {
        if let Some((cached, hosts)) =
            &*self.manifest.lock().unwrap_or_else(PoisonError::into_inner)
            && *cached == generation
        {
            return Ok(Arc::clone(hosts));
        }
        let store = andromeda_harness::store::GenerationStore::open(&self.paths.generations_dir())
            .map_err(|e| e.to_string())?;
        let builtin = std::fs::read_to_string(self.paths.builtin_providers())
            .map_err(|e| format!("{}: {e}", self.paths.builtin_providers().display()))?;
        let models = crate::change_routes::Models {
            builtin: &builtin,
            secrets: &self.secrets,
        };
        let hosts = Arc::new(
            andromeda_harness::change::generation_hosts(
                &store,
                &andromeda_harness::view::Layout::of(&self.paths),
                generation,
                &models,
                &andromeda_harness::change::ChannelUrls,
            )
            .map_err(|e| e.to_string())?,
        );
        *self.manifest.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((generation, Arc::clone(&hosts)));
        Ok(hosts)
    }

    /// LISA's list now, in the allowlist's string form.
    fn list(&self, snapshot: &ContextSnapshot) -> Result<Vec<String>, String> {
        let manifest = self.manifest(snapshot.generation)?;
        let mut hosts = harness_egress_hosts(&snapshot.rules, snapshot.posture.kind, &manifest);
        for (pattern, port) in self.approved.approved_network(Utc::now()).iter() {
            if let Some(text) = allowlist_entry(pattern, *port)
                && !hosts.contains(&text)
            {
                hosts.push(text);
            }
        }
        Ok(hosts)
    }
}

/// A host pattern in the egress allowlist's string form (T02 `egress`):
/// `host` or `.suffix`, with `:port` (an IPv6 literal in brackets) when only
/// that port is allowed.
fn allowlist_entry(pattern: &HostPattern, port: Option<u16>) -> Option<String> {
    let wire = serde_json::to_value(pattern).ok()?;
    let host = wire.get("host").or_else(|| wire.get("suffix"))?.as_str()?;
    Some(match port {
        Some(port) if host.contains(':') => format!("[{host}]:{port}"),
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// The rule a `Live` grant of LISA's (`harness-*`) is refused by when this
/// kernel has no list for it ([`RulesEgress::new`] alone).
pub const LIVE_GRANT_PENDING: &str = "live_grant_pending";

/// The rule LISA's `Live` grant is refused by when its generation's hosts
/// cannot be read (fail closed).
pub const HARNESS_HOSTS_UNKNOWN: &str = "harness_hosts_unknown";

impl EgressPolicy for RulesEgress {
    /// T06 §4.9.3's table: a snapshot (`Hosts`, `HostsOnPorts`) as issued;
    /// `full` any host; `Live` decided now from the rules in force: an
    /// operator's or the kernel's execution (`exec-*`) and a tool service
    /// (`svc-*`) reach the current generation's `[[egress]]` entries that
    /// need no confirmation (T02 `generation_egress_hosts`: nobody can
    /// confirm a proxied connection). `deny_host` and the forbidden address
    /// ranges come first in every case.
    fn decide(&self, holder: &Holder, host: &str, port: u16) -> Decision {
        let snapshot = self.context.snapshot();
        let rules = Arc::clone(&snapshot.rules);
        let live;
        let allowed = match &holder.grant {
            EgressGrant::Hosts(hosts) | EgressGrant::HostsOnPorts { hosts, .. } => {
                Some(hosts.as_slice())
            }
            EgressGrant::Any => None,
            EgressGrant::Live => match holder.kind {
                CredentialKind::Exec | CredentialKind::Service => {
                    live = generation_egress_hosts(&rules);
                    Some(live.as_slice())
                }
                CredentialKind::Harness => match self.harness.as_ref().map(|h| h.list(&snapshot)) {
                    Some(Ok(list)) => {
                        live = list;
                        Some(live.as_slice())
                    }
                    Some(Err(why)) => {
                        tracing::warn!(error = %why, "LISA's egress list cannot be read: refused");
                        return Decision::Deny {
                            rule: HARNESS_HOSTS_UNKNOWN.to_owned(),
                        };
                    }
                    None => {
                        return Decision::Deny {
                            rule: LIVE_GRANT_PENDING.to_owned(),
                        };
                    }
                },
                // The apt channel's grant is always a snapshot.
                CredentialKind::Apt => {
                    return Decision::Deny {
                        rule: LIVE_GRANT_PENDING.to_owned(),
                    };
                }
            },
        };
        match decide_egress(&rules, allowed, host, port) {
            EgressDecision::Allow { literal } => Decision::Allow { literal },
            EgressDecision::Deny { rule } => Decision::Deny { rule },
        }
    }

    fn deny_address(&self, addr: IpAddr, port: u16) -> Option<String> {
        denied_address(&self.rules(), addr, port)
    }
}

/// T06's egress proxy behind the gateway's listener: `CONNECT` and
/// absolute URIs.
pub struct EgressHandoff(pub EgressProxy);

impl Handoff for EgressHandoff {
    fn claims(&self, request_line: &[u8]) -> bool {
        std::str::from_utf8(request_line).is_ok_and(|line| route(line.trim_end()) == Route::Egress)
    }

    fn handle(
        &self,
        stream: TcpStream,
        already_read: Vec<u8>,
        slot: ConnectionSlot,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if let Err(error) = self.0.handle(stream, already_read, slot).await {
                tracing::debug!(%error, "egress proxy connection ended");
            }
        })
    }
}

/// The current generation's `[budget]` for the gateway (F05 §3.2): none
/// without a `harness.toml`.
///
/// # Errors
/// `harness.toml` cannot be read or does not validate.
pub fn generation_budgets(paths: &Paths) -> Result<Budgets, String> {
    let path = paths.harness_view().join("harness.toml");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Budgets::default()),
        Err(e) => return Err(format!("cannot read harness.toml: {e}")),
    };
    // Pricing only decides a warning for the change preview.
    let (manifest, _warnings) =
        HarnessToml::parse(&text, true).map_err(|e| format!("harness.toml: {e}"))?;
    let window = |w: Option<&BudgetWindow>| {
        w.map_or_else(Budget::default, |w| Budget {
            requests: w.requests,
            tokens_in: w.tokens_in,
            tokens_out: w.tokens_out,
            cost_usd_micros: w.cost_usd_micros,
            ..Budget::default()
        })
    };
    let b = &manifest.budget;
    Ok(Budgets {
        daily: window(b.daily.as_ref()),
        monthly: window(b.monthly.as_ref()),
        unattributed_daily: window(b.unattributed_daily.as_ref()),
        origin_daily: b
            .origin_daily
            .iter()
            .map(|(origin, w)| (origin.clone(), window(Some(w))))
            .collect(),
    })
}

/// The secret values the kernel keeps outside the T05 store, which the
/// session service's scan (T03 §4.13) looks for too: LISA's web token (T05
/// §9 item 8). Registered when step 10 loads it and when it is created.
/// `Debug` shows the names only.
#[derive(Default)]
pub struct KernelValues(std::sync::RwLock<BTreeMap<&'static str, zeroize::Zeroizing<Vec<u8>>>>);

impl std::fmt::Debug for KernelValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let values = self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_tuple("KernelValues")
            .field(&values.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl KernelValues {
    /// `name`'s value is now `value` (a new one replaces the old).
    pub fn register(&self, name: &'static str, value: &[u8]) {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name, zeroize::Zeroizing::new(value.to_vec()));
    }

    /// The names whose value appears in `haystack`, as T05's scan finds
    /// stored ones (`appears_in`).
    #[must_use]
    pub fn names_in(&self, haystack: &[u8]) -> Vec<String> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, value)| andromeda_gateway::secrets::appears_in(haystack, value))
            .map(|(name, _)| (*name).to_owned())
            .collect()
    }
}

/// Why `lisa_web_token` was refused: an I/O error, or a file that is not
/// the kernel's (`io` empty).
struct WebTokenFault {
    why: String,
    io: Option<std::io::Error>,
    /// What the operator does about it (F07 §3.5's `fix`).
    fix: &'static str,
}

/// Owner or mode: what `rescue fix-perms` puts right.
const FIX_PERMS: &str = "sudo andromeda rescue fix-perms";
/// Anything else about the file: it is made anew when missing.
const FIX_REMOVE: &str = "remove kernel/secrets/lisa_web_token; a new one is created at LISA's \
                          next start";

impl WebTokenFault {
    fn mismatch(why: String, fix: &'static str) -> Self {
        Self { why, io: None, fix }
    }

    fn io(what: &str, error: std::io::Error) -> Self {
        Self {
            why: format!("{what}: {error}"),
            io: Some(error),
            fix: FIX_PERMS,
        }
    }

    fn for_start(self) -> LisaEnvError {
        match &self.io {
            Some(error) => LisaEnvError::io(error, self.why),
            None => LisaEnvError::Broken(self.why),
        }
    }
}

/// `kernel/secrets/lisa_web_token`, read as only the kernel's own file is
/// (T05 §9 item 8, the coordinator's conditions): its directory opened
/// without following a link, the kernel account's and 0700 or stricter;
/// the file opened in it without following a link, a regular file, the
/// kernel account's, 0600 or stricter, with no other name, holding 64
/// lowercase hex characters and a newline. `None` when there is none.
fn read_web_token(path: &Path) -> Result<Option<zeroize::Zeroizing<String>>, WebTokenFault> {
    use rustix::fs::{FileType, Mode, OFlags};
    let shown = path.display();
    let dir_path = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| WebTokenFault::mismatch(format!("{shown} names no file"), FIX_REMOVE))?;
    let euid = rustix::process::geteuid().as_raw();
    #[allow(
        clippy::useless_conversion,
        reason = "st_mode's width differs by platform"
    )]
    let mode_of = |st: &rustix::fs::Stat| u32::from(st.st_mode) & 0o7777;
    let dir = rustix::fs::open(
        dir_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| WebTokenFault::io(&format!("cannot open {}", dir_path.display()), e.into()))?;
    let held = rustix::fs::fstat(&dir).map_err(|e| {
        WebTokenFault::io(&format!("cannot inspect {}", dir_path.display()), e.into())
    })?;
    if held.st_uid != euid || mode_of(&held) & 0o077 != 0 {
        return Err(WebTokenFault::mismatch(
            format!(
                "{} must be the kernel account's (uid {euid}) and 0700, is uid {} mode {:04o}",
                dir_path.display(),
                held.st_uid,
                mode_of(&held)
            ),
            FIX_PERMS,
        ));
    }
    let fd = match rustix::fs::openat(
        &dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(rustix::io::Errno::LOOP) => {
            return Err(WebTokenFault::mismatch(
                format!("{shown} is a symbolic link"),
                FIX_REMOVE,
            ));
        }
        Err(e) => return Err(WebTokenFault::io(&format!("cannot open {shown}"), e.into())),
    };
    let st = rustix::fs::fstat(&fd)
        .map_err(|e| WebTokenFault::io(&format!("cannot inspect {shown}"), e.into()))?;
    let problem = if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        Some(("is not a regular file".to_owned(), FIX_REMOVE))
    } else if st.st_uid != euid {
        Some((
            format!(
                "is owned by uid {}, not the kernel account (uid {euid})",
                st.st_uid
            ),
            FIX_PERMS,
        ))
    } else if mode_of(&st) & !0o600 != 0 {
        Some((
            format!("is mode {:04o}, must be 0600", mode_of(&st)),
            FIX_PERMS,
        ))
    } else if st.st_nlink != 1 {
        Some((
            "has other names (hard links)".to_owned(),
            "remove kernel/secrets/lisa_web_token and every other name it has (`find <volume> \
             -samefile kernel/secrets/lisa_web_token`); a new one is created at LISA's next start",
        ))
    } else {
        None
    };
    if let Some((problem, fix)) = problem {
        return Err(WebTokenFault::mismatch(format!("{shown} {problem}"), fix));
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    std::fs::File::from(fd)
        .take(128)
        .read_to_string(&mut text)
        .map_err(|e| WebTokenFault::io(&format!("cannot read {shown}"), e))?;
    let token = text.strip_suffix('\n').unwrap_or(&text);
    if token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(Some(zeroize::Zeroizing::new(token.to_owned())))
    } else {
        Err(WebTokenFault::mismatch(
            format!(
                "{shown} is not 64 lowercase hex characters; remove it and a new one is created"
            ),
            FIX_REMOVE,
        ))
    }
}

/// `kernel/secrets/lisa_web_token` for a start of `lisa` (T11 §4.2.3):
/// read as [`read_web_token`] checks it, created on first use (or after it
/// was removed), and registered with the session scan either way.
///
/// # Errors
/// An I/O error ([`LisaEnvError::io`]), or a file that is not the kernel's
/// or does not hold a token ([`LisaEnvError::Broken`]): it is never
/// replaced, so a damaged one refuses LISA's start until removed.
pub fn web_token(path: &Path, values: &KernelValues) -> Result<String, LisaEnvError> {
    let token = if let Some(token) = read_web_token(path).map_err(WebTokenFault::for_start)? {
        token.to_string()
    } else {
        let token = hex(&crate::boot::random_seed());
        write_new(path, format!("{token}\n").as_bytes())
            .map_err(|e| LisaEnvError::io(&e, format!("cannot create {}: {e}", path.display())))?;
        token
    };
    values.register(WEB_TOKEN_FILE, token.as_bytes());
    Ok(token)
}

/// Step 10: an existing `lisa_web_token` is loaded and registered with the
/// session scan before any session is created; one that is not the
/// kernel's (owner, mode, a link, another name, its content, its
/// directory) refuses the start in F07 §3.5's shape.
fn load_web_token(path: &Path, values: &KernelValues) -> Result<(), StartupFailure> {
    match read_web_token(path) {
        Ok(Some(token)) => {
            values.register(WEB_TOKEN_FILE, token.as_bytes());
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(fault) => Err(StartupFailure::new(
            Step::Gateway,
            "secrets_unavailable",
            fault.why,
            fault.fix,
        )),
    }
}

/// `bytes` into the new file `path`, atomically: a temporary file named as
/// the secret store's own (`.tmp-…`, removed by its recovery after a
/// crash, so no copy of the token is left behind), synced, renamed, and the
/// directory synced.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(".tmp-{}", Uuid::new_v4()));
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// How often a revocation is tried before it is reported (T05 §4.6.2:
/// revoked in memory at once; the next start revokes every LISA and run
/// token again, the only ones issued, so an unwritten revocation lasts
/// until then and no longer matters after).
const REVOKE_TRIES: [std::time::Duration; 3] = [
    std::time::Duration::ZERO,
    std::time::Duration::from_millis(100),
    std::time::Duration::from_millis(500),
];

/// Whose revocation was not written: `token.revoke_failed`'s `what`
/// (T05 §4.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revoking {
    /// Step 10: every LISA and run token (`revoke_at_start`).
    Start,
    /// LISA's token: as LISA ended, issued as the stop came, at shutdown.
    Lisa,
    /// A scheduled run's token: as the run ended, issued as the stop came.
    Heartbeat,
    /// Every token, for the emergency stop.
    All,
}

impl Revoking {
    const fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Lisa => "lisa",
            Self::Heartbeat => "heartbeat",
            Self::All => "all",
        }
    }

    const fn tokens(self) -> &'static str {
        match self {
            Self::Start => "LISA's and the runs' tokens, at start",
            Self::Lisa => "LISA's token",
            Self::Heartbeat => "a scheduled run's token",
            Self::All => "every token, for the emergency stop",
        }
    }
}

/// `revoke` with retries; the last error when every try failed. That is
/// logged and recorded as `token.revoke_failed` (T05 §4.6.2): the
/// revocation holds in memory, and the next start revokes every LISA and
/// run token again. `id` is the token's record id when one token was
/// being revoked. The record is queued on the gateway's audit pipe, never
/// waited for: a revocation does not hang on the audit log. Blocking (the
/// token file is written and synced).
fn revoke_persisted(
    audit: &AuditPipe,
    what: Revoking,
    id: Option<Uuid>,
    revoke: impl Fn() -> Result<(), andromeda_gateway::SecretError>,
) -> Result<(), String> {
    let mut last = String::new();
    for wait in REVOKE_TRIES {
        std::thread::sleep(wait);
        match revoke() {
            Ok(()) => return Ok(()),
            Err(error) => last = error.to_string(),
        }
    }
    tracing::error!(
        error = %last,
        what = what.tokens(),
        "a gateway token revocation is not persisted: it holds in memory, and the next start \
         revokes every LISA and run token again"
    );
    let mut data = serde_json::json!({"what": what.name(), "error": clip(&last)});
    if let Some(id) = id {
        data["id"] = serde_json::json!(id);
    }
    audit.send(AuditEntry {
        kind: "token.revoke_failed",
        principal: Principal::Kernel,
        session: None,
        summary: format!(
            "the revocation of {} is not written: it holds in memory, and the next start \
             revokes every LISA and run token again",
            what.tokens()
        ),
        data,
    });
    Err(last)
}

/// Step 10, before the gateway accepts a connection: nothing that held a
/// LISA or run token survives a restart (the services die with the
/// helper's connection, `on_disconnect = kill`, T04-6), so every token
/// goes, in memory at once even when the write fails, and a revocation
/// that was never persisted cannot come back (#315 review, for #321).
/// `revoke_all`: LISA's and the runs' are the only labels issued (`probe`
/// never is), and one failed write cannot spare the other label.
async fn revoke_at_start(tokens: &Arc<TokenStore>, audit: &Arc<AuditPipe>) -> Result<(), String> {
    let revoked = Arc::clone(tokens);
    let audit = Arc::clone(audit);
    tokio::task::spawn_blocking(move || {
        revoke_persisted(&audit, Revoking::Start, None, || revoked.revoke_all())
    })
    .await
    .map_err(|e| format!("revoking at start: {e}"))?
}

/// Step 11 for steps 13 and 14: LISA's environment for its next start,
/// and each scheduled run's.
pub struct LisaTokens {
    tokens: Arc<TokenStore>,
    /// The registry of the generation in force: LISA's and each run's
    /// environment is built from what the gateway serves now, so a reload
    /// (T05-14) reaches the next start.
    gateway: Arc<Gateway>,
    deploy: GatewayDeploy,
    /// The digest of the model environment the last LISA start was given
    /// (T05 §4.5.4): a reload that changes it restarts `lisa`; `None`
    /// before LISA was first started.
    started: std::sync::Mutex<Option<String>>,
    harness_uid: u32,
    web_token: PathBuf,
    stopped: Arc<AtomicBool>,
    /// A run token's own budget is counted here (in memory, T05 §4.8.2).
    metering: Arc<Metering>,
    /// The session each live run token may name. Mode A's session lookup
    /// (T05-16) refuses any other ([`LisaTokens::run_session`]); until it
    /// is wired every request is unattributed.
    runs: std::sync::Mutex<BTreeMap<Uuid, SessionId>>,
    /// One issue or revocation at a time: the web token is created once, a
    /// revoke is never interleaved with a start's issue, and the stop
    /// ([`GatewayStop`]) waits for a token being issued before it revokes
    /// every token, so none outlives it.
    turn: tokio::sync::Mutex<()>,
    /// The LISA token the last [`LisaEnvSource::for_next_start`] issued,
    /// until [`LisaEnvSource::revoke`].
    last: std::sync::Mutex<Option<Uuid>>,
    /// Where the web token is registered for the session scan.
    values: Arc<KernelValues>,
    /// Where a revocation that was not written is recorded.
    audit: Arc<AuditPipe>,
}

impl LisaTokens {
    /// The session the live run token `token` was issued for.
    #[must_use]
    pub fn run_session(&self, token: Uuid) -> Option<SessionId> {
        self.runs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&token)
            .copied()
    }
}

impl std::fmt::Debug for LisaTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LisaTokens")
            .field("harness_uid", &self.harness_uid)
            .finish_non_exhaustive()
    }
}

/// The emergency stop's refusal: a wait, not a failure (the resume starts
/// LISA).
fn stopped_now(what: &str) -> LisaEnvError {
    LisaEnvError::Unavailable(format!("the emergency stop is in force: {what}"))
}

impl LisaTokens {
    /// Revoke `token`, retried; blocking.
    async fn revoke_one(&self, token: Uuid, whose: Revoking) -> Result<(), String> {
        let tokens = Arc::clone(&self.tokens);
        let audit = Arc::clone(&self.audit);
        let what = whose.tokens();
        tokio::task::spawn_blocking(move || {
            revoke_persisted(&audit, whose, Some(token), || tokens.revoke(token))
        })
        .await
        .map_err(|e| format!("revoking {what}: {e}"))?
        .map_err(|e| format!("cannot revoke {what}: {e}"))
    }
}

impl LisaEnvSource for LisaTokens {
    fn for_next_start(&self) -> BoxFut<'_, Result<LisaEnv, LisaEnvError>> {
        Box::pin(async move {
            let _turn = self.turn.lock().await;
            // The stop revoked every token (T05 §4.9): none is issued
            // until it is cleared.
            if self.stopped.load(Ordering::SeqCst) {
                return Err(stopped_now("LISA gets no gateway token"));
            }
            let tokens = Arc::clone(&self.tokens);
            let path = self.web_token.clone();
            let values = Arc::clone(&self.values);
            let uid = self.harness_uid;
            let (web_token, token) = tokio::task::spawn_blocking(move || {
                let web_token = web_token(&path, &values)?;
                tokens.revoke_label(TokenLabel::Lisa).map_err(|e| {
                    LisaEnvError::secret(&e, "cannot revoke LISA's previous gateway token")
                })?;
                let token = tokens
                    .issue(TokenLabel::Lisa, Some(uid), None, None, Utc::now())
                    .map_err(|e| match &e {
                        andromeda_gateway::TokenError::Store(store) => {
                            LisaEnvError::secret(store, "cannot issue LISA's gateway token")
                        }
                        other => LisaEnvError::Broken(format!(
                            "cannot issue LISA's gateway token: {other}"
                        )),
                    })?;
                Ok::<_, LisaEnvError>((web_token, token))
            })
            .await
            .map_err(|e| LisaEnvError::Broken(format!("issuing LISA's gateway token: {e}")))??;
            // A stop that came meanwhile set the flag first and waits for
            // this turn to revoke every token: this one must not be handed
            // out (#315, for #314's stop hook).
            if self.stopped.load(Ordering::SeqCst) {
                let _ = self.revoke_one(token.id(), Revoking::Lisa).await;
                return Err(stopped_now("LISA gets no gateway token"));
            }
            *self
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(token.id());
            let env = LisaModelEnv::build(&self.gateway.models(), &self.deploy);
            *self
                .started
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(env.digest().to_owned());
            let resolved = env.resolve(token.value());
            Ok(LisaEnv {
                set: resolved
                    .pairs()
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .collect(),
                unset: env.unset().iter().map(|&name| name.to_owned()).collect(),
                web_token,
            })
        })
    }

    /// T11 §4.2.2: the token the last start got goes when LISA stops,
    /// fails or is held. Nothing outstanding: nothing to do.
    fn revoke(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            let _turn = self.turn.lock().await;
            let last = self
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            match last {
                Some(token) => self.revoke_one(token, Revoking::Lisa).await,
                None => Ok(()),
            }
        })
    }
}

impl RunEnvSource for LisaTokens {
    fn for_run(
        &self,
        session: SessionId,
        budget: Option<Budget>,
        ttl: Duration,
    ) -> BoxFut<'_, Result<RunEnv, String>> {
        Box::pin(async move {
            let _turn = self.turn.lock().await;
            if self.stopped.load(Ordering::SeqCst) {
                return Err("the emergency stop is in force: no run gets a gateway token".into());
            }
            if ttl.is_zero() {
                return Err("a run needs a wall time for its gateway token".into());
            }
            let tokens = Arc::clone(&self.tokens);
            let uid = self.harness_uid;
            let token = tokio::task::spawn_blocking(move || {
                tokens
                    .issue(
                        TokenLabel::Heartbeat,
                        Some(uid),
                        Some(ttl),
                        budget,
                        Utc::now(),
                    )
                    .map_err(|e| format!("cannot issue the run's gateway token: {e}"))
            })
            .await
            .map_err(|e| format!("issuing the run's gateway token: {e}"))??;
            // As for LISA's: a stop that came meanwhile gets this one too.
            if self.stopped.load(Ordering::SeqCst) {
                let _ = self.revoke_one(token.id(), Revoking::Heartbeat).await;
                return Err("the emergency stop is in force: no run gets a gateway token".into());
            }
            self.runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(token.id(), session);
            let env = LisaModelEnv::build(&self.gateway.models(), &self.deploy);
            let resolved = env.resolve(token.value());
            Ok(RunEnv {
                set: resolved
                    .pairs()
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .collect(),
                unset: env.unset().iter().map(|&name| name.to_owned()).collect(),
                token: token.id(),
            })
        })
    }

    fn end_run(&self, token: Uuid) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.runs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&token);
            self.metering.forget_token(token);
            let tokens = Arc::clone(&self.tokens);
            let audit = Arc::clone(&self.audit);
            tokio::task::spawn_blocking(move || {
                revoke_persisted(&audit, Revoking::Heartbeat, Some(token), || {
                    tokens.revoke(token)
                })
            })
            .await
            .map_err(|e| format!("revoking the run's gateway token: {e}"))?
            .map_err(|e| format!("cannot revoke the run's gateway token: {e}"))
        })
    }
}

/// The gateway's part of the emergency stop (T04 §4.9 step 4, T05 §4.9),
/// for `stop::StopHooks::gateway`: cheap to clone.
#[derive(Clone)]
pub struct GatewayStop {
    gateway: Arc<Gateway>,
    lisa: Arc<LisaTokens>,
}

impl std::fmt::Debug for GatewayStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayStop").finish_non_exhaustive()
    }
}

impl GatewayStop {
    /// `true`: new requests refused at G3 (503 `stopped`), the exchanges
    /// in flight ended, and every gateway token revoked (in memory at once,
    /// the write retried). It waits for a LISA or run token being issued
    /// first, and those re-check the stop after issuing, so no token
    /// outlives it. Set the stop's flag (the one step 10 was given) before
    /// calling it. `false` (the resume): only the switch is cleared; LISA
    /// gets a new token when it starts.
    ///
    /// # Errors
    /// The revocation could not be written after its retries; the stop
    /// holds anyway, in memory.
    pub async fn set_stopped(&self, stopped: bool) -> Result<(), String> {
        let _turn = self.lisa.turn.lock().await;
        if stopped {
            self.lisa
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
        }
        let gateway = Arc::clone(&self.gateway);
        let audit = Arc::clone(&self.lisa.audit);
        tokio::task::spawn_blocking(move || {
            revoke_persisted(&audit, Revoking::All, None, || gateway.set_stopped(stopped))
        })
        .await
        .map_err(|e| format!("the gateway's stop: {e}"))?
        .map_err(|e| format!("the emergency stop's token revocation is not written: {e}"))
    }
}

/// What step 10 is built from.
pub struct StepTen<'a> {
    pub paths: &'a Paths,
    pub config: &'a DeploymentConfig,
    pub secrets: &'a Arc<SecretStore>,
    pub models: &'a Arc<CompiledModels>,
    /// The findings of `models`' compilation (`GET /v2/models/routes`).
    pub findings: Vec<Finding>,
    /// Loaded with the secret store (`kernel/secrets/gateway_tokens.json`).
    pub tokens: TokenStore,
    /// The current generation's (`generation_budgets`).
    pub budgets: Budgets,
    /// The kernel context: the egress proxy decides with its rules.
    pub context: &'a Arc<crate::kernel::BootContext>,
    pub audit: &'a AuditLog,
    pub usage: &'a UsageStore,
    pub stopped: &'a Arc<AtomicBool>,
    /// The harness account: LISA's tokens are bound to it.
    pub harness_uid: u32,
}

/// The model gateway after step 10, and LISA's token source (step 11).
pub struct ModelGateway {
    pub gateway: Arc<Gateway>,
    /// Where it listens: `[listen] gateway`.
    pub addr: SocketAddr,
    pub tokens: Arc<TokenStore>,
    /// Budgets are replaced here when a generation is activated (T04-11).
    pub metering: Arc<Metering>,
    /// The egress proxy's credentials: step 7 issues `exec-*`, `svc-*`
    /// and `harness-*` into this table (T06 §4.9.3). Empty until then, so
    /// every proxied connection is refused (407).
    pub egress_credentials: Arc<CredentialTable>,
    pub lisa: Arc<LisaTokens>,
    /// The secrets kept outside the T05 store, for the session scan.
    pub kernel_values: Arc<KernelValues>,
    /// What an activation reloads and checks here (T04-11).
    ports: Arc<GatewayPorts>,
    audit: Arc<AuditPipe>,
    listener: Option<TcpListener>,
}

/// The model gateway's part of an activation (T04-11, T05-14):
/// `reload.gateway` installs the new generation's providers, routes and
/// budgets; `model.route` probes its default route.
pub struct GatewayPorts {
    gateway: Arc<Gateway>,
    metering: Arc<Metering>,
    secrets: Arc<SecretStore>,
    lisa: Arc<LisaTokens>,
    /// One prober for `POST /v2/models/probe` and `model.route`, so both
    /// share its five-second cache (T05 §4.11.3).
    prober: Prober,
    /// The kernel context, whose model routes a reload replaces (#383
    /// review): new sessions are granted what the gateway now serves.
    context: Arc<crate::kernel::BootContext>,
    /// What `GET /v2/models/providers` and `/v2/models/routes` show: the
    /// models installed last and that compilation's findings.
    shown: std::sync::RwLock<Shown>,
}

/// The models step 10 or the last `reload.gateway` installed and the
/// findings of that compilation, set together so a view never pairs one
/// compilation's models with another's findings. They are the models of
/// the generation in force: an activation reloads the gateway whenever the
/// generation's model files change (a model, route or `harness.toml`
/// change, and the rollback of one). An activation that does not reload
/// it leaves the model files, and so these models and their findings, as
/// they were; only the generation's number moves, and the views take that
/// from the kernel context (`GatewayPorts::in_force`, #453 review).
struct Shown {
    models: Arc<CompiledModels>,
    findings: Vec<Finding>,
}

impl std::fmt::Debug for GatewayPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayPorts").finish_non_exhaustive()
    }
}

impl GatewayPorts {
    /// `reload.gateway`: the providers and routes of the generation the
    /// `harness` link names, compiled against the factory's providers and
    /// the keys stored now (as step 10 compiles them), and its `[budget]`,
    /// go into the gateway (T05-14 `reload`): new requests take them,
    /// those in flight finish on the old ones. Returns whether LISA's model
    /// environment changed against the one it was last started with: then
    /// `lisa` restarts. Before LISA's first start there is nothing to
    /// restart: that start takes the new environment. Blocking (reads the
    /// generation's files).
    ///
    /// # Errors
    /// The new generation's models or budgets do not compile; nothing is
    /// installed then.
    pub fn reload(&self, paths: &Paths) -> Result<bool, String> {
        let builtin = paths.builtin_providers();
        let builtin = std::fs::read_to_string(&builtin)
            .map_err(|e| format!("cannot read {}: {e}", builtin.display()))?;
        let view = paths.harness_view();
        let read = |name: &str| match std::fs::read_to_string(view.join(name)) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("cannot read {name}: {e}")),
        };
        let (models, findings) = andromeda_gateway::registry::compile_models(
            &builtin,
            read("models/providers.toml")?.as_deref(),
            read("models/routes.toml")?.as_deref(),
            &self.secrets.index(),
        )
        .map_err(|e| format!("models/: {e}"))?;
        for finding in &findings {
            tracing::warn!(?finding, "model routes");
        }
        let budgets = generation_budgets(paths)?;
        let model_routes = models.model_routes();
        let started = self
            .lisa
            .started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let outcome = andromeda_gateway::reload::reload(
            &self.gateway,
            &self.metering,
            &self.lisa.deploy,
            started.as_deref().unwrap_or_default(),
            models,
            budgets,
        );
        *self.shown.write().unwrap_or_else(PoisonError::into_inner) = Shown {
            models: self.gateway.models(),
            findings,
        };
        self.context.set_model_routes(model_routes);
        Ok(started.is_some() && outcome.lisa_env_changed)
    }

    /// The generation the views name: the one the kernel context names,
    /// which every settled activation (rolled back or not), drift adoption
    /// and the start set (`Parts::settled`, `BootContext::set_generation`)
    /// before the request that caused it answers. It is the generation
    /// changes are judged against, so `setup` can post it as
    /// `base_generation` (#453 review). Not health's `generation.current`,
    /// which reads the store's pointer cached for `GENERATION_TTL` and can
    /// name the previous generation for that long after an activation.
    fn in_force(&self) -> u64 {
        self.context.snapshot().generation.get()
    }

    /// `GET /v2/models/providers` (T05 §4.11.1): the registry installed
    /// last, each provider's key stored or not, and its last probe, under
    /// the generation in force ([`GatewayPorts::in_force`]).
    /// `degraded` is always `null`: a generation whose model layer does
    /// not compile is refused (step 8's `no_usable_generation`, or the
    /// activation's `reload.gateway`), so the kernel never runs on the
    /// built-in layer alone (T04 §4.3).
    #[must_use]
    pub fn providers_view(&self) -> serde_json::Value {
        let shown = self.shown.read().unwrap_or_else(PoisonError::into_inner);
        andromeda_gateway::views::providers(&shown.models, &self.secrets, self.in_force(), None)
    }

    /// `GET /v2/models/routes` (T05 §4.11.2): the routes installed last,
    /// what T02 is granted, LISA's model variables (no token), and their
    /// compilation's findings with `secret_missing` taken from the keys
    /// stored now, under the generation in force
    /// ([`GatewayPorts::in_force`]).
    #[must_use]
    pub fn routes_view(&self) -> serde_json::Value {
        let shown = self.shown.read().unwrap_or_else(PoisonError::into_inner);
        let env = LisaModelEnv::build(&shown.models, &self.lisa.deploy);
        andromeda_gateway::views::routes(
            &shown.models,
            &shown.findings,
            &self.secrets,
            &env,
            self.in_force(),
        )
    }

    /// `POST /v2/models/probe` (T05 §4.11.3) for `caller`, on the registry
    /// new requests take. The endpoint table admits the harness, operator
    /// and host; T05's `Prober::handle` does the rest: route admission for
    /// the harness, `models_sample` for operator and host only. The
    /// result is data, so a failed probe (no key, disabled, refused by the
    /// gateway or by the provider) is still a 200 with `ok: false`.
    ///
    /// # Errors
    /// 400 `bad_request` for a body that is not `{"provider", "model"?}`;
    /// 422 `provider_unknown`.
    pub async fn probe(
        &self,
        body: &[u8],
        caller: Principal,
        now: DateTime<Utc>,
    ) -> Result<Reply<ProbeResult>, ApiError> {
        self.prober
            .handle(&self.gateway.models(), body, caller, now)
            .await
    }

    /// Whether `model.route` is planned (T08 §4.8): the default (`chat`)
    /// route's provider needs no key, or its key is stored; and when there
    /// is no default route, so that the check is recorded as not applying.
    #[must_use]
    pub fn route_key_stored(&self) -> bool {
        let models = self.gateway.models();
        // No default route: `model.route` is still planned, and recorded
        // `skipped: no_default_route` rather than dropped (ADR 0007; release
        // item 46, which replaced #383's failure here: a factory state with
        // no route could never verify). A change that removes the base's
        // route is warned of at validation (`removes_default_route`).
        let Some(route) = models.routes().strong() else {
            return true;
        };
        models
            .providers()
            .get(&route.provider)
            .is_some_and(|provider| {
                provider
                    .secret
                    .as_ref()
                    .is_none_or(|name| self.secrets.meta(name).is_some())
            })
    }

    /// Whether the gateway's routes name a default (`chat`) model: without
    /// one, `model.route` does not apply (release item 46).
    #[must_use]
    pub fn routes_a_default_model(&self) -> bool {
        self.gateway.models().routes().strong().is_some()
    }

    /// `model.route`: the default route's provider answers for its model
    /// (T05 §4.11.3, `ProbeResult::route_ok`), probed as the kernel.
    ///
    /// # Errors
    /// No default route, the probe refused, or the provider did not answer
    /// as `route_ok` needs; why.
    pub async fn check_route(&self) -> Result<(), String> {
        let models = self.gateway.models();
        let route = models
            .routes()
            .strong()
            .ok_or("the generation routes no default (chat) model")?
            .clone();
        let result = self
            .prober
            .probe(
                &models,
                &route.provider,
                Some(&route.model),
                Principal::Kernel,
                Utc::now(),
            )
            .await
            .map_err(|e| format!("probing {}: {e:?}", route.provider.as_str()))?;
        if result.route_ok() {
            return Ok(());
        }
        let why = match (&result.error, result.model_listed) {
            (Some(error), _) => format!("{error:?}"),
            (None, Some(false)) => format!("the provider does not list {}", route.model),
            (None, _) => format!("HTTP {:?}", result.http_status),
        };
        Err(format!(
            "{}/{} did not answer: {why}",
            route.provider.as_str(),
            route.model
        ))
    }
}

impl std::fmt::Debug for ModelGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelGateway")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// Step 10's configuration and listener: `[secrets]`, `[gateway]` and
/// `[listen] gateway`, bound.
async fn bind(
    config: &DeploymentConfig,
) -> Result<(GatewayDeploy, GatewayConfig, TcpListener), StartupFailure> {
    let settings = crate::secrets::settings(config)?;
    let gateway = config.gateway_settings().map_err(|e| {
        StartupFailure::new(
            Step::Gateway,
            "secrets_config_invalid",
            e,
            "correct the [gateway] section of the deployment configuration",
        )
    })?;
    let deploy =
        GatewayDeploy::new(&config.listen.gateway, settings, gateway.clone()).map_err(|e| {
            StartupFailure::new(
                Step::Gateway,
                "secrets_config_invalid",
                e.to_string(),
                "correct the [listen], [secrets] and [gateway] sections of the \
                         deployment configuration",
            )
        })?;
    let addr = deploy.listen();
    let listener = TcpListener::bind(addr).await.map_err(|e| {
        StartupFailure::new(
            Step::Gateway,
            "gateway_bind",
            format!("cannot listen on {addr}: {e}"),
            format!(
                "find the process that holds the port (`ss -ltnp 'sport = :{}'`) and stop \
                     it, or set another [listen] gateway",
                addr.port()
            ),
        )
    })?;
    Ok((deploy, gateway, listener))
}

impl ModelGateway {
    /// Step 10: bind `[listen] gateway` and build the gateway on it.
    ///
    /// # Errors
    /// `gateway_bind` (69) when the address cannot be bound;
    /// `secrets_config_invalid` (78) for a configuration step 1 did not
    /// catch (none is known).
    #[allow(clippy::too_many_lines)] // Step 10's wiring, one part after another.
    pub async fn start(step: StepTen<'_>) -> Result<Self, StartupFailure> {
        let (deploy, config, listener) = bind(step.config).await?;
        let addr = deploy.listen();
        let roots = Roots::load(config.ca_bundle.as_deref());
        if let Some(problem) = &roots.problem {
            tracing::error!(%problem, "no trust roots: every upstream request fails");
        }
        let switch = StopSwitch::default();
        let client = Client::new(
            roots,
            Arc::new(SystemResolver),
            Duration::from_secs(config.connect_timeout_seconds),
        );
        let upstream = Upstream::new(
            client,
            Arc::clone(step.secrets),
            config.clone(),
            switch.clone(),
        );
        let audit = AuditPipe::new(Arc::new(KernelAudit(step.audit.clone())));
        let metering = Arc::new(Metering::new(
            Arc::new(upstream) as Arc<dyn TappedForward>,
            Arc::new(KernelLedger(step.usage.clone())) as Arc<dyn UsageLedger>,
            Arc::clone(&audit),
            step.budgets,
            &config,
        ));
        let egress_credentials = Arc::new(CredentialTable::default());
        let proxy = EgressProxy::new(
            Arc::clone(&egress_credentials),
            Arc::new(
                RulesEgress::new(Arc::clone(step.context) as Arc<dyn KernelContext>).with_harness(
                    HarnessEgress::new(
                        step.paths.clone(),
                        Arc::clone(step.secrets),
                        Arc::new(NoApproved),
                    ),
                ),
            ),
            Arc::new(andromeda_executor::egress::SystemResolver),
        );
        let tokens = Arc::new(step.tokens);
        // The pipe's writer starts now rather than at the first request, so
        // a start revocation that is not written is recorded at once.
        audit.start();
        let _ = revoke_at_start(&tokens, &audit).await;
        let gateway = Gateway::new(GatewayParts {
            config,
            models: Arc::clone(step.models),
            tokens: Arc::clone(&tokens),
            secrets: Arc::clone(step.secrets),
            peer: None,
            forward: Arc::clone(&metering) as Arc<dyn Forward>,
            handoff: Some(Arc::new(EgressHandoff(proxy))),
            stop: switch,
            audit: Arc::clone(&audit),
        });
        // A start during an emergency stop: refused at G3, every token
        // revoked again in case the stop's own revocation was not written.
        if step.stopped.load(Ordering::SeqCst) && gateway.set_stopped(true).is_err() {
            let retried = Arc::clone(&tokens);
            let pipe = Arc::clone(&audit);
            let _ = tokio::task::spawn_blocking(move || {
                revoke_persisted(&pipe, Revoking::All, None, || retried.revoke_all())
            })
            .await;
        }
        let web_token = step.paths.secrets_dir().join(WEB_TOKEN_FILE);
        let kernel_values = Arc::new(KernelValues::default());
        load_web_token(&web_token, &kernel_values)?;
        let lisa = Arc::new(LisaTokens {
            tokens: Arc::clone(&tokens),
            gateway: Arc::clone(&gateway),
            deploy,
            started: std::sync::Mutex::new(None),
            harness_uid: step.harness_uid,
            web_token,
            stopped: Arc::clone(step.stopped),
            metering: Arc::clone(&metering),
            runs: std::sync::Mutex::new(BTreeMap::new()),
            turn: tokio::sync::Mutex::new(()),
            last: std::sync::Mutex::new(None),
            values: Arc::clone(&kernel_values),
            audit: Arc::clone(&audit),
        });
        let ports = Arc::new(GatewayPorts {
            gateway: Arc::clone(&gateway),
            metering: Arc::clone(&metering),
            secrets: Arc::clone(step.secrets),
            lisa: Arc::clone(&lisa),
            prober: Prober::new(Arc::clone(&metering), Arc::clone(step.secrets)),
            context: Arc::clone(step.context),
            shown: std::sync::RwLock::new(Shown {
                models: Arc::clone(step.models),
                findings: step.findings,
            }),
        });
        Ok(Self {
            gateway,
            addr,
            tokens,
            metering,
            egress_credentials,
            lisa,
            kernel_values,
            ports,
            audit,
            listener: Some(listener),
        })
    }

    /// The gateway's part of an activation (T04-11's `reload.gateway`
    /// and `model.route`).
    #[must_use]
    pub fn ports(&self) -> Arc<GatewayPorts> {
        Arc::clone(&self.ports)
    }

    /// Start accepting on the listener step 10 bound; `None` once it was
    /// taken. Aborting the task stops accepting; requests in flight go on.
    pub fn serve(&mut self) -> Option<JoinHandle<()>> {
        let listener = self.listener.take()?;
        let gateway = Arc::clone(&self.gateway);
        tracing::info!(address = %self.addr, "model gateway listening");
        Some(tokio::spawn(async move {
            if let Err(error) = gateway.serve(listener).await {
                tracing::error!(%error, "the model gateway stopped");
            }
        }))
    }

    /// The emergency stop's switch for the stop's hooks (T04 §4.9 step 4).
    #[must_use]
    pub fn stop_switch(&self) -> GatewayStop {
        GatewayStop {
            gateway: Arc::clone(&self.gateway),
            lisa: Arc::clone(&self.lisa),
        }
    }

    /// After a planned shutdown stopped `lisa`: its token goes too, now
    /// rather than at the next start; retried, logged if it stays.
    pub async fn revoke_lisa(&self) {
        let tokens = Arc::clone(&self.tokens);
        let audit = Arc::clone(&self.audit);
        let _ = tokio::task::spawn_blocking(move || {
            revoke_persisted(&audit, Revoking::Lisa, None, || {
                tokens.revoke_label(TokenLabel::Lisa)
            })
        })
        .await;
    }

    /// For a planned shutdown (T05 §4.8.4, §4.10): finished requests into
    /// the ledger, then what the audit pipe still holds, each for at most
    /// [`DRAIN_LIMIT`].
    pub async fn drain(&self) {
        if !self.metering.drain(DRAIN_LIMIT).await {
            tracing::warn!("gateway usage records still queued at shutdown");
        }
        if !self.audit.drain(DRAIN_LIMIT).await {
            tracing::warn!("gateway audit records still queued at shutdown");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use serde_json::{Value, json};

    use super::*;

    /// What the gateway's audit pipe wrote: `(kind, principal, data)`.
    #[derive(Default)]
    struct Recorded(std::sync::Mutex<Vec<(&'static str, Principal, Value)>>);

    impl GatewayAudit for Recorded {
        fn record(&self, entry: AuditEntry) -> AuditFuture<'_> {
            self.0
                .lock()
                .unwrap()
                .push((entry.kind, entry.principal, entry.data));
            Box::pin(async { Ok(()) })
        }
    }

    fn recording() -> (Arc<Recorded>, Arc<AuditPipe>) {
        let recorded = Arc::new(Recorded::default());
        let pipe = AuditPipe::new(Arc::clone(&recorded) as Arc<dyn GatewayAudit>);
        pipe.start();
        (recorded, pipe)
    }

    fn unwritable() -> andromeda_gateway::SecretError {
        andromeda_gateway::SecretError::Io {
            action: "write",
            path: "/secrets/tokens.json".into(),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        }
    }

    /// The record's kind is registered (00 §7, #321): an unknown kind fails
    /// the append, and a failed write closes the gateway (`AuditPipe`).
    #[test]
    fn the_record_kind_is_registered() {
        assert!(andromeda_runtime::audit::EVENT_KINDS.contains(&"token.revoke_failed"));
    }

    /// T05 §4.6.2: a revocation every one of its three tries failed to
    /// write is recorded once, as the kernel, with exactly `what`, the one
    /// token's id when there was one, and the last error (#368 review 1:
    /// literal values, the whole `data`, no other key); a revocation one
    /// retry wrote, never.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unwritten_revocation_is_recorded_once_saying_whose() {
        let (recorded, pipe) = recording();
        let token = Uuid::new_v4();
        let error = unwritable().to_string();
        let cases = [
            (
                Revoking::Start,
                None,
                json!({"what": "start", "error": error}),
            ),
            (
                Revoking::Lisa,
                Some(token),
                json!({"what": "lisa", "id": token, "error": error}),
            ),
            (
                Revoking::Lisa,
                None,
                json!({"what": "lisa", "error": error}),
            ),
            (
                Revoking::Heartbeat,
                Some(token),
                json!({"what": "heartbeat", "id": token, "error": error}),
            ),
            (Revoking::All, None, json!({"what": "all", "error": error})),
        ];
        for (whose, id, _) in &cases {
            let (whose, id) = (*whose, *id);
            let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = Arc::clone(&tries);
            let audit = Arc::clone(&pipe);
            let result = tokio::task::spawn_blocking(move || {
                revoke_persisted(&audit, whose, id, || {
                    counted.fetch_add(1, Ordering::SeqCst);
                    Err(unwritable())
                })
            })
            .await
            .unwrap();
            assert!(result.is_err(), "{whose:?}");
            assert_eq!(tries.load(Ordering::SeqCst), 3, "{whose:?}");
        }
        // Written on the second try: nothing to record.
        let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&tries);
        let audit = Arc::clone(&pipe);
        let written = tokio::task::spawn_blocking(move || {
            revoke_persisted(&audit, Revoking::Lisa, Some(token), || {
                if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(unwritable())
                } else {
                    Ok(())
                }
            })
        })
        .await
        .unwrap();
        assert_eq!(written, Ok(()));
        assert!(pipe.drain(Duration::from_secs(5)).await);
        let recorded = recorded.0.lock().unwrap();
        assert_eq!(recorded.len(), cases.len(), "{recorded:?}");
        for ((kind, principal, data), (_, _, want)) in recorded.iter().zip(cases) {
            assert_eq!(*kind, "token.revoke_failed");
            assert_eq!(*principal, Principal::Kernel);
            assert_eq!(data, &want);
        }
    }

    /// The error is cut to 256 bytes and marked with "…" (`clip`), so the
    /// record stays small whatever the error says (#368 review 1).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_long_revocation_error_is_clipped() {
        let (recorded, pipe) = recording();
        let long = format!("/secrets/{}", "x".repeat(400));
        let failing = move || andromeda_gateway::SecretError::Io {
            action: "write",
            path: long.clone().into(),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        let full = failing().to_string();
        assert!(full.len() > 300);
        let audit = Arc::clone(&pipe);
        let result = tokio::task::spawn_blocking(move || {
            revoke_persisted(&audit, Revoking::All, None, || Err(failing()))
        })
        .await
        .unwrap();
        assert!(result.is_err());
        assert!(pipe.drain(Duration::from_secs(5)).await);
        let recorded = recorded.0.lock().unwrap();
        let error = recorded[0].2["error"].as_str().unwrap();
        assert_eq!(error, format!("{}…", &full[..256]));
    }

    /// The start revocation when the token file cannot be written (#315
    /// review): both LISA's and a run's token are revoked in memory all
    /// the same; neither revocation spares the other.
    #[tokio::test]
    async fn an_unwritable_start_revocation_still_revokes_every_token() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("secrets");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (backend, _) = andromeda_gateway::FileBackend::open(&root).unwrap();
        let (tokens, _) = TokenStore::open(&backend, Utc::now()).unwrap();
        let lisa = tokens
            .issue(TokenLabel::Lisa, Some(1001), None, None, Utc::now())
            .unwrap();
        let run = tokens
            .issue(
                TokenLabel::Heartbeat,
                Some(1001),
                Some(Duration::from_secs(600)),
                None,
                Utc::now(),
            )
            .unwrap();
        let tokens = Arc::new(tokens);
        let (recorded, pipe) = recording();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
        let revoked = revoke_at_start(&tokens, &pipe).await;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        if revoked.is_ok() {
            eprintln!("skipped: this user writes into a read-only directory (root)");
            return;
        }
        for token in [&lisa, &run] {
            assert!(
                tokens
                    .verify(token.value().as_bytes(), Utc::now())
                    .is_none(),
                "revoked in memory"
            );
        }
        assert_eq!(tokens.live(Utc::now()), 0);
        // And it is recorded (T05 §4.6.2).
        assert!(pipe.drain(Duration::from_secs(5)).await);
        let recorded = recorded.0.lock().unwrap();
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0].0, "token.revoke_failed");
        assert_eq!(recorded[0].2["what"], "start");
    }
}

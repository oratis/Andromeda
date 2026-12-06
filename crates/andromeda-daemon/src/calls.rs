//! The executor's call store over the session service (T06 §4.12.3,
//! T03-7): `ExecService` looks up the `Execute` T02 allowed and marks it
//! started, at most once, through these two calls.

use andromeda_core::{CallId, SessionId};
use andromeda_executor::api::ExecId;
use andromeda_executor::backend::BoxFut;
use andromeda_executor::store::{AuthorizedExecute, CallLookup, CallStore, StoreError};
use andromeda_runtime::sessions::{ExecLookup, SessionError, SessionService};
use chrono::Utc;

/// `CallStore` for `ExecService`, backed by the session service.
#[derive(Debug, Clone)]
pub struct SessionCalls {
    sessions: SessionService,
}

impl SessionCalls {
    #[must_use]
    pub fn new(sessions: SessionService) -> Self {
        Self { sessions }
    }
}

fn unavailable(e: &SessionError) -> StoreError {
    StoreError::Unavailable(e.to_string())
}

/// The session service's answer in the executor's terms. An execution id
/// the executor cannot read back is treated as consumed by nobody it knows,
/// which still refuses a second run: only `None` lets a call run.
fn to_lookup(found: ExecLookup) -> CallLookup {
    match found {
        ExecLookup::NotFound => CallLookup::NotFound,
        ExecLookup::NotAllowed => CallLookup::NotAllowed,
        ExecLookup::NoExecute => CallLookup::NoExecute,
        ExecLookup::Found(c) => CallLookup::Found(Box::new(AuthorizedExecute {
            action: c.action,
            constraints: c.constraints,
            decided_at: c.decided_at,
            envelope_valid: c.envelope_valid,
            generation: c.generation,
            posture_digest: c.posture_digest,
            consumed_by: c
                .consumed_by
                .map(|e| e.parse::<ExecId>().unwrap_or_default()),
            granted_personal: c.granted_personal,
            egress_hosts: c.egress_hosts,
        })),
    }
}

impl CallStore for SessionCalls {
    fn authorized_execute(
        &self,
        session: SessionId,
        call: CallId,
    ) -> BoxFut<'_, Result<CallLookup, StoreError>> {
        Box::pin(async move {
            self.sessions
                .authorized_execute(session, call, Utc::now())
                .await
                .map(to_lookup)
                .map_err(|e| unavailable(&e))
        })
    }

    fn consume_execute(
        &self,
        session: SessionId,
        call: CallId,
        exec: ExecId,
    ) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            self.sessions
                .consume_execute(session, call, exec.to_string(), Utc::now())
                .await
                .map_err(|e| unavailable(&e))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_consumed_call_stays_consumed_in_the_executor_terms() {
        let id = ExecId::new();
        let action: andromeda_core::Action = serde_json::from_value(serde_json::json!({
            "kind":"execute","program":"cargo","args":[],"cwd":"/workspace","env":{"mode":"minimal"},
            "network":"none","write_roots":[],"limits":{"wall_seconds":60,"cpu_seconds":null,
            "memory_bytes":null,"max_processes":null,"output_bytes":1024}}))
        .unwrap();
        let constraints: andromeda_core::ExecConstraints = serde_json::from_value(serde_json::json!({
            "profile":"workspace","limits":{"wall_seconds":60,"cpu_seconds":null,"memory_bytes":null,
            "max_processes":null,"output_bytes":1024},"network":"none","write_roots":[]}))
        .unwrap();
        let found = |consumed_by: Option<String>| {
            ExecLookup::Found(Box::new(andromeda_runtime::sessions::AuthorizedCall {
                action: action.clone(),
                constraints: constraints.clone(),
                decided_at: Utc::now(),
                envelope_valid: true,
                generation: andromeda_core::GenerationId::new(1).unwrap(),
                posture_digest: "a".repeat(64),
                consumed_by,
                granted_personal: vec![],
                egress_hosts: vec!["pypi.org".into()],
            }))
        };
        let CallLookup::Found(f) = to_lookup(found(Some(id.to_string()))) else {
            panic!("not found");
        };
        assert_eq!(f.consumed_by, Some(id));
        // The proxy credential of an `allowlist` execution reaches these
        // hosts only (T06 §4.9.3).
        assert_eq!(f.egress_hosts, ["pypi.org"]);
        let CallLookup::Found(f) = to_lookup(found(Some("not an id".into()))) else {
            panic!("not found");
        };
        assert!(
            f.consumed_by.is_some(),
            "an unreadable id still refuses a second run"
        );
        let CallLookup::Found(f) = to_lookup(found(None)) else {
            panic!("not found");
        };
        assert_eq!(f.consumed_by, None);
        assert_eq!(to_lookup(ExecLookup::NoExecute), CallLookup::NoExecute);
    }
}

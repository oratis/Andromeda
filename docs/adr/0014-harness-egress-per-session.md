# ADR 0014. Scope LISA's approved egress per session

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** v0.2 coordinator (release item 56)

## Context

LISA's own process traffic leaves through the egress proxy under one `harness-<spawn_id>` credential, issued when Andromeda starts LISA (T06 §4.9.3). LISA serves every session through that single credential: its global undici `ProxyAgent` (T05 §4.6.3, T06 §4.9.3) cannot tell sessions apart, so the proxy cannot tie a connection to a session.

The design table in T06 §4.9.3 used to add to LISA's list the union of the `Approval`-origin `Network` grants of every live harness envelope, and #401 implemented that union. Under it, a host a person approved in session S would be open to all of LISA's traffic, in every session, for as long as S's grant lasts. That includes a host approved for an executor `curl` in S, and a session that is reading injected content. That is wider than what the person approved.

## Decision

The target design is per-session scoping, never the union. The kernel issues each harness session its own proxy credential, and LISA picks the credential of the session it is acting for. A credential's list is the generation's part plus that session's own live `Approval` grants. This needs a T11/LISA-side change and is a v0.2.x item.

Until it ships, LISA's `harness-*` list contains no envelope grants. In v0.2.0 the daemon wires `NoApproved`. An approved `Network` grant applies to executor traffic (`exec-*`, through the envelope snapshot, and only in an untainted session: a tainted session's executions take generation grants alone, `egress_hosts` in T02's `egress.rs`) and never to LISA's own traffic.

## Consequences

- **Security:** fail closed. Approving network access in v0.2.0 does not widen LISA's own (non-exec) traffic. The proxy keeps deciding LISA's connections by the generation's hosts and the posture alone.
- **Reliability and behaviour:** LISA's own network tools that the gate translates to `NetworkRequest` can still be asked and approved, for example `web_search`, and `web_fetch` and `kb_ingest` until release item 52 refuses them. Approving such a call lets it pass `/authorize`, but LISA's connection is still refused unless the generation already allows the host. With session scope, the grant also reaches later executions in that session. This is a v0.2.0 known limitation in the release notes.
- **Compatibility:** #401's `SessionService::approved_network` (the union) is not merged; it is kept as a draft for reference.

## Exit / replacement condition

Lifted when LISA can choose a proxy credential per session (an upstream addendum) and the kernel issues per-session `harness-*` credentials whose lists carry only that session's live `Approval` grants. That change must also say how a session's credential ends when the session closes, its grant expires, or the envelope is re-issued.

# ADR 0005: Identify principals at local control interfaces

- **Status:** Proposed
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

The v1 loopback API authenticates a shared local bearer token. The Linux edge machine needs to distinguish human approval, harness requests, tool execution and observation even when all processes run on one host.

## Decision

Use the peer identity at each Unix control socket and the listener's configured role to establish the principal. Enforce the endpoint matrix at the daemon before dispatch. Reserve operator and trusted-host interfaces for approval and key management. The human interface must remain usable while LISA is stopped.

## Consequences

Socket ownership, account separation and well-defined deployment permissions become part of the interface. Refuse unknown identities. Exercise each protected endpoint with the intended caller and with a caller from another role. Existing v1 clients continue to require their documented credentials during migration. [Shared interface registry](../v0.2/dev/00-conventions.md)

## Exit / replacement condition

Revisit if a supported deployment cannot reliably supply peer credentials or requires a remote principal outside the local ownership model.

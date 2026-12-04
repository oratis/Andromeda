# ADR 0006: Keep provider credentials in the model gateway

- **Status:** Proposed
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

LISA needs model access on behalf of an owner who supplies provider credentials. Giving each harness and tool process the provider secret would also give it the provider account's independent spending authority.

## Decision

Keep secret material in the trust kernel. Accept scoped local gateway credentials from the harness, map model aliases to configured upstream routes and attach the provider credential only to its intended outgoing request. Expose key management through the human control surface.

## Consequences

The gateway is part of the availability and accounting path. Check limits before upstream dispatch, record actual or estimated usage and retain the distinction between attributed and unattributed usage. Diagnostics, audit exports and client error bodies need tests for secret redaction. Validate provider-specific streaming and cancellation before claiming support. [Gateway and secrets design](../v0.2/dev/T05-gateway-secrets.md)

## Exit / replacement condition

Revisit if upstream interfaces change credential handling or if deployment and accounting tests cannot demonstrate the required separation.

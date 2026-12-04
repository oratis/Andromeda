# ADR 0003: Use upstream LISA as the agent harness

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

LISA already owns conversation, model interaction and tool selection. Reimplementing the agent loop in Andromeda would require two implementations to evolve together. The local machine still needs an authority independent of the agent.

## Decision

Use LISA as the harness and place authorization, isolation, key custody, audit and recovery in the Andromeda trust kernel. Contribute needed LISA changes upstream under D9.

## Consequences

The first integration uses an unmodified, pinned release and verifies its gateway, plugin and MCP interfaces. Proposed upstream changes require upstream review and a released version before downstream can depend on their behavior. Tool execution must remain subject to enforcement outside LISA when a hook is skipped or fails.

## Exit / replacement condition

Revisit if upstream changes required for a release gate cannot be obtained and no independently enforceable integration can meet that gate.

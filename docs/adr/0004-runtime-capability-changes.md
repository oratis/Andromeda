# ADR 0004: Apply capability changes in reversible generations

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

The product must let an operator change capabilities through conversation while keeping model output and untrusted session input outside the system's authority boundary.

## Decision

Allow runtime addition, removal and modification of harness capabilities without rebuilding the image or rebooting the machine (D2). Use the three rings and session taint to determine how each proposed change can take effect (D7).

## Consequences

Ring 0 mechanisms change through verified releases. In Ring 1, a clean session may tighten rules automatically and loosening requires out-of-band human approval. In Ring 2, changes involving executable code, new egress or new credential references require confirmation. Reading untrusted input also requires human confirmation for every Ring 1 change and every executable Ring 2 change from that session. Publish approved changes as generations, validate activation, and allow rollback through a control path independent of LISA.

## Exit / replacement condition

Revisit if the system cannot reliably classify changes or preserve a working rollback path, or if runtime changes require a different authority model.

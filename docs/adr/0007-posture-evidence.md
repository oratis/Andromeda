# ADR 0007: Base isolation decisions on observed posture

- **Status:** Proposed
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

A container, a VM and a machine with an owner's personal directories mounted can present different risks for the same command. The existing policy simulator accepts an isolation level from its caller.

## Decision

Have the trust kernel derive posture from host observations and configuration, and have the executor supply evidence for the isolation features applied to each run. Compare the required isolation for the action with that evidence before allowing execution.

## Consequences

Missing observations remain explicit. An operator override and its reason must be visible to audit. Keep the machine boundary, exposure of personal data and per-process isolation separate. Record the posture digest with decisions so an approval can be reconsidered after the deployment changes. [Posture design](../v0.2/dev/T07-env-posture.md)

## Exit / replacement condition

Revisit when a new execution backend or host deployment cannot report the observations needed by the current posture model.

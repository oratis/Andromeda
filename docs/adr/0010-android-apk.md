# ADR 0010: Deliver the Android edition as a standalone APK

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

The Android edition should run locally on phones and cloud Android devices. A client for a remote machine would address a different deployment need, while maintaining a ROM would add a device-specific distribution.

## Decision

Target one standalone APK with the Andromeda userland for physical and cloud Android devices (D5). Schedule this edition for v0.4 and use the A1 terminal-environment feasibility check before committing to A2 packaging.

## Consequences

Packaging must account for the Android lifecycle, process execution limits and the isolation actually available on a device. The A1 checkpoint needs measurements and device tests. Distribution and signing arrangements remain release work.

## Exit / replacement condition

Revisit the APK choice at the A1 checkpoint if the supported device environments cannot reliably run the local harness and trust kernel.

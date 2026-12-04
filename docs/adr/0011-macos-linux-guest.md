# ADR 0011: Host the Linux edition in a macOS virtual machine

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

Mac users need a local Andromeda environment while retaining a boundary between tool processes and the host. A direct macOS port would require separate isolation, packaging and integration work.

## Decision

Deliver the macOS edition as a native host app running a Linux guest with Virtualization.framework (D8). In v0.3, target native full-screen presentation of the guest desktop on launch and distribute the app in a DMG.

## Consequences

The guest reuses the Linux runtime and isolation controls. Explicitly shared host directories cross the VM boundary and must be reflected in posture. Validate full-screen behavior, signing and guest lifecycle on supported Macs before claiming platform support.

## Exit / replacement condition

Revisit if the public virtualization and windowing APIs on supported Macs cannot provide the required guest lifecycle, isolation or display behavior.

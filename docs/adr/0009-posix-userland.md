# ADR 0009: Deliver the Unix edition as a portable userland

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

Maintaining a second operating system distribution would extend responsibility to the kernel and installer. The control plane and agent harness are the components the project needs to port.

## Decision

Define the Unix edition as a portable POSIX userland with FreeBSD as its reference platform (D4). Target this edition in v0.4.

## Consequences

Packages are the primary delivery unit. A jail template or VM image may facilitate evaluation using the host platform's kernel. FreeBSD runtime availability and actual isolation guarantees need platform-specific tests before assigning support levels.

## Exit / replacement condition

Revisit if deployment on the reference platform requires ownership of a kernel or if tested host capabilities cannot enforce the promised isolation.

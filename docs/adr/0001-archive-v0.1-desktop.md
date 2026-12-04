# ADR 0001: Archive the v0.1 desktop line

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Andromeda repository owner

## Context

The v0.1 preview ships a Fedora bootc and KDE desktop. Its installer,
hardware certification, migration tools and OS image tests serve people
who want to run Andromeda on a PC. The selected v0.2.0 scope is a Linux
CLI edge machine with LISA. Maintaining both products on the same branch
would require testing and releasing two systems with different users and
hardware requirements. The [v0.2 handoff](https://github.com/oratis/Andromeda/issues/45)
records the release scope as Q1 and leaves retirement of the desktop line
as a separate decision, D1. The repository owner confirmed D1 on 2026-12-04.

## Decision

End active development of the v0.1 desktop distribution and retain its
reusable Rust control plane on the main branch. Preserve the final desktop revision in the annotated tag
`desktop-v0.1-final` and the `legacy/desktop` branch, protected against
force pushes and deletion, before removing desktop components from main.

## Consequences

- The archived revision preserves the installer, build scripts, hardware
  compatibility data and migration tools together. Existing preview users
  can continue to look up the source that matches their deployment.
- Desktop releases and security fixes on the archived line cease.
  The v0.1 hardware support tiers and application compatibility claims
  apply only to that line. Future graphical clients would need their own
  support scope and acceptance tests.
- The restructuring proceeds in independently revertible pull requests.
  Each must preserve the retained task API and its tests. The decision
  introduces no new dependencies or privileges.

## Exit / replacement condition

Revisit this decision with a superseding ADR if maintainers commit to
funding, testing and supporting a desktop distribution again.

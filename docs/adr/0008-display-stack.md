# ADR 0008: Select the graphical display stack from measurements

- **Status:** Proposed
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

The v0.2.0 release scope is the Linux CLI edition. The later graphical edition needs a display stack and remote access suitable for the same constrained machine. Neither candidate has passed the comparative display tests.

## Decision

Keep the display stack selection open until the T13 comparison of the Wayland and X11 candidates. Record headless startup, idle and interactive resource use, input behavior and client compatibility on the measured images before choosing a default.

## Consequences

The Linux CLI image has no dependency on a display server. LISA-only container measurements do not establish a graphical footprint, input isolation or compatibility result. [Display measurement plan](../v0.2/dev/T13-desktop-console.md)

## Exit / replacement condition

Replace this proposal with the chosen display stack and its measured evidence when the graphical workstream starts.

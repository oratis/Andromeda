# ADR 0002: Build the Linux edition on minimal Debian

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Andromeda maintainers

## Context

The Linux CLI edition needs a small base that can run the Rust control plane, Node and ordinary software build tools. The v0.1 Fedora bootc image also carries a desktop and its update machinery.

## Decision

Use minimal Debian stable as the Linux base (D6). Interpret the two-core, 6 GB machine as having two vCPUs and 6 GB of RAM, and budget the base image to fit a 6 GB disk with room to spare (D3).

## Consequences

Measure the image under a two-CPU, 6 GiB cgroup, recording disk usage separately. Until measured, size and memory limits remain design targets. Replacing the image while preserving the state volume takes over the role of bootc updates. Debian package and source provenance must be tracked for redistribution.

## Exit / replacement condition

Revisit the base if measured footprint, package availability, update recovery or redistribution requirements prevent the Linux edition from meeting its release gates.

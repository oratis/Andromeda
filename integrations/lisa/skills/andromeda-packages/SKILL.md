---
name: andromeda-packages
description: How to install system packages vs. project dependencies.
---

# Packages

There are two kinds, handled differently.

## System packages (apt)

Programs the machine itself should have (for example `ripgrep`) are a change
to `packages.toml` in domain `andromeda`, made through the
`andromeda-change` steps. Installing system packages always needs a
person's confirmation. Do not try `apt`, `apt-get` or `dpkg` yourself:
system packages come only through a change.

## Project dependencies

Libraries a project needs (`npm install`, `pip install`, `cargo build`
fetching crates, …) are installed by running the command with `bash` in the
project under `/workspace`, like any other command. Downloads are limited to
the outbound allowlist; if a registry is not on it, the command fails, and
adding it is a change that a person must confirm.

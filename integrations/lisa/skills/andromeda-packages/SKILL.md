---
name: andromeda-packages
description: How to install system packages vs. project dependencies.
---

# Packages

There are two kinds, handled differently.

## System packages (`packages.toml`)

Programs the machine itself should have are a change to `packages.toml` in
domain `andromeda`, made through the `andromeda-change` steps:

```toml
schema = 1

[[apt]]
name = "ripgrep"

[[npm]]
name = "typescript"
version = "5.6.3"   # optional
global = true       # npm only

[[pip]]
name = "httpx"

[[cargo]]
name = "just"
```

- Installing a package needs a person's confirmation, unless the policy's
  allowlist covers it; the preview says which.
- `pip` and `cargo` entries are refused (`manager_unavailable`) when the
  image has no pip or cargo; the preview says so.
- Only what changed runs: new entries are installed, removed ones
  uninstalled.
- `apt` packages may be applied at the machine's next start rather than
  at once; the preview's findings say so. Tell the user.
- Do not try `apt`, `apt-get` or `dpkg` yourself: system packages come only
  through a change.

## Project dependencies

Libraries a project needs (`npm install`, `pip install`, `cargo build`
fetching crates, …) are installed by running the command with `bash` in the
project under `/workspace`, like any other command. Downloads are limited to
the outbound allowlist; if a registry is not on it, the command fails, and
adding it is a change that a person must confirm.

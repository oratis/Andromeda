# Project map

The [module registry](../../../docs/v0.2/dev/00-conventions.md) defines technical modules, functional modules and executables. The workspace manifest lists the crates available at the current revision.

| Module | Source |
|---|---|
| T01 contracts | `crates/andromeda-core` |
| T02 policy | `crates/andromeda-policy` |
| T03 runtime | `crates/andromeda-runtime` |
| T04 daemon | `crates/andromeda-daemon` |
| T07 probe | `crates/andromeda-env` |
| T10 CLI | `crates/andromeda-cli` |
| T12 image inputs | `images/linux/` |
| T17 CI | `.github/workflows/`, `tests/` |

T05 covers the gateway, T06 execution, T08 the capability store, T09 MCP and T11 LISA. T13–T16 cover future platforms and graphical clients. T18 owns restructuring. Read the corresponding [module design](../../../docs/v0.2/dev/README.md) for acceptance criteria.

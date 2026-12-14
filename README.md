# Andromeda

[简体中文](./README.zh-CN.md)

Andromeda is developing a Linux CLI edge machine with LISA as its agent
harness. The Rust control plane records tasks, evaluates capability-based
policy and serves a local API. Operators can use these components today
while integration of the model gateway, executor and LISA proceeds.

## Run the control plane

Use a Linux or macOS development host, Git and the Rust toolchain selected
by `rust-toolchain.toml`. Run these commands from the repository root.

```sh
cargo build --workspace --locked
cargo run --locked --bin andromeda -- --help
```

### Work with a local task store

A task has a plan, a revision and a history of events. Create a read-only
inspection plan for the current directory and list it in the same store:

```sh
cargo run --locked --bin andromeda -- --state-dir .andromeda/state \
  task create-inspection . --requested-by local-user
cargo run --locked --bin andromeda -- --state-dir .andromeda/state task list
```

The first command records a task and its file capability. It does not run a
tool or inspect the directory contents. Use the returned task ID for
`task show`, `task evaluate`, `task transition` and `task record-outcome`.
Transitions require the expected revision so a stale writer can retry
after reading the current record.

### Connect to the daemon

Run the daemon in its own terminal. The state and token share a private
directory in this development example.

```sh
mkdir -p .andromeda
chmod 700 .andromeda
cargo run --locked --bin andromedad
```

The development defaults are `127.0.0.1:7777` for the listener,
`.andromeda/state` for task data and `.andromeda/taskd-token` for the local
bearer token. From a second terminal in the repository:

```sh
cargo run --locked --bin andromeda -- \
  --connect http://127.0.0.1:7777 \
  --auth-token-file .andromeda/taskd-token task list
```

`--connect` selects the HTTP service. `--state-dir` accesses a file store
directly. Select one for each task command. Connected lists contain
summaries. Connected `task show` returns a single task with a bounded
event history and accepts `--events` to select a larger window.
[Task API and storage](./docs/development/task-control-plane.md)

### Inspect the environment

```sh
cargo run --locked --bin andromeda -- doctor --probe
```

With andromedad running and serving `GET /v2/posture` (it arrives with
startup step 7), `doctor --probe` prints the environment report
andromedad collected (operator and host only): the boundary, mounts,
cgroup limits, kernel facts and the sandbox's facts as its privileged
helper reports them. Missing observations are explicit nulls. The report
omits serial numbers and stable device identifiers. `andromeda doctor`
without `--probe` runs the checks. `hardware probe` now points here; the
v0.1 hardware certification and profile migration tools are available
from the desktop archive.

## Implementation status

| Available on main | Current behavior |
|---|---|
| Task contracts | Validate action plans, risk floors and evidence-bearing outcomes |
| Policy evaluation | Evaluate proposed actions against capabilities and denials |
| Task runtime | Persist revisions and serialize concurrent updates |
| Local API | Bearer-authenticated health and task endpoints, including `/v1/tasks` |
| Developer CLI | Operate a task store directly or through the daemon |
| Host probe | Read platform information on Linux and macOS |

The M1 Linux CLI milestone adds the model gateway, key custody, tool
execution, environment posture, LISA integration and a distributable
Linux image. Until those components pass their gates, isolation supplied
to the policy evaluator is an input assertion. Task creation and policy
evaluation alone do not execute an action.
[Milestones and acceptance gates](./docs/v0.2/04-roadmap.md)

## Repository layout

| Path | Contents |
|---|---|
| `crates/andromeda-core` | Action, capability and task contracts |
| `crates/andromeda-policy` | Deterministic policy evaluator |
| `crates/andromeda-runtime` | Task service and file store |
| `crates/andromeda-daemon` | Local HTTP service and `andromedad` binary |
| `crates/andromeda-cli` | CLI and loopback client |
| `crates/andromeda-env` | Host probe and report types |
| `images/linux/` | Linux image inputs |
| `tests/` | Documentation checks, shell helpers and CI scripts |
| `docs/adr/` | Architecture decisions |

## Verify a checkout

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tests/docs/check_links.py
```

The JSON report fixture protects probe compatibility. The daemon's wire
tests cover task and summary serialization and the event window on reads.
[Contributing guide](./CONTRIBUTING.md)

## Documentation

- [Development quick start](./docs/development/getting-started.md)
- [v0.2 product scope and design decisions](./docs/v0.2/README.md)
- [Target architecture](./docs/v0.2/02-target-architecture.md)
- [Shared conventions and interface registry](./docs/v0.2/dev/00-conventions.md)
- [Module designs and work items](./docs/v0.2/dev/README.md)
- [Architecture decision records](./docs/adr/README.md)

## History

The v0.1 line delivered a Fedora bootc and KDE desktop preview. The
`desktop-v0.1-final` tag preserves the last desktop baseline and the
protected `legacy/desktop` branch keeps the installer, migration tools,
hardware manifests and their tests available for inspection.
[Archived documentation and path index](./docs/legacy/desktop-v0.1/README.md)

## Security and license

The daemon requires a local token, and the policy engine evaluates only
the information supplied to it. Read the current trust boundaries before
using the development build. Report vulnerabilities through GitHub
Security Advisories. [Security policy](./SECURITY.md)

Andromeda is distributed under the [Apache License 2.0](./LICENSE).

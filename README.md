# Andromeda

[![CI](https://github.com/oratis/Andromeda/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/oratis/Andromeda/actions/workflows/ci.yml)

[简体中文](./README.zh-CN.md)

Andromeda is a small Linux container for running an AI agent that can work
on its own system without holding the keys to it. A Rust kernel service
keeps the model API keys, runs the agent's commands under a separate account,
asks you before risky actions and records what happened. The agent inside is
[LISA](https://github.com/oratis/LISA), an open-source agent from the same
author, used without patches.

> **Status: v0.2.2, an early release.** It ships the Linux CLI container and is
> meant for one owner per machine. LISA runs inside, and you talk to it in a
> browser ([step 4](#4-talk-to-lisa)). On an older version, please
> [upgrade](https://github.com/oratis/Andromeda/releases/tag/v0.2.2). Read
> [Known limitations](#known-limitations) before giving it untrusted content or
> credentials that matter.

## Why

An agent that can run commands usually runs them as itself. The process that
reads a web page also holds the API key, can edit its own permission rules,
and answers its own approval prompts. A sandbox around that process protects
the host. By itself it does not protect the key, the rules or the approvals
inside.

Andromeda puts a boundary inside the machine instead:

- The agent process never receives a model provider key. It gets a token that
  is only good for the local gateway.
- Commands run as a third account that cannot read the kernel's state or the
  agent's home directory.
- The agent can propose changes to its own tools, skills and policy.
  Loosening a rule takes a person, in a separate terminal.

## Quick start

You need a Linux container host (x86-64 or arm64) with Docker, 2 CPUs and
6 GB of memory for the container, and an API key for a supported model
provider. Linux 6.7 or newer is recommended
([why](#known-limitations)).

### 1. Verify the image

Needs [cosign](https://github.com/sigstore/cosign) 3 or newer. The digest is
the multi-architecture index of `0.2.2-cli`.

```sh
IMAGE=ghcr.io/oratis/andromeda@sha256:9c6e8dfff2a4e836280b51cd25e2be5a4f1d571a72db61b0c834976741bd44e2

cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github\.com/oratis/Andromeda/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### 2. Start it and add a key

```sh
docker volume create andromeda-state
docker volume create andromeda-ws

docker run -d --name andromeda \
  --cpus 2 --memory 6g --memory-swap 6g --stop-timeout 45 \
  --tmpfs /run:rw,nosuid,nodev,mode=0755,size=16m \
  -v andromeda-state:/var/lib/andromeda -v andromeda-ws:/workspace \
  "$IMAGE"

docker exec -it andromeda andromeda setup     # provider, key (not echoed), default model
docker exec andromeda andromeda doctor        # what isolation is actually in effect
```

Add `--cap-add NET_ADMIN` to `docker run` before the agent handles untrusted
content. It lets Andromeda install a packet filter in the container's own
network namespace, so that direct connections are dropped and not only
discouraged. `doctor` reports which of the two you have.

### 3. Run something in the sandbox

```sh
docker exec andromeda andromeda exec --cwd /workspace -- id -un   # prints: agent
docker exec andromeda andromeda audit tail                        # the record of that run
docker exec -it andromeda andromeda console                       # pending approvals
```

If the first command is refused with `cwd /workspace is outside the profile`,
your Docker keeps its data on a disk of its own, as Colima does, and v0.2.2
does not recognise the two volumes there.
[Known limitations](#known-limitations) has the workaround.

### 4. Talk to LISA

On the machine that runs the container, install `socat`, then:

```sh
docker exec andromeda andromeda chat     # says whether LISA is ready, and what to run

socat TCP-LISTEN:5757,bind=127.0.0.1,reuseaddr,fork \
  EXEC:'docker exec -i andromeda andromeda chat pipe'
```

Open <http://127.0.0.1:5757/> in a browser, and stop `socat` with Ctrl-C when
you are done. **While it runs, any user or program that can connect to that
port on your machine can talk to LISA as you**, because LISA does not ask for a
login. It cannot decide Andromeda's approvals or read a provider key.

CI checks the relay, `andromeda chat pipe`, in a real container. `socat`
together with a browser has not been tested yet.
[Installation and first use](./docs/development/install-and-first-use.md)
(Chinese) covers approvals, backup, upgrades and what to do when it does not
connect.

### Standalone CLI

The image already contains the `andromeda` CLI. The
[v0.2.2 release](https://github.com/oratis/Andromeda/releases/tag/v0.2.2)
also has it as a binary for Linux (x86-64, arm64, static) and macOS (arm64).
These archives hold only the CLI, not the kernel service.

```sh
gh release download v0.2.2 --repo oratis/Andromeda \
  --pattern 'andromeda-v0.2.2-x86_64-unknown-linux-musl.tar.gz' --pattern 'SHA256SUMS*'

cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/oratis/Andromeda/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS   # macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
```

The release notes also cover build provenance (`gh attestation verify`),
SBOMs and the image with the corresponding sources.

## What it does

| Capability | How it works | Try it |
|---|---|---|
| Key custody and model gateway | Keys stay with the kernel service, which adds them to outgoing requests. Built-in providers: Anthropic, OpenAI, Gemini, xAI, Moonshot (Kimi), OpenRouter, DeepSeek, or a local OpenAI-compatible endpoint. | `andromeda keys list` |
| Isolated execution | Commands run as the `agent` account with resource limits, `no_new_privs`, Landlock and seccomp. Network access goes through a proxy with an allowlist. | `andromeda exec --cwd /workspace -- id -un` |
| Out-of-band approval | Risky actions such as `git push` or a package install wait for a person. An approval is bound to a digest of the exact action. | `andromeda approvals list` |
| Changes with rollback | The agent proposes changes to tools, skills, models and policy. Each applied change is a new generation that you can diff or roll back. | `andromeda gen list` |
| Audit and usage | Decisions, executions and model requests go to a hash-chained log. Usage is counted by provider, model, session and day, with daily and monthly budgets. | `andromeda audit verify` |
| Stop and recovery | An emergency stop, offline rescue commands, and export and import of the state volume. | `andromeda stop`, then `andromeda resume` |

Run these with `docker exec -it andromeda …`. LISA reaches some of the same
functions through a built-in MCP server, with fewer rights than you have.
`andromeda --help` lists all commands.

## Architecture

```mermaid
flowchart TB
    you["You<br/>root or the andromeda-operators group"]

    subgraph box["Container (Debian, no display packages)"]
        kernel["andromedad: trust kernel<br/>account andromeda<br/>policy · keys · approvals · generations · audit"]
        gateway["Model gateway and egress proxy<br/>127.0.0.1:7780, part of andromedad"]
        lisa["LISA: agent harness<br/>account lisa<br/>holds a gateway token only"]
        spawner["Privileged spawner"]
        tool["Commands<br/>account agent<br/>Landlock · seccomp · limits"]
    end

    providers["Model providers"]
    net["Allowed hosts"]

    you -- "CLI: keys, approvals, stop" --> kernel
    you -- "web chat, container loopback only" --> lisa
    lisa -- "proposes actions and changes" --> kernel
    lisa -- "model requests" --> gateway
    kernel -- "authorized actions" --> spawner --> tool
    tool -- "network access" --> gateway
    gateway -- "adds the real key" --> providers
    gateway -- "allowlist" --> net
```

The kernel identifies callers by the credentials of their Unix socket
connection, not by what they claim. What the agent may change is split into
three rings: the kernel itself (never through chat), rules and parameters
(loosening needs your confirmation), and content such as skills and tools.
[Target architecture](./docs/v0.2/02-target-architecture.md) (Chinese)

## Security model

**In scope.** An agent that was talked into something harmful, by a web page,
a repository or a tool result, should not be able to read provider keys,
approve its own requests, rewrite the kernel or its policy, or erase the
record.

**Out of scope.** A malicious container host or root administrator, container
escapes, and several users sharing one machine. The audit chain shows
truncation and edits, but does not stop someone with root.

CI enforces these acceptance gates, among others, on amd64 and arm64:

- isolation attempts from the tool account, directly and through the executor
  ([G-S1](./tests/adversarial/g-s1-tool-isolation.sh));
- 12 prompt-injection cases with a scripted model
  ([G-S3 corpus](./tests/injection/corpus));
- a search for a canary provider key in everything LISA's and the agent's
  accounts can read ([G-D2](./tests/acceptance/g-d2-key-canary.sh));
- direct proposals to change the kernel's own parts, all of which must be
  refused ([G-S4](./tests/acceptance/g-s4-ring0.sh));
- one streamed chat and one tool call through each of six providers, against
  mock servers ([G-D1](./tests/acceptance/g-d1-providers-mock.sh));
- a compressed image of at most 350 MiB, and a container start within 5 seconds.

Several gates are not enforced yet, including the ones for taint tracking and
for injection through MCP and channels. The
[gate registry](./tests/acceptance/gates.toml) lists the state of each.
[Threat model v1 draft](./docs/andromeda-threat-model-v1.md) (Chinese)

### Known limitations

- **The chat has no login.** While you forward it to your machine (step 4),
  every local user and program that can connect to the port can talk to LISA
  as you. Do not do this on a machine you share.
- **On Colima, v0.2.2 hides the workspace from commands.** Colima keeps
  Docker's data on a disk of its own, and v0.2.2 knows a named volume only by
  Docker's default path. It takes both volumes for host directories of unknown
  origin, counts them as personal data and hides them from commands: step 3 is
  refused with `cwd /workspace is outside the profile`, and `doctor` shows
  `Personal   /var/lib/andromeda, /workspace (hidden from tools)`. Any Docker
  whose data directory is not `/var/lib/docker` on the host's root filesystem
  is affected. Until
  the next release, replace `-v andromeda-ws:/workspace` in step 2 with
  `--tmpfs /workspace:rw,nosuid,nodev,exec,mode=2775,uid=1000,gid=953,size=512m`.
  That workspace is memory: it counts against `--memory`, and it is empty
  again after every restart of the container, so copy out what you want to
  keep. The posture stays `personal` because of the state volume; that is the
  stricter of the two. On `main` both volumes are recognised. The code that
  decides this was run inside a container on Colima; a whole image built from
  `main` has not been run there yet.
- **A file whose diff is over 64 KiB cannot be approved**, only denied:
  Andromeda does not show it in full. Have the agent split it. Bytes that are
  not text take four characters each, so keep a script and its archive in two
  files.
- **Without `NET_ADMIN`, the network boundary is partly cooperative.**
  LISA's subagents, task engine and connectors can then fetch a URL with a
  literal IP address directly, past the proxy.
- **On kernels older than 6.7 without `NET_ADMIN`**, commands may reach LISA's
  web port and act as its owner. `doctor` fails with
  `lisa_web_loopback_trusted`.
- **LISA's `web_fetch`, `kb_ingest` and `watch_create` are refused**, and its
  remote HTTP MCP servers cannot connect. The agent reads pages with `curl` in
  the executor instead.
- **Local (stdio) MCP servers run as LISA's account**, outside the executor.
  Add only ones you trust.
- **Not every tool call passes the policy gate.** LISA's own file tools run in
  its process and are not decided or recorded one by one. Subagents and
  scheduled runs do not trigger the hook; their commands still go through
  the executor, but may be attributed to the wrong session. A hook killed by
  the system lets its call through.
- **Per-session model budgets do not work yet.** Daily and monthly ones do.
- **Providers are tested against mock servers.** The live-provider workflow has
  not run with real keys yet.

The [release notes](https://github.com/oratis/Andromeda/releases/tag/v0.2.2)
and the [residual risks](./docs/v0.2/dev/README.md#8-已知残余风险) (Chinese) have
the details.

## Status and roadmap

| Version | Scope |
|---|---|
| **v0.2.2** (released 2026-12-24) | Fixes from a review of v0.2.1; one closes a way around the model allowlist |
| v0.2.1 (released 2026-12-23) | `andromeda chat`, and fixes from a review of v0.2.0 |
| v0.2.0 (released 2026-12-21) | Linux CLI container for amd64 and arm64, standalone CLI |
| v0.2.x (planned) | `web_fetch` through the proxy, sandboxed MCP servers, per-session network access for LISA |
| v0.3 (planned) | Graphical desktop and a macOS app |
| v0.4 (planned) | FreeBSD and Android |

[Roadmap and acceptance gates](./docs/v0.2/04-roadmap.md) (Chinese)

## Repository layout

| Path | Contents |
|---|---|
| `crates/andromeda-daemon` | `andromedad` and the container's init process |
| `crates/andromeda-policy`, `-gateway`, `-executor` | Policy decisions, model gateway and keys, sandboxed execution |
| `crates/andromeda-harness`, `-runtime`, `-state` | Changes and generations, durable records, state export and import |
| `crates/andromeda-cli`, `-mcp` | The `andromeda` CLI and the MCP server for LISA |
| `crates/andromeda-core`, `-env`, `-pax` | Shared contracts, environment detection, archive reader |
| `integrations/lisa` | LISA plugin, skills, launch settings and version pin |
| `images/linux` | Container image build |
| `tests` | Acceptance gates, adversarial and injection tests, image, footprint and CI checks |
| `docs` | Design documents, architecture decisions, development guides |

## Build from source

The Rust workspace builds on Linux and macOS with the toolchain pinned in
`rust-toolchain.toml`:

```sh
cargo build --workspace --locked
cargo test --workspace --locked
```

Building the image needs Docker with buildx and Python 3.11 or newer:

```sh
images/linux/build.sh --target cli --arch amd64   # or arm64
```

[Developer guide](./docs/development/getting-started.md) (Chinese)

## Contributing and documentation

Start with [CONTRIBUTING.md](./CONTRIBUTING.md). Report vulnerabilities
privately through GitHub Security Advisories, as described in
[SECURITY.md](./SECURITY.md). Most design documents are in Chinese:

- [Documentation index](./docs/README.md)
- [v0.2 scope and decisions](./docs/v0.2/README.md)
- [Module designs and work items](./docs/v0.2/dev/README.md)
- [Architecture decision records](./docs/adr/README.md)
- [Supply chain](./docs/development/supply-chain.md)

## History and license

v0.1 was a desktop operating system preview based on Fedora bootc and KDE. It
is archived in the `desktop-v0.1-final` tag and the `legacy/desktop` branch.
[Archive index](./docs/legacy/desktop-v0.1/README.md)

Andromeda is distributed under the [Apache License 2.0](./LICENSE). LISA is
distributed under the MIT License.

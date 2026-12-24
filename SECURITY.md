# Security Policy

## Supported versions

| Version | Security reports |
|---|---|
| v0.2.2 and `main` | Accepted |
| v0.2.1 and v0.2.0 | Upgrade to v0.2.2, which fixes problems described in its release notes |
| v0.1 desktop preview (`legacy/desktop`) | End of support |

v0.2.2 is a release of the Linux CLI edge machine: a container with the `andromedad` kernel service and the LISA agent. It is meant for one owner per machine. No external security audit has been published, and some of its acceptance gates are not enforced yet (see [Limits](#limits)). Do not use it as the only protection for production secrets.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories for `oratis/Andromeda`. Include:

- affected commit or image digest, and platform;
- threat model and required attacker access;
- minimal reproduction;
- expected and actual policy decision;
- impact on confidentiality, integrity, availability or recovery.

Do not open a public issue for an unpatched vulnerability involving privilege boundaries, credential exposure, sandbox or filesystem escape, policy or approval bypass, audit tampering, or unsafe update or recovery behavior.

## Threat model

[`docs/andromeda-threat-model-v1.md`](./docs/andromeda-threat-model-v1.md) covers v0.2. It is still a draft. [`docs/andromeda-threat-model.md`](./docs/andromeda-threat-model.md) (v0) covers the v0.1 task control plane; its section 7 lists what a PR crossing a privilege boundary must supply. Both are in Chinese, like most of `docs/`.

The main attacker is an agent that was steered by untrusted content. These are out of scope:

- a malicious container host, root administrator or physical administrator;
- escapes from the container itself;
- several users who do not trust each other on one machine.

## Current security invariants

**Identity.** The control socket identifies a caller by its peer credentials. The tool account and LISA's account are matched before root and the operators group. Neither of them can manage keys or decide approvals. An approval is also refused when the deciding process comes from an agent surface.

**Keys.** Provider keys are held by `andromedad`, which adds them to outgoing requests. LISA gets a gateway token instead. The token is bound to LISA's UID, and an emergency stop revokes it.

**Execution.** The executor runs commands as a separate account with resource limits, `no_new_privs`, Landlock and seccomp. It refuses to run them when its sandbox is not available. The isolation level comes from what `andromedad` observes on the machine, and `andromeda doctor` reports it.

**Policy.** Deny rules override grants, and paths are normalized before matching. Kernel rules, such as those for cloud metadata addresses and privilege tools, cannot be loosened by configuration.

**Approvals.** An approval is bound to a digest of the exact action or change and expires. Loosening a rule needs one.

**Changes.** Each applied change to the agent's configuration creates a generation that can be rolled back.

**Audit.** The log is append-only and hash-chained. `andromeda audit verify` checks it.

**Network.** The image's listeners are on the container's loopback. Commands reach the network through a proxy with an allowlist.

**Releases.** Images and checksums are signed with Sigstore. The [release notes](https://github.com/oratis/Andromeda/releases/tag/v0.2.2) give the verification commands.

## Limits

- **Gates.** CI enforces the isolation tests for the tool account (G-S1), a prompt-injection corpus with a scripted model (part of G-S3), a search for a canary provider key in what LISA's and the agent's accounts can read (G-D2), and direct proposals to change the kernel's own parts (part of G-S4). It does not yet enforce the gates for taint tracking and injection through MCP and channels (other parts of G-S3), or for kernel changes proposed through injected content (the other part of G-S4). The [gate registry](./tests/acceptance/gates.toml) has the full state.
- **Keys at rest.** Keys are stored unencrypted, in files only the kernel's account can read. Anyone who can read the state volume from the host can read them.
- **Direct starts.** In v0.2.0, running `/usr/bin/lisa` in the container starts LISA as the calling user, outside the gateway, the policy gate and the executor. Since v0.2.1 that command starts nothing and points to `andromeda chat`.
- **Chat forwarding.** `andromeda chat` lets a forwarder on the host reach LISA's web chat, which has no login. While the forwarder runs, any local user or program that can connect to its port can act as LISA's owner. It cannot decide Andromeda's approvals or read provider keys. Listen on loopback only, and stop the forwarder after use.
- **Hooks.** LISA's own file tools are not decided or recorded one by one. Subagents and scheduled runs do not trigger the policy hook; their commands go through the executor instead. A hook killed with SIGKILL lets its call through.
- **LISA's web port.** LISA treats every loopback client as its owner. The executor blocks its commands from that port with Landlock (Linux 6.7 or newer) or with a packet filter (`CAP_NET_ADMIN`). With neither, `doctor` fails with `lisa_web_loopback_trusted`.
- **Egress.** Without `CAP_NET_ADMIN`, some of LISA's own requests can bypass the proxy by using a literal IP address.
- **MCP servers.** A stdio MCP server added to LISA runs as LISA's account, outside the executor.
- **Packages.** Approved system package changes run with root privileges. In a default container, protected system files are checked and restored afterwards, not made read-only.
- **Audit.** The hash chain shows edits and gaps. It cannot stop someone with root, and it cannot prove on its own that the newest records were not cut off.

The [residual risks](./docs/v0.2/dev/README.md#8-已知残余风险) (Chinese) give the reasons and the planned fixes.

## v0.1 task API

`andromedad` started without a configuration still serves the v0.1 task API, for development. The release image does not open this listener. The following applies to that API only:

- It listens on loopback unless explicitly overridden, and requires a local bearer token on every request. The token separates the service account and root from other local users. It is neither user identity nor remote authentication.
- It records and evaluates tasks but does not run them. The isolation level and the confirmation of an external side effect are asserted by the caller.
- Capabilities are self-issued unless a keyring is configured, so an authenticated caller can mint its own.
- A plan cannot declare a risk level below the floor of the action kind it selected, and a task cannot reach `succeeded` without evidence for every action. No independent verifier checks that evidence.

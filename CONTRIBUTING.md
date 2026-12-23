# Contributing to Andromeda

Andromeda v0.2.0 is the first release of the Linux CLI edge machine. Contributions should reduce uncertainty while preserving explicit security and platform and isolation boundaries.

## Local checks

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
git diff --check
python3 -m unittest discover -s tests/ci   # changes to tests/, .github/, images/ or docs/
```

The last line needs Python 3.11 or later: with an older one, such as the 3.9
macOS ships, it only prints `No module named 'tomllib'` for most files. Name
a newer one (`python3.12 -m unittest …`); CI runs 3.12.

## Module designs and work items

Use the [shared conventions](./docs/v0.2/dev/00-conventions.md) and its
work-item format in section 9. Link each PR to the relevant module section
and include evidence for its acceptance criteria.

## Pull requests

- Keep one architectural concern per PR.
- Explain the user outcome, security boundary, failure path, and validation.
- Add tests for every state transition, policy rule, parser, or compatibility decision.
- Document the evidence for any change to an isolation posture or security claim.
- Do not add privileged execution, network listening beyond loopback, credential access, firmware writes, disk mutation, or external side effects without a threat model and explicit maintainer review.
- Prefer public, versioned interfaces and upstream contributions over long-lived forks.

## Architecture decisions

Material decisions should include an ADR under [`docs/adr/`](docs/adr/) — copy
[`docs/adr/0000-template.md`](docs/adr/0000-template.md) — with:

1. context and user problem;
2. options considered;
3. selected decision;
4. security, reliability, compatibility, and licensing consequences;
5. an exit or replacement condition.

## Rust

- Use the pinned toolchain and follow [the Rust conventions in section 8](./docs/v0.2/dev/00-conventions.md).
- Unsafe Rust is forbidden across the workspace.
- Public fallible functions document their error conditions.
- Models may propose data, but deterministic code owns policy, state transitions, execution, verification, and persistence.

## Licensing

Contributions are accepted under Apache-2.0. New dependencies must have a compatible license and a clear upstream source. Firmware, fonts, codecs, model weights, proprietary SDKs, and data files require artifact-level review rather than assumptions based on the surrounding project.

CI runs `cargo deny check bans licenses sources` for dependency and license policy, and `cargo audit` for advisories.

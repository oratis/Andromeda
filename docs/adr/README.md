# Architecture Decision Records (ADRs)

This directory holds Andromeda's Architecture Decision Records. An ADR captures a
single material design decision, the context that forced it, and the
consequences the project accepts as a result.

## When to write one

Write an ADR for any decision that is expensive to reverse or that changes a
system boundary — for example: a new privileged surface or trust boundary, a
change to the deterministic policy/state model, a hardware-support or
`SupportTier` semantics change, an update/rollback contract, or a dependency with
non-trivial licensing or provenance implications. Routine or easily reversible
changes do not need one. See [`CONTRIBUTING.md`](../../CONTRIBUTING.md) for the
required content of an ADR.

## Process

1. Copy [`0000-template.md`](./0000-template.md) to
   `NNNN-short-decision-title.md`, using the next unused four-digit number.
2. Fill in Context, Decision, and Consequences. Start the ADR at status
   **Proposed**.
3. Open a pull request with the ADR alongside the change it justifies. Keep one
   architectural concern per PR.
4. When the decision is agreed, set the status to **Accepted**. Never edit the
   substance of an accepted ADR; instead add a new ADR and mark the old one
   **Superseded by ADR-NNNN**.

## Index

| ADR | Title | Status |
|---|---|---|
| [0000](./0000-template.md) | Template (not a decision) | — |
| [0001](./0001-archive-v0.1-desktop.md) | Archive the v0.1 desktop line | Accepted |
| [0002](./0002-minimal-debian.md) | Build the Linux edition on minimal Debian | Accepted |
| [0003](./0003-lisa-harness.md) | Use upstream LISA as the agent harness | Accepted |
| [0004](./0004-runtime-capability-changes.md) | Apply capability changes in reversible generations | Accepted |
| [0005](./0005-local-principals.md) | Identify principals at local control interfaces | Proposed |
| [0006](./0006-model-key-custody.md) | Keep provider credentials in the model gateway | Proposed |
| [0007](./0007-posture-evidence.md) | Base isolation decisions on observed posture | Proposed |
| [0008](./0008-display-stack.md) | Select the graphical display stack from measurements | Proposed |
| [0009](./0009-posix-userland.md) | Deliver the Unix edition as a portable userland | Accepted |
| [0010](./0010-android-apk.md) | Deliver the Android edition as a standalone APK | Accepted |
| [0011](./0011-macos-linux-guest.md) | Host the Linux edition in a macOS virtual machine | Accepted |
| [0012](./0012-package-operation-scope.md) | Bind package grant signatures to permitted operations | Accepted |
| [0013](./0013-unrated-denials.md) | Preserve explicitly unrated authorization denials | Accepted |
| [0014](./0014-harness-egress-per-session.md) | Scope LISA's approved egress per session | Accepted |

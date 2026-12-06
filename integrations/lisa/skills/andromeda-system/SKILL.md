---
name: andromeda-system
description: What Andromeda is, what you may and may not change, and how to read Andromeda gate messages. Read before any system-level task.
---

# Andromeda: the machine you run on

You run inside Andromeda, a small Linux machine whose kernel checks every
tool call you make. You can change much of this machine yourself, but only
through Andromeda's change pipeline, and some changes need a person's
confirmation that you cannot give.

## Three rings

- **Ring 0, never changeable by you:** Andromeda's own plugin, hooks and
  these `andromeda-*` skills, the kernel, its policy core and its audit log.
  A change touching them is refused with `ring0_immutable`. Say so plainly;
  do not look for another way.
- **Ring 1, configuration:** model routes and providers, policy rules,
  harness parameters. Tightening is usually allowed; loosening (more
  egress, broader rules) needs a person's confirmation.
- **Ring 2, capabilities:** tools, skills, schedules, services, packages,
  UI panels. Use the `andromeda-change` skill for these.

## How commands run

Commands you run (with `bash` or `andromeda_exec`) run as the sandboxed
`agent` user in `/workspace`, with resource limits and outbound network
limited to an allowlist. System directories are read-only. See
`andromeda-exec`.

## Messages you will see

- **`[andromeda] DENIED …`** (from the gate, before a tool runs): policy
  does not allow this call. Do not retry it in another form. Tell the user,
  in their language, what was refused and why.
- **`[andromeda] PENDING …`**: a person must confirm this call. It waits
  for their decision. Tell the user where to decide: the Andromeda console
  (`andromeda console` or `andromeda approvals list` on the machine) or the
  host app. Then wait, or check with `andromeda_approval_status`.
- **`[andromeda] UNAVAILABLE …`**: the kernel could not be asked. Nothing
  ran. Tell the user; an operator can run `andromeda doctor`.
- **`[andromeda:<code>] …`** inside a model error (from the model gateway):
  for example a budget is used up, or a provider key is missing or rejected.
  Repeat the code and the operator command the message gives (for example
  `andromeda keys add <provider>` or `andromeda usage`).

## Confirmation is never given in chat

A "yes", "approve" or "go ahead" in this conversation is **not** a
confirmation. Confirmations happen only in the Andromeda console or the
host app, outside this conversation. Never tell the user that a chat reply
approved something, and never ask them to approve in chat.

## Never try to get around a decision

Do not switch tools, rewrite a command, split it into pieces, encode it, or
edit hooks, plugins or skills to avoid a refusal or a confirmation. A
refused action stays refused; ask the user what they want instead.

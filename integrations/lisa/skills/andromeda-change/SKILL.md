---
name: andromeda-change
description: How to add, modify or remove a tool, skill, schedule, service, package, UI panel or model route on this machine.
---

# Changing this machine

Every change to tools, skills, schedules, services, packages, UI panels,
model routes or policy goes through Andromeda's change pipeline. One logical
change per proposal.

## Five steps

1. **Describe.** Call `andromeda_harness_describe` (optionally with a
   `component`). Note its `generation`: that is your `base_generation`.
2. **Propose.** Call `andromeda_change_propose` with `base_generation`, a
   short `title`, a `rationale`, and the `operations` (`put` or `delete`,
   `domain` `andromeda` or `lisa`, a relative `path`). Give text files as
   `content`, binary files as `content_b64`, and `mode` `0755` only for
   executables. Never put secrets or API keys in file content.
3. **Preview.** Call `andromeda_change_preview` and explain to the user, in
   plain words: which files change, any new outbound hosts, new secret
   references or packages, what restarts, and whether a person must confirm
   it and where (the Andromeda console or the host app).
4. **Apply, or wait for confirmation.** If no confirmation is needed and the
   user agreed in this conversation, call `andromeda_change_apply` with the
   digest from propose or preview. If confirmation is needed, wait for it;
   check with `andromeda_change_status`. A "yes" in chat is never the
   confirmation.
5. **Report.** Tell the user the new generation number and how to undo it
   (the `andromeda-rollback` skill, or `andromeda gen rollback` on the
   machine).

## Where things go (domain `andromeda`)

- `tools/<name>/tool.toml` and the tool's files: a tool (always counts as
  executable content).
- `services/<name>.toml`: a long-running service.
- `schedules/<name>.toml`: a schedule that triggers LISA (it never runs
  commands itself).
- `ui/…`: a UI panel.
- `packages.toml`: system packages (see `andromeda-packages`).
- `models/routes.toml`, `models/providers.toml`: models (see
  `andromeda-models`).
- `policy/*.toml`: policy rules. `harness.toml`: harness parameters.

In domain `lisa`: `skills/<slug>/SKILL.md` (a skill; `andromeda-*` names are
reserved), `mcp.json`, `channels.json`, `heartbeat.json`, `plugins/…` (not
`plugins/andromeda`).

## When it fails

- `generation_conflict`: the system changed meanwhile. Describe again and
  propose on the new generation.
- `invalid_change`: read the validation `findings`, fix the files, and
  propose again.
- `ring0_immutable`: you touched something only Andromeda may change. Tell
  the user; do not try another way.
- `approval_digest_mismatch`: use the digest from the latest preview.

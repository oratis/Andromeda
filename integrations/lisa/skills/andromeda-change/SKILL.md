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
4. **Apply, or wait for confirmation.**
   - No confirmation needed: once the user agreed in this conversation, call
     `andromeda_change_apply` with the change id and the digest from propose
     or preview.
   - Confirmation needed: tell the user the pending item's short id (the
     `approval` in the change's `decision`), where to confirm (the Andromeda
     console or the host app), and that replying to you does not confirm
     it. Then check with `andromeda_change_status` and the change's id.
     When its state is `approved`, call `andromeda_change_apply` with the
     same digest: a confirmed change is not applied until you do.
   - `rejected`: tell the user. `superseded` (another change was applied
     first): describe again and propose again on the new generation.
   - A "yes" in chat is never the confirmation.
5. **Report.** Tell the user the new generation number, whether its
   verification passed (the change's `result`; a failed verification is
   rolled back automatically), and how to undo it (the `andromeda-rollback`
   skill, or `andromeda gen rollback` on the machine).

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

- A skill is its `SKILL.md` and plain files. `tool.js` and `approved.json`
  (executable skills) are refused: make a tool instead.
- A new MCP server, in `mcp.json` or in a plugin's `.mcp.json`, always
  needs the user's approval. Tell the user plainly that in this version a
  third-party server is not sandboxed: a local (stdio) server runs as your
  own child process, with your privileges, network and environment.

## Manifest templates

The templates show the usual fields; leave out optional ones you do not
need. The parsers accept a few more (a tool: `taint_output`,
`requires.profile`, `[selftest]`; a service: `profiles`, `after`, `env`,
`critical`, `[stop]`, the ready check's `target`) and refuse any field
they do not know (`invalid_change`).

`tools/<name>/tool.toml` (`<name>` is the directory's name, and does not
start with `andromeda_`):

```toml
schema = 1
name = "repo_digest"
description = "Summarize a git repository"
expose_to_harness = true

[entry]
type = "command"                  # command | mcp_stdio | mcp_http
argv = ["./repo-digest", "--json"] # relative to the tool's directory
# url = "https://…"               # for type = "mcp_http", instead of argv

[input]
schema = "schema/input.json"      # JSON Schema, relative to the tool's directory

[requires]
files = [{ root = "${workspace}", access = "read" }]
network = []                      # host names; each one is new egress
secrets = []                      # secret names; each one is a new reference

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576
```

`services/<name>.toml`:

```toml
schema = 1
name = "notes_sync"
account = "tool"
argv = ["/workspace/notes/sync", "--watch"]
cwd = "/workspace"
profile = "desktop"                # the built-in profile that runs tool services
restart = "on-failure"            # always | on-failure | never

[ready]
kind = "none"                     # none | http | tcp | file | delay
```

`schedules/<name>.toml` (UTC; `cron` or `every`, not both):

```toml
schema = 1
name = "morning_review"
enabled = true
cron = "0 7 * * *"
jitter_seconds = 60
skip_if_running = true

[action]
kind = "lisa_prompt"              # lisa_heartbeat | lisa_prompt
prompt = "Review yesterday's notes and list open questions."
```

`packages.toml`: see `andromeda-packages`.

## When it fails

- `generation_conflict`: the system changed meanwhile. Describe again and
  propose on the new generation.
- `invalid_change`: read the validation `findings`, fix the files, and
  propose again.
- `ring0_immutable`: you touched something only Andromeda may change. Tell
  the user; do not try another way.
- `approval_digest_mismatch`: use the digest from the latest preview.

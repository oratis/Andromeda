# Drafts: follow-up comments for the LISA upstream issues

2026-12-05, **posted 2026-12-06** (T11-17) with the user's go-ahead. Each
section below is the draft as written; the posted comment is linked under its
heading. The posted versions differ slightly: each opens with "checked against
v0.34.0 (016c44c)", "M1 shims" reads "the host's command shims", and "F8
suggests…" is stated as the plain fact with the `src/web/server.ts:6081` and
`chat-controls.ts:69` references. The Warden section went to LISA #562 as a
second comment rather than a new issue. The Chinese summary for Andromeda
readers is in [README.md](./README.md) and
[T11](../../../docs/v0.2/dev/T11-lisa-integration.md); upstream replies are
tracked there.

They record what the M1 implementation (T11-4 to T11-9, #119–#134) found it
could not verify from the LISA v0.34.0 sources, or found it needs from the
interface the issues already propose.

---

## L9 · hooks on every surface, fail closed ([LISA #562](https://github.com/oratis/LISA/issues/562))

Posted 2026-12-06: [comment](https://github.com/oratis/LISA/issues/562#issuecomment-7457830004).

While implementing the host side against v0.34.0, four more details of the hook
contract turned out to matter:

1. **Exit status of a killed hook.** Today a hook killed by a signal counts as
   exit code 0 (`src/hooks/runner.ts:39`), and the timeout path sends SIGTERM.
   The host now catches every catchable terminating signal and exits 2, but
   SIGKILL and fault signals (SIGSEGV, SIGBUS, SIGILL, SIGFPE) cannot be
   caught. Please treat "terminated by any signal" as a block for
   `PreToolUse` and `UserPromptSubmit`, not only timeouts.
2. **Matcher semantics.** Is the `matcher` regex applied to the tool name
   case-sensitively, and anchored or not (`src/hooks/runner.ts:49-57` builds
   it unanchored)? The host anchors its own patterns, but a tool added later
   (`Bash` vs `bash`) must not slip past a profile written today. A short
   statement in the docs, plus a test, would settle it.
3. **Payload identifiers.** For a post hook to report the outcome of exactly
   the call its pre hook authorized, the stdin payload needs a stable
   `tool_use_id` shared by `PreToolUse` and `PostToolUse` of the same call.
   Today the host matches by `(tool, sha256(canonical input))`, which is
   ambiguous when the same input runs twice in one turn.
4. **No login shell.** Hooks run under `bash -lc`, which reads the account's
   profile scripts. The host now ships read-only, empty profiles, but running
   the hook argv directly (or `bash -c` without `-l`) removes the dependency.

## L2 · execution delegation and child environment ([LISA #555](https://github.com/oratis/LISA/issues/555))

Posted 2026-12-06: [comment](https://github.com/oratis/LISA/issues/555#issuecomment-7457830491).

1. **Absolute program paths.** The M1 shims work only through `PATH`. Tools
   that spawn `/usr/bin/git` (or any absolute path) bypass them. Until
   delegation lands, could spawned helper programs (`git`, `gh`, `npm`, `npx`,
   `pnpm`, `yarn`, `grep`) be resolved through `PATH` rather than absolute
   paths, so a host can interpose?
2. **How `SKILL.md` is written.** Does LISA write skill files in place
   (truncate and write) or through a temporary file and `rename`? The host
   would like to make `skills/<slug>/` sticky (mode 3770) so that
   host-written files cannot be renamed away; that breaks a
   rename-over-existing write. Knowing the write method decides it.
3. **Credential variables.** The host scrubs `*_API_KEY`, `*_AUTH_TOKEN`,
   `*AUTHTOKEN` (for example `NGROK_AUTHTOKEN`), `*_TOKEN`, `*_BASE_URL`,
   `*_PROXY`, names containing `SECRET`, and `LISA_*`. Please make
   `childEnv()` drop at least the same set, so the list is defined in one
   place.
4. **stdin of delegated commands.** When a command is delegated, the host
   runs it with stdin at EOF. Commands that read stdin interactively will see
   EOF; it would help if the delegated-result format could say so.

## Warden (posted on LISA #562)

Posted 2026-12-06 as a second comment on [LISA #562](https://github.com/oratis/LISA/issues/562): [comment](https://github.com/oratis/LISA/issues/562#issuecomment-7457830240).

The host imports Warden's record of tainted sessions
(`$LISA_HOME/warden/tainted.json`) before every authorization in the Web chat.
Three questions decide whether that import can be trusted:

1. **Session ids.** Do the `ids` in `tainted.json` equal the `SESSION_ID`
   passed to hooks for the same conversation? F8 suggests the Web chat creates
   a Warden session per turn; if the ids differ, the import silently reads
   "clean".
2. **Suppression.** Can a field of `warden/rules.json` (for example `targets`
   or `tools`) make Warden *not* taint a session after `web_fetch`,
   `web_search` or an attachment? Both files belong to the `lisa` account, so
   the host cannot verify them.
3. **Atomic writes.** Is `tainted.json` replaced atomically (write to a
   temporary file, then `rename`)? A half-written file is read as tainted
   (the safe direction), but it would stay that way.

## L10 · plugin skills, hot reload, image results ([LISA #563](https://github.com/oratis/LISA/issues/563))

Posted 2026-12-06: [comment](https://github.com/oratis/LISA/issues/563#issuecomment-7457830770).

No new requirement. For the record: the host now treats an MCP result over
96 KiB as truncated text because the post hook receives the tool result in an
environment variable (about 128 KiB on Linux). Passing hook payloads on stdin
(L9) removes that limit as well.

## L5 · Improve system changes ([LISA #558](https://github.com/oratis/LISA/issues/558))

Posted 2026-12-06: [comment](https://github.com/oratis/LISA/issues/558#issuecomment-7457831003).

No new requirement; T11-16 (the Improve bridge) stays blocked on this issue.

---

## L11 · path-scoped Warden rules (draft, **not posted**)

> Draft only (T11 §4.10, coordinator 2026-12-13). Posting it on oratis/LISA is
> an outward action that needs the user's own yes; it has not been posted.

Checked against v0.34.0 (016c44c).

A host that already confines what a tool can touch would like to say "write and
delete inside the workspace don't ask" without saying it for every path the
LISA process can write. Today `rules.json` can't express that:

- `categories.write` / `categories.delete` apply to the category wherever the
  call lands (`src/warden/rules.ts:45`);
- `targets` match an exact recipient, host or path (`rules.ts:47-49`), so a
  directory can't be named once for everything below it;
- `delete` has no sandboxed shortcut in `defaultBehavior` (`policy.ts:151-153`),
  so even a delete inside a bounded workspace asks in the attended chat, while a
  write there is auto (`policy.ts:158-163`).

Proposal: a path-scoped rule, e.g.

```json
{ "paths": [{ "root": "/workspace", "categories": { "write": "auto", "delete": "auto" } }] }
```

matched on the call's resolved targets (all of them inside `root`, after the
same realpath handling `classify.ts` already does for `withinWorkspace`),
loosening only when every target is inside, never applying to Warden's own state
or the task files, and keeping the taint and remote-origin floors. With it,
Andromeda's seed could implement its "write and delete in the workspace: allow"
row exactly instead of leaving workspace deletes asking.

---

## L12 · the proxy bootstrap honours `NO_PROXY` (draft, **not posted**)

> Draft only (T11 §9 #13, coordinator 2026-12-13). Posting it on oratis/LISA
> is an outward action that needs the user's own yes; it has not been posted.
> (L11, path-scoped Warden rules, is drafted in #388.)

Checked against v0.34.0 (016c44c).

`src/proxy-bootstrap.ts` (`configureProxyFromEnv`, called first in `cli.ts`)
installs a global undici `ProxyAgent` whenever `HTTPS_PROXY` or `HTTP_PROXY`
is set, and that agent sends every `fetch` through the proxy: `NO_PROXY` is
never read. `cli/pair.ts:95-98` already works around it for its loopback
calls. A host that gives LISA a proxy for outbound traffic and a model
endpoint on loopback (`ANTHROPIC_BASE_URL=http://127.0.0.1:…`) then sees the
model calls, with their keys, arrive at the proxy in absolute form.

Proposal: build the dispatcher with undici's `EnvHttpProxyAgent` (it reads
`HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, lower-case forms included), or
check `NO_PROXY` before routing a request through the `ProxyAgent`; keep the
`Accept-Encoding: identity` workaround for both. Then `pair.ts` needs no
special case, and a loopback model endpoint is reached directly.

Andromeda serves such requests itself until then: its listener treats an
absolute-form request to its own origin as an ordinary gateway request.

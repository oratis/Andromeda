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
tracked there. L11–L13, drafted later, were posted as new issues on
2026-12-21 with the user's go-ahead, each paragraph on one line; each section
says how else its issue differs.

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

## L11 · path-scoped Warden rules ([LISA #570](https://github.com/oratis/LISA/issues/570))

> Posted 2026-12-21 with the user's go-ahead as a new issue. It differs from
> this draft in form only: the "Checked against" line is in the first
> paragraph, and it ends with the downstream tracking line the L1–L10 issues
> use.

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

## L12 · the proxy bootstrap honours `NO_PROXY` ([LISA #571](https://github.com/oratis/LISA/issues/571))

> Posted 2026-12-21 with the user's go-ahead as a new issue, with the same
> changes in form as L11 and one added paragraph on scope: L12 is about the
> global dispatcher, LISA's own traffic such as provider and model calls, not
> the guarded fetch path for model-chosen URLs, which L13 proposes to send
> through the proxy for every hop and to keep off `NO_PROXY` under its opt-in.
> It links L13 (#572).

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

## L13 · LISA's guarded fetch path can go through a host's checking proxy ([LISA #572](https://github.com/oratis/LISA/issues/572))

> Posted 2026-12-21 with the user's go-ahead as a new issue. It differs from
> this draft in form only: L12 is linked (#571), and it ends with the
> downstream tracking line.

Checked against v0.34.0 (016c44c).

LISA's guarded fetch path cannot work on a host that gives LISA a forward
proxy and no name resolution of its own. `fetchFollowingSafeRedirects`
(`src/tools/web_fetch.ts:243-288`) resolves each hop's host locally
(`resolvePublicAddresses`, :205-213, which calls `dns.lookup`; called at
:255). It then sends the request through its default transport
`fetchPinned` (:440-460), an undici `Agent` pinned to the first resolved
address. That per-request dispatcher wins over the global `ProxyAgent` that
`configureProxyFromEnv` installs (`src/proxy-bootstrap.ts:73`), so
`HTTPS_PROXY` is never used:
- in a sandbox with no DNS, the lookup fails (`EAI_AGAIN`);
- a URL with a literal IP address skips the lookup (:210-212) and connects
  directly, bypassing the proxy that the host relies on to control egress.

The same path serves more than `web_fetch`: `kb_ingest`
(`src/kb/ingest/index.ts:83`) and the web/RSS watchers
(`src/tasks/watchers.ts:95`) call `fetchFollowingSafeRedirects`, and some
connectors (GitHub, Google, Feishu, workspace) use the pinned transport and
`resolvePublicAddresses` directly.

No configuration or environment setting changes this: the local edition
registers `webFetchTool = createWebFetchTool()` with no options
(`src/tools/web_fetch.ts:72`, `src/tools/registry.ts:89`).

Proposal:
- **An explicit opt-in.** A host whose proxy checks every resolved address
  itself sets a variable, for example `LISA_FETCH_VIA_PROXY=1`, next to
  `HTTPS_PROXY`. Only when it is set *and* `isProxyInstalled()` is true does
  the guarded path change. In every other case nothing changes: local
  resolution, `isBlockedIp` on every answer, the pinned connection.
- **Switch the default transport, not one tool.** With the opt-in,
  `fetchFollowingSafeRedirects`' default transport skips local resolution
  and pinning and sends each hop through a `ProxyAgent` that knows only
  the configured proxy, so `web_fetch`, `kb_ingest` and the watchers all
  follow. Not the global dispatcher: once L12 lands it consults
  `NO_PROXY`, which this path must not.
  Connectors that call the pinned transport and resolver directly should
  take the same switch (or route through `fetchFollowingSafeRedirects`),
  and so should the HTTP MCP client's transport: under the opt-in, every
  request to a remote MCP server also goes through the proxy. The hosted
  edition keeps the guarded path.
- **Keep the URL checks.**
  - `assertAllowedUrl` (:143) still runs on the initial URL and on every
    redirect hop.
  - Redirects stay manual (`redirect: "manual"`, capped at `MAX_REDIRECTS`).
  - Method, body and headers stay scoped to the initial origin.
  - Every hop goes through the proxy, IP literals included.
- **Fail closed.** If the proxy refuses the request or fails (`403`, `407`,
  `502`, `504`, a connect error), return that error. Never fall back to
  local resolution or a direct connection.
- **With L12.** Under the opt-in the guarded path does not consult
  `NO_PROXY`: every hop of every URL goes through the proxy, a `NO_PROXY`
  host included, so nothing on this path is fetched directly. L12's
  `NO_PROXY` handling applies to LISA's other traffic (a loopback model
  endpoint), not to this path.

Why the opt-in: with it, the resolved-address check (`isBlockedIp`) moves
from LISA to the proxy, so it is only safe with a proxy that does that
check. A plain corporate or Clash-style proxy, which `proxy-bootstrap` is
also for, does not check: a public name that resolves to `10.x`, or an
internal name the proxy can reach, would be fetched. `web_search`'s ambient
path is no precedent here: `SEARCH_OUTBOUND_POLICY` limits it to
`*.duckduckgo.com` (`src/tools/web_search.ts:44-49`), while `web_fetch`
takes any URL the model gives. If the trigger were simply "a proxy is
installed", that residual risk would apply to every such user.

Andromeda's proxy does check, and would set the opt-in when it issues LISA
its proxy credential. After resolving the name it checks every answer:
- first against `deny_host`;
- then against the private and other forbidden ranges, refusing with rule
  `forbidden_address` unless the grant names that literal; cloud metadata
  addresses are always refused
  (`crates/andromeda-executor/src/egress/proxy.rs:619-659`).

It connects only to the checked addresses, with no second resolution and so
no rebinding (`proxy.rs:566-585`).

Acceptance, with a proxy installed and the opt-in set:
- the guarded path makes no `dns.lookup` call, and each hop, redirects
  included, reaches the proxy;
- a proxy refusal comes back as the tool's error, with no direct connection
  attempted;
- `assertAllowedUrl` still rejects a disallowed redirect target before it is
  requested;
- with the opt-in, a `NO_PROXY` host is still fetched through the proxy;
- without the opt-in, behaviour is unchanged.

Until a LISA release with this is pinned, Andromeda v0.2.0's gate refuses
`web_fetch`, `kb_ingest` and `watch_create` outright: its hook sees only
the first URL, while redirects are followed inside LISA, so deciding by
egress rules would not hold. It points the model at `curl` through its
executor instead. Surfaces without hooks (subagents, autonomous runs, the
task engine, connectors) stay a residual risk where the host has no packet
filter. Once this is pinned, Andromeda decides these fetches by its egress
rules, and its acceptance adds three cases before lifting the limitation:
- a fetch of an allowed host succeeds through the harness proxy;
- a fetch of a `deny_host` target is refused;
- a fetch of a name that resolves to a private or metadata address is
  refused.

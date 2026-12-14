// T11 §6, T11-11: the plugin Andromeda installs, as the pinned LISA's own
// loader reads it, and the hook semantics the gate relies on, from LISA's
// own runner (T11 F1, F2, F5, F7). An upgrade of LISA that reads the
// layout, a hook's timeout, a matcher or an exit code differently fails
// here.
//
//   node plugin.mjs --lisa <node_modules/@oratis/lisa>
//
// - Layout: each rendered profile of the plugin (the golden files
//   integrations/lisa/tests/golden/plugin/{minimal,full}, which plugin.rs's
//   render is held to byte for byte) is written to a scratch LISA_HOME's
//   plugins/andromeda/ as `materialize` writes it, and LISA's
//   `loadAllPlugins` must read back exactly: the manifest; every hook, as
//   {event, matcher, command, timeout_ms} with the file's `timeout` as
//   milliseconds; and the `andromeda` stdio MCP server with its command and
//   arguments.
// - Runner: LISA's `fireHooks` and `hookMatches`, black-box, each result
//   compared whole: a hook runs under bash in the given directory with
//   TOOL_NAME and TOOL_INPUT set; exit 2 blocks PreToolUse and
//   UserPromptSubmit with stderr as the reason and replaces a PostToolUse
//   result with stdout; exit 0 and 1 allow; a hook killed by a signal
//   allows (fail-open). The two ways the gate fails closed: the timeout
//   (milliseconds) is a SIGTERM the hook can catch, and its own exit 2
//   then still blocks (the gate traps it); a hook LISA cannot start (an
//   input too large for the environment, E2BIG) blocks. A SessionEnd hook
//   runs and cannot block; matchers are regular expressions, unanchored
//   unless written so.
//
// One line per check (`ok` or `FAIL` with what differed), then a count.
// Exit 0 when all pass, 1 when one fails, 2 on bad usage.
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

function usage(message) {
  console.error(`plugin.mjs: ${message}`);
  console.error("usage: node plugin.mjs --lisa <node_modules/@oratis/lisa>");
  process.exit(2);
}

const argv = process.argv.slice(2);
if (argv.length !== 2 || argv[0] !== "--lisa") usage("--lisa is required");
const lisa = argv[1];
const here = path.dirname(fileURLToPath(import.meta.url));
const goldens = path.join(here, "..", "..", "tests", "golden", "plugin");
const PROFILES = ["minimal", "full"];

const failures = [];
let checks = 0;
function note(ok, id, why) {
  checks += 1;
  console.log(ok ? `ok ${id}` : `FAIL ${id}: ${why}`);
  if (!ok) failures.push(id);
}

const scratch = mkdtempSync(path.join(tmpdir(), "andromeda-lisa-plugin-"));
try {
  for (const profile of PROFILES) await layout(profile);
  await runner();
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
console.log(`${checks - failures.length}/${checks} pass (LISA at ${lisa})`);
process.exit(failures.length === 0 ? 0 : 1);

/** The golden files of one profile: {path in the plugin: text}. */
function rendered(profile) {
  const dir = path.join(goldens, profile);
  let names;
  try {
    names = readdirSync(dir);
  } catch (error) {
    usage(`no rendered plugin at ${dir}: ${error.message}`);
  }
  const files = {};
  for (const name of names) files[name.replaceAll("__", "/")] = readFileSync(path.join(dir, name), "utf8");
  for (const needed of [".lisa-plugin/plugin.json", "hooks/hooks.json", ".mcp.json"]) {
    if (!(needed in files)) usage(`${dir} has no ${needed}`);
  }
  return files;
}

/** One profile written as `materialize` writes it, then read by LISA. */
async function layout(profile) {
  const files = rendered(profile);
  const home = path.join(scratch, profile);
  const root = path.join(home, "plugins", "andromeda");
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    writeFileSync(path.join(root, name), text);
  }
  // LISA computes its plugins directory from LISA_HOME when the loader
  // module is evaluated; a query string gives each profile its own.
  process.env.LISA_HOME = home;
  const loader = await import(`${pathToFileURL(path.join(lisa, "dist/plugins/loader.js")).href}?${profile}`);
  const plugins = await loader.loadAllPlugins();
  note(
    plugins.length === 1 && plugins[0].root === root,
    `${profile}.found`,
    `LISA loaded ${JSON.stringify(plugins.map((p) => p.root))}, not [${JSON.stringify(root)}]`,
  );
  const plugin = plugins[0] ?? {};
  const manifest = JSON.parse(files[".lisa-plugin/plugin.json"]);
  note(
    isDeepStrictEqual(plugin.manifest, manifest),
    `${profile}.manifest`,
    `LISA read ${JSON.stringify(plugin.manifest)}, the file is ${JSON.stringify(manifest)}`,
  );
  const expected = [];
  for (const [event, groups] of Object.entries(JSON.parse(files["hooks/hooks.json"]).hooks)) {
    for (const group of groups) {
      for (const hook of group.hooks) {
        expected.push({ event, matcher: group.matcher, command: hook.command, timeout_ms: hook.timeout });
      }
    }
  }
  note(
    isDeepStrictEqual(plugin.hooks, expected),
    `${profile}.hooks`,
    `LISA read ${JSON.stringify(plugin.hooks)}, the file means ${JSON.stringify(expected)}`,
  );
  note(
    expected.every((hook) => Number.isInteger(hook.timeout_ms) && hook.timeout_ms > 1000),
    `${profile}.timeouts_are_milliseconds`,
    `timeouts ${JSON.stringify(expected.map((h) => h.timeout_ms))} are not whole milliseconds`,
  );
  const want = JSON.parse(files[".mcp.json"]).mcpServers.andromeda;
  // The whole spec, as LISA's parser makes it for a stdio server: enabled,
  // loaded on demand, no environment of its own.
  const spec = {
    name: "andromeda",
    command: want.command,
    args: want.args,
    env: undefined,
    enabled: true,
    alwaysLoad: false,
  };
  const servers = plugin.mcpServers ?? [];
  note(
    isDeepStrictEqual(servers, [spec]),
    `${profile}.mcp_server`,
    `LISA read ${JSON.stringify(servers)}, the file means ${JSON.stringify([spec])}`,
  );
  note(
    isDeepStrictEqual(plugin.skills, []) && isDeepStrictEqual(plugin.commands, []) && isDeepStrictEqual(plugin.agents, []),
    `${profile}.nothing_else`,
    `LISA found skills ${plugin.skills?.length}, commands ${plugin.commands?.length}, agents ${plugin.agents?.length}`,
  );
}

/** LISA's runner, black-box (T11 F1, F2). */
async function runner() {
  const { fireHooks, hookMatches } = await import(pathToFileURL(path.join(lisa, "dist/hooks/runner.js")).href);
  const cwd = path.join(scratch, "cwd");
  mkdirSync(cwd, { recursive: true });
  const env = { TOOL_NAME: "bash", TOOL_INPUT: JSON.stringify({ command: "ls -l" }) };
  const hook = (event, command, timeout_ms = 5000) => ({ event, command, timeout_ms });
  const fire = (event, command, timeout_ms, toolEnv = env) =>
    fireHooks(event, [hook(event, command, timeout_ms)], toolEnv, cwd);
  // The whole result each time: what blocks, and what replaces a result.
  const expect = (got, blocked, rewriteResult, id) =>
    note(
      isDeepStrictEqual(got, { blocked, rewriteResult }),
      id,
      `LISA gave ${JSON.stringify(got)}, not ${JSON.stringify({ blocked, rewriteResult })}`,
    );

  let got = await fire("PreToolUse", 'printf "%s|%s" "$TOOL_NAME" "$TOOL_INPUT" >&2; exit 2');
  expect(got, ['bash|{"command":"ls -l"}'], undefined, "pre_exit_2_blocks_with_stderr_and_the_tool_env");
  got = await fire("PreToolUse", 'printf "%s|%s" "${BASH_VERSION:+bash}" "$(pwd -P)" >&2; exit 2');
  expect(got, [`bash|${realpathSync(cwd)}`], undefined, "hooks_run_under_bash_in_the_cwd");
  for (const [code, id] of [
    [0, "pre_exit_0_allows"],
    [1, "pre_exit_1_allows"],
  ]) {
    got = await fire("PreToolUse", `exit ${code}`);
    expect(got, [], undefined, id);
  }
  got = await fire("PreToolUse", "kill -TERM $$; sleep 5");
  expect(got, [], undefined, "pre_killed_by_a_signal_allows");
  // Fail-closed, as the gate does it: the timeout is a SIGTERM the hook
  // catches, and its own exit 2 blocks.
  let started = Date.now();
  got = await fire("PreToolUse", "trap 'echo timeout >&2; exit 2' TERM; while :; do sleep 0.05; done", 300);
  let took = Date.now() - started;
  expect(got, ["timeout"], undefined, "pre_timeout_is_a_catchable_sigterm_and_exit_2_blocks");
  note(took < 4000, "pre_timeout_is_milliseconds", `the 300 ms timeout came after ${took} ms`);
  // Uncaught, it allows (`exec`, as the plugin's hooks run the gate:
  // LISA's SIGTERM reaches the process itself; a child of bash would keep
  // the pipes open, and LISA waits for them).
  started = Date.now();
  got = await fire("PreToolUse", "exec sleep 5", 300);
  took = Date.now() - started;
  expect(got, [], undefined, "pre_timeout_uncaught_allows");
  note(took < 4000, "pre_timeout_kills_at_its_milliseconds", `the 300 ms timeout came after ${took} ms`);
  // A hook LISA cannot start blocks: 2 MiB of input is past the
  // environment's limit on Linux (one string over 128 KiB) and macOS.
  got = await fire("PreToolUse", "exit 0", 5000, { TOOL_NAME: "bash", TOOL_INPUT: "x".repeat(2 * 1024 * 1024) });
  expect(got, ["hook error: spawn E2BIG"], undefined, "a_hook_that_cannot_start_blocks");
  got = await fire("UserPromptSubmit", "echo no >&2; exit 2");
  expect(got, ["no"], undefined, "prompt_exit_2_blocks");
  got = await fire("PostToolUse", "printf replaced; exit 2");
  expect(got, [], "replaced", "post_exit_2_replaces_the_result");
  const ended = path.join(scratch, "ended");
  got = await fire("SessionEnd", `printf x > ${JSON.stringify(ended)}; exit 2`);
  let ran = false;
  try {
    ran = readFileSync(ended, "utf8") === "x";
  } catch {}
  note(ran, "session_end_runs", "the SessionEnd hook did not run");
  expect(got, [], undefined, "session_end_cannot_block");
  const minimal = JSON.parse(rendered("minimal")["hooks/hooks.json"]).hooks.PreToolUse[0].matcher;
  const matches = (matcher, tool) => hookMatches({ event: "PreToolUse", matcher, command: "true" }, "PreToolUse", tool);
  const cases = [
    [minimal, "bash", true],
    [minimal, "mcp__github__create_issue", true],
    [minimal, "write", false],
    [minimal, "bashful", false],
    ["bash", "bashful", true],
    [".*", "anything", true],
    [undefined, "anything", true],
  ];
  const wrong = cases.filter(([matcher, tool, want]) => matches(matcher, tool) !== want);
  note(wrong.length === 0, "matchers_are_regular_expressions", `wrong for ${JSON.stringify(wrong)}`);
  note(
    !hookMatches({ event: "PostToolUse", command: "true" }, "PreToolUse", "bash"),
    "a_hook_fires_only_for_its_event",
    "a PostToolUse hook matched a PreToolUse call",
  );
}

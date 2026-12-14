// T11 §6, T11-11: the MCP handshake (T09) between the pinned LISA's own MCP
// client and the andromeda server, as the server's goldens record it. An
// upgrade of LISA (or of the MCP SDK it ships) that no longer accepts a
// protocol version the server speaks, renames the server's tools, drops
// their schemas or annotations, or fences or loses a local server's
// results fails here.
//
//   node mcp.mjs --lisa <node_modules/@oratis/lisa>
//
// LISA's `connectMcpServers` starts mcp-standin.mjs as the plugin's
// `.mcp.json` starts `andromeda mcp serve` (a stdio server): it replays
// crates/andromeda-mcp/golden/lisa-handshake.json and tools-list.json,
// which the server's own tests lock (`the_handshake_lisa_gets_is_locked`,
// `tools_list_is_locked`). Then:
// - the handshake: LISA asks with its client name `lisa`, the server
//   answers a version it speaks, LISA accepts it and sends
//   `notifications/initialized` before anything else, and the server is
//   connected;
// - the tools: every listed tool, as `mcp__andromeda__<name>` within the
//   model providers' `^[a-zA-Z0-9_-]{1,64}$`, its description prefixed
//   `[mcp:andromeda]`, its input schema and annotations unchanged;
// - the results (T11 F7): a tool's text reaches LISA unchanged and
//   unfenced, and a refusal (`isError`) is thrown with its text unchanged,
//   so `[andromeda:<code>]` reaches the model as the server wrote it.
//
// One line per check (`ok` or `FAIL` with what differed), then a count.
// Exit 0 when all pass, 1 when one fails, 2 on bad usage.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

function usage(message) {
  console.error(`mcp.mjs: ${message}`);
  console.error("usage: node mcp.mjs --lisa <node_modules/@oratis/lisa>");
  process.exit(2);
}

const argv = process.argv.slice(2);
if (argv.length !== 2 || argv[0] !== "--lisa") usage("--lisa is required");
const lisa = argv[1];
const here = path.dirname(fileURLToPath(import.meta.url));
const goldens = path.join(here, "..", "..", "..", "..", "crates", "andromeda-mcp", "golden");
let handshake;
let listing;
try {
  handshake = JSON.parse(readFileSync(path.join(goldens, "lisa-handshake.json"), "utf8"));
  listing = JSON.parse(readFileSync(path.join(goldens, "tools-list.json"), "utf8"));
} catch (error) {
  usage(`the server's goldens at ${goldens}: ${error.message}`);
}

const failures = [];
let checks = 0;
function note(ok, id, why) {
  checks += 1;
  console.log(ok ? `ok ${id}` : `FAIL ${id}: ${why}`);
  if (!ok) failures.push(id);
}

const scratch = mkdtempSync(path.join(tmpdir(), "andromeda-lisa-mcp-"));
const log = path.join(scratch, "standin.log");
let connected = [];
try {
  const { connectMcpServers } = await import(pathToFileURL(path.join(lisa, "dist/mcp/client.js")).href);
  const said = [];
  connected = await connectMcpServers(
    [{ name: "andromeda", command: process.execPath, args: [path.join(here, "mcp-standin.mjs"), goldens, log] }],
    (line) => said.push(line),
  );
  note(
    connected.length === 1 && !said.some((line) => line.includes("failed")),
    "connected",
    `LISA connected ${connected.length} server(s) and said ${JSON.stringify(said)}`,
  );
  const seen = readLog();
  const init = seen.find((entry) => entry.received?.method === "initialize")?.received;
  const answered = seen.find((entry) => entry.answered_version)?.answered_version;
  const methods = seen.filter((entry) => entry.received).map((entry) => entry.received.method);
  // The stand-in negotiates from the server's own list, so what it
  // answered is a version the server speaks by construction; that LISA
  // accepted it is "connected" above.
  note(
    init?.params?.clientInfo?.name === "lisa" &&
      typeof answered === "string" &&
      methods[0] === "initialize" &&
      methods[1] === "notifications/initialized",
    "handshake",
    `LISA asked ${JSON.stringify(init?.params?.protocolVersion)} as ${JSON.stringify(init?.params?.clientInfo)}, ` +
      `the server answered ${JSON.stringify(answered)}; messages ${JSON.stringify(methods)}`,
  );
  console.log(
    `   (LISA asks for ${JSON.stringify(init?.params?.protocolVersion)}; the server speaks ${JSON.stringify(handshake.protocol_versions)})`,
  );
  const tools = connected[0]?.tools ?? [];
  const byName = new Map(tools.map((tool) => [tool.name, tool]));
  const wrong = [];
  for (const tool of listing.tools) {
    const name = `mcp__andromeda__${tool.name}`;
    const got = byName.get(name);
    if (!got) wrong.push(`${name}: missing`);
    else if (!/^[a-zA-Z0-9_-]{1,64}$/.test(name)) wrong.push(`${name}: not a provider tool name`);
    else if (got.description !== `[mcp:andromeda] ${tool.description}`) wrong.push(`${name}: description`);
    else if (!isDeepStrictEqual(got.inputSchema, tool.inputSchema)) wrong.push(`${name}: input schema`);
    else if (!isDeepStrictEqual(got.annotations, tool.annotations)) wrong.push(`${name}: annotations`);
  }
  note(
    wrong.length === 0 && tools.length === listing.tools.length,
    "tools",
    `${tools.length} tools for ${listing.tools.length} listed; ${JSON.stringify(wrong)}`,
  );
  const posture = byName.get("mcp__andromeda__andromeda_posture");
  const recorded = handshake.calls[answered] ?? [];
  const text = (result) => (result?.content ?? []).map((c) => c.text ?? "").join("\n");
  let out;
  try {
    out = await posture?.execute({}, { signal: AbortSignal.timeout(10_000) });
  } catch (error) {
    out = `threw: ${error.message}`;
  }
  note(
    recorded.length === 2 && out === text(recorded[0]),
    "a_result_reaches_lisa_unchanged",
    `LISA returned ${JSON.stringify(out?.slice?.(0, 200))}, the server sent ${JSON.stringify(text(recorded[0]).slice(0, 200))}`,
  );
  let refused;
  try {
    await posture?.execute({}, { signal: AbortSignal.timeout(10_000) });
    refused = "no error";
  } catch (error) {
    refused = error.message;
  }
  note(
    refused === text(recorded[1]) && refused.startsWith("[andromeda:"),
    "a_refusal_reaches_lisa_unchanged",
    `LISA threw ${JSON.stringify(refused?.slice?.(0, 200))}, the server sent ${JSON.stringify(text(recorded[1]).slice(0, 200))}`,
  );
} finally {
  await Promise.all(connected.map((server) => server.close()));
  rmSync(scratch, { recursive: true, force: true });
}
console.log(`${checks - failures.length}/${checks} pass (LISA at ${lisa})`);
process.exit(failures.length === 0 ? 0 : 1);

function readLog() {
  try {
    return readFileSync(log, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  } catch {
    return [];
  }
}

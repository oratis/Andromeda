// The andromeda MCP server as LISA meets it, replayed from its goldens for
// mcp.mjs (T11 §6, T11-11): newline-delimited JSON-RPC on stdio, answering
// `initialize` as `negotiate` does (the client's version when the server
// speaks it, else the newest), `tools/list` with tools-list.json, and each
// `tools/call` with the next recorded answer at the negotiated version.
// Every message it receives, and the version it answered, is appended to
// the log as one JSON line.
//
//   node mcp-standin.mjs <crates/andromeda-mcp/golden> <log file>
import { appendFileSync, readFileSync } from "node:fs";
import path from "node:path";
import readline from "node:readline";

const [dir, log] = process.argv.slice(2);
const handshake = JSON.parse(readFileSync(path.join(dir, "lisa-handshake.json"), "utf8"));
const listing = JSON.parse(readFileSync(path.join(dir, "tools-list.json"), "utf8"));
let version;
let calls = 0;
const send = (message) => process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
const note = (entry) => appendFileSync(log, `${JSON.stringify(entry)}\n`);

for await (const line of readline.createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  const message = JSON.parse(line);
  note({ received: message });
  if (message.id === undefined) continue;
  if (message.method === "initialize") {
    const asked = message.params?.protocolVersion;
    version = handshake.protocol_versions.includes(asked) ? asked : handshake.protocol_versions[0];
    note({ answered_version: version });
    send({ id: message.id, result: { ...handshake.initialize, protocolVersion: version } });
  } else if (message.method === "ping") {
    send({ id: message.id, result: {} });
  } else if (version === undefined) {
    send({ id: message.id, error: { code: -32002, message: "the server has not been initialized" } });
  } else if (message.method === "tools/list") {
    send({ id: message.id, result: listing });
  } else if (message.method === "tools/call") {
    const recorded = handshake.calls[version];
    send({ id: message.id, result: recorded[Math.min(calls, recorded.length - 1)] });
    calls += 1;
  } else {
    send({ id: message.id, error: { code: -32601, message: `no method ${message.method}` } });
  }
}

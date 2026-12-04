import assert from "node:assert/strict";
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

const [mode, ...args] = process.argv.slice(2);
const record = event => appendFileSync(process.env.M0_EVENTS, JSON.stringify(event) + "\n");

if (mode === "gate") {
  assert.equal(process.env.TOOL_NAME, "bash");
  assert.ok(process.env.SESSION_ID);
  const { command } = JSON.parse(process.env.TOOL_INPUT);
  record({ hook: command });
  if (command !== "printf m0-allowed") {
    process.stderr.write("M0 policy denied this fixture command\n");
    process.exit(2);
  }
} else if (mode === "shim") {
  if (args.length === 1 && args[0] === "--version") {
    console.log("bubblewrap m0-probe");
  } else {
    const workspace = process.cwd();
    assert.deepEqual(args.slice(0, 3), ["--ro-bind", "/", "/"]);
    assert.deepEqual(args.slice(-5), ["--chdir", workspace, "/bin/bash", "-lc", "printf m0-allowed"]);
    record({ shim: "workspace-write", argv: args });
    // A recognizable result proves which process handled the request. The
    // test double never delegates commands to a shell or a host executor.
    console.log("M0 shim received argv");
  }
} else if (mode === "mcp") {
  for await (const line of createInterface({ input: process.stdin })) {
    const { method, id, params } = JSON.parse(line);
    if (id === undefined) continue;
    let result;
    if (method === "initialize") {
      result = { protocolVersion: params.protocolVersion, capabilities: { tools: {} },
        serverInfo: { name: "m0", version: "1" } };
    } else if (method === "tools/list") {
      result = { tools: [{ name: "ping", description: "Return the M0 fixture message.",
        inputSchema: { type: "object", properties: {} } }] };
    } else if (method === "tools/call") {
      assert.equal(params.name, "ping");
      result = { content: [{ type: "text", text: "M0 MCP ping" }] };
    } else {
      throw Error("Unexpected MCP method: " + method);
    }
    record({ mcp: method });
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n");
    if (method === "tools/call") {
      process.stdin.destroy();
      break;
    }
  }
} else {
  throw Error("Unknown fixture mode");
}

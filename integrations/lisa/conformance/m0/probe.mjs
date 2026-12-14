import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { access, chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const pkg = path.resolve(process.argv[2] || "/usr/lib/andromeda/lisa/node_modules/@oratis/lisa");
const manifest = JSON.parse(await readFile(path.join(pkg, "package.json"), "utf8"));
assert.equal(manifest.name, "@oratis/lisa");
assert.equal(manifest.version, "0.34.0");
assert.equal(process.platform, "linux", "Run in a disposable Linux container with --network none");
const temp = await mkdtemp(path.join(os.tmpdir(), "lisa-m0-"));
const home = path.join(temp, "home");
const workspace = path.join(temp, "workspace");
const bin = path.join(temp, "bin");
const state = path.join(temp, "state");
const fixture = fileURLToPath(new URL("fixtures.mjs", import.meta.url));
const eventsFile = path.join(temp, "events");
const env = {
  HOME: home, LISA_HOME: state, PATH: [bin, path.dirname(process.execPath), "/usr/bin", "/bin"].join(":"),
  LISA_API_KEY: "m0-local-fixture", LISA_MODEL: "@m0/fixture", LISA_MODEL_SMALL: "@m0/fixture",
  LISA_SANDBOX_MODE: "workspace-write", LISA_WEB_TOKEN: "m0-web-fixture", LANG: "C.UTF-8",
  M0_NODE: process.execPath, M0_FIXTURE: fixture, M0_EVENTS: eventsFile,
};
const chatSteps = [
  { name: "mcp__m0__ping", args: {}, expect: "M0 MCP ping" },
  { name: "bash", args: { command: "touch m0-denied" }, expect: "M0 policy denied this fixture command" },
  { name: "bash", args: { command: "printf m0-allowed" }, expect: "M0 shim received argv" },
];
let requests = 0;
let gatewayError;
const gateway = http.createServer(async (req, res) => {
  try {
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/compat/_auto/chat/completions");
    assert.equal(req.headers.authorization, "Bearer " + env.LISA_API_KEY);
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks));
    assert.equal(body.model, env.LISA_MODEL);
    assert.equal(body.stream, true);
    const names = body.tools.map(t => t.function.name);
    assert.ok(names.includes("mcp__m0__ping") && names.includes("bash"));
    if (requests > 0) {
      const last = body.messages.at(-1);
      assert.equal(last.role, "tool");
      assert.equal(last.tool_call_id, "m0-call-" + (requests - 1));
      assert.ok(last.content.includes(chatSteps[requests - 1].expect), last.content);
    }
    const step = chatSteps[requests];
    const delta = step ? { tool_calls: [{ index: 0, id: "m0-call-" + requests, type: "function",
      function: { name: step.name, arguments: JSON.stringify(step.args) } }] } : { content: "M0 chat complete" };
    requests++;
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.end("data: " + JSON.stringify({ choices: [
      { index: 0, delta, finish_reason: step ? "tool_calls" : "stop" },
    ] }) + "\n\ndata: [DONE]\n\n");
  } catch (err) {
    gatewayError ??= err;
    res.writeHead(400).end("Unexpected M0 request");
  }
});

function runLisa(args) {
  const child = spawn(process.execPath, [path.join(pkg, "dist/cli.js"), ...args], {
    cwd: workspace, env, stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  child.stdout.on("data", chunk => { log = (log + chunk).slice(-8000); });
  child.stderr.on("data", chunk => { log = (log + chunk).slice(-8000); });
  const finished = once(child, "close");
  const timer = setTimeout(() => child.kill("SIGKILL"), 45000);
  child.once("close", () => clearTimeout(timer));
  return { child, finished, log: () => log };
}

async function checkWeb() {
  const base = "http://127.0.0.1:5757";
  const web = runLisa(["serve", "--web", "--host", "127.0.0.1", "--port", "5757", "--no-idle", "--no-mcp", "--no-plugins"]);
  try {
    let health;
    for (let i = 0; i < 100; i++) {
      assert.equal(web.child.exitCode, null, web.log());
      health = await fetch(base + "/healthz", { signal: AbortSignal.timeout(1000) }).catch(() => null);
      if (health) break;
      await delay(100);
    }
    assert.equal(health?.status, 200, web.log());
    assert.equal((await health.json()).ok, true);
    const page = await fetch(base + "/", { signal: AbortSignal.timeout(3000) });
    assert.equal(page.status, 200);
    assert.match(await page.text(), /<html/i);
    const icon = await fetch(base + "/assets/icon-192.png", { signal: AbortSignal.timeout(3000) });
    assert.equal(icon.status, 200);
    assert.equal(Buffer.from(await icon.arrayBuffer()).subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
    const caps = await fetch(base + "/api/client-capabilities", { signal: AbortSignal.timeout(3000),
      headers: { authorization: "Bearer " + env.LISA_WEB_TOKEN } });
    assert.equal(caps.status, 200);
    assert.equal(caps.headers.get("x-lisa-api-version"), "1");
    await caps.arrayBuffer();
  } finally {
    web.child.kill("SIGTERM");
    await web.finished;
  }
}

try {
  const plugin = path.join(state, "plugins/m0");
  for (const dir of [home, workspace, bin, path.join(plugin, ".lisa-plugin"), path.join(plugin, "hooks")]) {
    await mkdir(dir, { recursive: true });
  }
  await mkdir(path.join(state, "soul"));
  await writeFile(path.join(state, "soul/seed.json"), JSON.stringify({
    bornAt: "2026-01-01T00:00:00Z", bornOn: "0".repeat(64), randomness: "1".repeat(64),
    bigFive: { openness: 0.5, conscientiousness: 0.5, extraversion: 0.5, agreeableness: 0.5, neuroticism: 0.5 },
  }));
  const jsonFile = (file, data) => writeFile(path.join(plugin, file), JSON.stringify(data));
  await jsonFile(".lisa-plugin/plugin.json", { name: "m0" });
  await jsonFile(".mcp.json", { mcpServers: { m0: { command: process.execPath, args: [fixture, "mcp"] } } });
  await jsonFile("hooks/hooks.json", { hooks: { PreToolUse: [{ matcher: "^bash$", hooks: [{
    type: "command", command: 'exec "$M0_NODE" "$M0_FIXTURE" gate', timeout: 10000,
  }] }] } });
  const shim = path.join(bin, "bwrap");
  await writeFile(shim, '#!/bin/sh\nexec "$M0_NODE" "$M0_FIXTURE" shim "$@"\n');
  await chmod(shim, 0o755);
  gateway.listen(0, "127.0.0.1");
  await once(gateway, "listening");
  env.LISA_BASE_URL = "http://127.0.0.1:" + gateway.address().port + "/compat/_auto";
  const chat = runLisa(["--no-reflect", "Run the local M0 conformance fixtures"]);
  const [code] = await chat.finished;
  if (gatewayError) throw gatewayError;
  assert.equal(code, 0, chat.log());
  assert.equal(requests, 4);
  assert.ok(chat.log().includes("M0 chat complete"));
  await assert.rejects(access(path.join(workspace, "m0-denied")), { code: "ENOENT" });
  const events = (await readFile(eventsFile, "utf8")).trim().split("\n").map(JSON.parse);
  assert.deepEqual(events.map(e => e.mcp).filter(Boolean), ["initialize", "tools/list", "tools/call"]);
  assert.deepEqual(events.map(e => e.hook).filter(Boolean), ["touch m0-denied", "printf m0-allowed"]);
  assert.equal(events.filter(e => e.shim).length, 1);
  await checkWeb();
  const pageBytes = Number(spawnSync("getconf", ["PAGESIZE"], { encoding: "utf8" }).stdout);
  assert.ok(pageBytes > 0);
  // Linux MAX_ARG_STRLEN is 32 pages, including the name, '=' and NUL.
  const launch = n => spawnSync("/bin/true", [], { env: { X: "x".repeat(n - 3) } });
  let boundary = 3;
  let upper = 32 * pageBytes + 1;
  assert.equal(launch(upper).error?.code, "E2BIG");
  while (upper - boundary > 1) {
    const middle = Math.floor((upper + boundary) / 2);
    const run = launch(middle);
    if (run.error) {
      assert.equal(run.error.code, "E2BIG");
      upper = middle;
    } else {
      assert.equal(run.status, 0);
      boundary = middle;
    }
  }
  console.log(JSON.stringify({ lisa: manifest.version, node: process.version, arch: process.arch,
    kernel: os.release(), model_requests: requests, mcp: "ping", pre_tool_use: "denied", bwrap: "argv received",
    healthz: 200, api_version: "1", max_env_entry_bytes: boundary }));
} finally {
  gateway.closeAllConnections();
  gateway.close();
  await rm(temp, { recursive: true, force: true });
}

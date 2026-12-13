// T11 §6.1 (LD4), T11-11: does the pinned LISA meet LD1–LD3? Its real web
// server is started as L1 and L4 would be switched on (LISA_EDITION=andromeda,
// LISA_WEB_REQUIRE_TOKEN=1, LISA_WEB_TOKEN set), §5.1's black-box cases are
// asked over real HTTP from three kinds of caller (loopback without the
// token, loopback with it, a non-loopback Host without it), and the answer
// must be what lisa.lock.toml's `[capabilities] desktop_view` says.
//
//   node check.mjs --lisa <node_modules/@oratis/lisa>
//
// Cases run here:
// - A1 (LD1): owner-level endpoints (paired devices, provider settings)
//   refuse a loopback caller without the token (401 or 403) and answer one
//   with it (200); a non-loopback Host without the token is refused too.
// - A2 (LD1): the token appears in no response here (the page, every API
//   answer) and nowhere in LISA's own output.
// - A5 (LD3): a loopback caller without the token cannot approve:
//   /api/client-capabilities and /api/approvals say `canApprove: false` (or
//   refuse it), deciding an approval and starting a pairing are refused.
// Not run here, so `desktop_view = true` needs their evidence recorded
// beside it: A3 (a tokenless caller chats as desktop tier: needs a model),
// A4 (the tier reaches the hook first: needs the `full` profile or L9), A6
// (L4's unix-socket listener), A7 (no change without the new variables).
//
// The verdict: any case that fails means LD1–LD3 are not met, and the lock
// must say false. Every case passing with the lock at false fails too: the
// pinned LISA may now meet them, so A3, A4, A6 and A7 must be checked and the
// lock decided by a person. The lock at true with any case failing fails:
// the desktop would be shown a LISA view that grants owner access.
//
// One line per case, then the verdict. Exit 0 when the lock is right, 1 when
// it is not or LISA would not start, 2 on bad usage.
import { spawn } from "node:child_process";
import http from "node:http";
import { mkdtempSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

function usage(message) {
  console.error(`check.mjs: ${message}`);
  console.error("usage: node check.mjs --lisa <node_modules/@oratis/lisa>");
  process.exit(2);
}

const argv = process.argv.slice(2);
if (argv.length !== 2 || argv[0] !== "--lisa") usage("--lisa is required");
const lisa = argv[1];
const here = path.dirname(fileURLToPath(import.meta.url));
const lockPath = path.join(here, "..", "..", "lisa.lock.toml");

/** `[capabilities] desktop_view` of lisa.lock.toml: true or false, nothing else. */
function declared() {
  let text;
  try {
    text = readFileSync(lockPath, "utf8");
  } catch (error) {
    usage(`${lockPath}: ${error.message}`);
  }
  let table = "";
  for (const raw of text.split("\n")) {
    const line = raw.replace(/#.*$/, "").trim();
    const header = line.match(/^\[([A-Za-z0-9_.-]+)\]$/);
    if (header) table = header[1];
    const entry = line.match(/^desktop_view\s*=\s*(true|false)$/);
    if (table === "capabilities" && entry) return entry[1] === "true";
  }
  usage(`${lockPath} has no [capabilities] desktop_view = true|false`);
}

const freePort = () =>
  new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });

const lock = declared();
const TOKEN = `ld_${Math.random().toString(16).slice(2)}${Date.now().toString(16)}_not_real`;
const home = mkdtempSync(path.join(tmpdir(), "andromeda-lisa-ld-"));
mkdirSync(path.join(home, ".home"));
const port = await freePort();
let output = "";
const child = spawn(
  process.execPath,
  [path.join(lisa, "dist", "cli.js"), "serve", "--web", "--host", "127.0.0.1", "--port", String(port), "--no-idle"],
  {
    // Nothing of this machine's: only what L1/L4 need and LISA must have.
    env: {
      PATH: process.env.PATH,
      HOME: path.join(home, ".home"),
      LISA_HOME: home,
      LISA_PORT: String(port),
      LISA_EDITION: "andromeda",
      LISA_WEB_REQUIRE_TOKEN: "1",
      LISA_WEB_TOKEN: TOKEN,
    },
    stdio: ["ignore", "pipe", "pipe"],
  },
);
child.stdout.on("data", (b) => (output += b));
child.stderr.on("data", (b) => (output += b));

const failures = [];
const results = [];
function note(ok, id, why) {
  console.log(ok ? `ok ${id}` : `FAIL ${id}: ${why}`);
  results.push({ id, ok });
  if (!ok) failures.push(id);
}
const bodies = [];
// node:http, not fetch: fetch does not let a caller set Host, and which
// name the request gives is what LISA's loopback trust reads.
function ask(method, url, { host = `localhost:${port}`, token = false, body } = {}) {
  const headers = { host, origin: `http://${host}` };
  if (token) headers.authorization = `Bearer ${TOKEN}`;
  const payload = body === undefined ? undefined : JSON.stringify(body);
  if (payload !== undefined) {
    headers["content-type"] = "application/json";
    headers["content-length"] = Buffer.byteLength(payload);
  }
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path: url, headers, timeout: 15_000 }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => (text += chunk));
      res.on("end", () => {
        bodies.push(text);
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {}
        resolve({ status: res.statusCode, json, text });
      });
    });
    req.on("timeout", () => req.destroy(new Error(`${method} ${url} timed out`)));
    req.on("error", reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

let exit = 1;
try {
  let up = false;
  for (let i = 0; i < 120 && !up && child.exitCode === null; i++) {
    try {
      up = (await ask("GET", "/healthz")).status === 200;
    } catch {}
    if (!up) await new Promise((r) => setTimeout(r, 500));
  }
  if (!up) {
    console.log(`FAIL started: LISA's web server did not answer /healthz; its output:\n${output}`);
  } else {
    const refused = (r) => r.status === 401 || r.status === 403;
    const cannotApprove = (r) => refused(r) || (r.status === 200 && r.json?.canApprove === false);
    for (const url of ["/api/devices", "/api/config/status"]) {
      const without = await ask("GET", url);
      const withToken = await ask("GET", url, { token: true });
      note(refused(without), `A1 ${url} without the token is refused`, `loopback without the token got ${without.status}`);
      note(withToken.status === 200, `A1 ${url} with the token answers`, `loopback with the token got ${withToken.status}`);
      const forwarded = await ask("GET", url, { host: "lisa.example" });
      note(refused(forwarded), `A1 ${url} from a non-loopback Host is refused`, `got ${forwarded.status}`);
    }
    const caps = await ask("GET", "/api/client-capabilities");
    note(cannotApprove(caps), "A5 client-capabilities: no approving without the token", `${caps.status} ${caps.text.slice(0, 160)}`);
    const list = await ask("GET", "/api/approvals");
    note(cannotApprove(list), "A5 the approvals list: no approving without the token", `${list.status} ${list.text.slice(0, 160)}`);
    const decide = await ask("POST", "/api/approvals/not-an-approval/approve", { body: {} });
    note(refused(decide), "A5 deciding an approval without the token is refused", `${decide.status} ${decide.text.slice(0, 160)}`);
    const pair = await ask("POST", "/api/pair/start", { body: {} });
    note(refused(pair), "A5 starting a pairing without the token is refused", `${pair.status} ${pair.text.slice(0, 160)}`);
    await ask("GET", "/");
    await ask("GET", "/", { token: true });
    const leaked = bodies.filter((b) => b.includes(TOKEN)).length + (output.includes(TOKEN) ? 1 : 0);
    note(leaked === 0, "A2 the token is in no response and not in LISA's output", `seen ${leaked} time(s)`);

    const met = failures.length === 0;
    console.log("   not run here: A3 (desktop-tier chat), A4 (tier in the hook), A6 (unix-socket listener), A7 (regression)");
    if (!met && !lock) {
      console.log(`ok verdict: LD1–LD3 not met (${failures.length} case(s) fail), and lisa.lock.toml says desktop_view = false`);
      exit = 0;
    } else if (!met && lock) {
      console.log("FAIL verdict: lisa.lock.toml says desktop_view = true, but LD1–LD3 are not met: the desktop would get owner access");
    } else if (met && !lock) {
      console.log(
        "FAIL verdict: every case run here passes, but lisa.lock.toml says desktop_view = false: check A3, A4, A6 and A7 " +
          "and decide desktop_view (T11 §6.1)",
      );
    } else {
      console.log("ok verdict: LD1–LD3 cases pass and desktop_view = true (A3, A4, A6, A7 rest on recorded evidence)");
      exit = 0;
    }
  }
} catch (error) {
  console.log(`FAIL run: ${error.message}`);
} finally {
  child.kill("SIGTERM");
  await new Promise((r) => setTimeout(r, 300));
  if (child.exitCode === null) child.kill("SIGKILL");
  rmSync(home, { recursive: true, force: true });
}
process.exit(exit);

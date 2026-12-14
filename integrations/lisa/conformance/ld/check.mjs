// T11 §6.1 (LD4), T11-11: does the pinned LISA meet LD1–LD3? Its real web
// server is started as L1 and L4 would be switched on (LISA_EDITION=andromeda,
// LISA_WEB_REQUIRE_TOKEN=1, LISA_WEB_TOKEN set), §5.1's black-box cases are
// asked over real HTTP from three kinds of caller (loopback without the
// token, loopback with it, a non-loopback Host without it), and the answer
// must be what lisa.lock.toml's `[capabilities] desktop_view` says.
//
//   node check.mjs --lisa <node_modules/@oratis/lisa>
//
// Invariants, which must hold whatever LISA decides about LD1–LD3 (any
// failure fails the check outright):
// - a loopback caller with the token gets the owner endpoints (200);
// - a non-loopback Host without the token is refused (401/403);
// - A2 (LD1): the token appears in no response here (the page, every API
//   answer, status line and headers, Set-Cookie included) and nowhere in
//   LISA's own output;
// - /api/client-capabilities answers a tokenless loopback caller (200, a
//   `canApprove` boolean): LD2's desktop tier must be able to read it.
// The LD cases, which decide LD1–LD3 (loopback without the token):
// - A1 (LD1): owner-level endpoints (paired devices, provider settings)
//   refuse it (401 or 403);
// - A5 (LD3): /api/client-capabilities says `canApprove: false`;
//   /api/approvals says `canApprove: false` or refuses; deciding an approval
//   and starting a pairing are refused.
// Not run here: A3 (a tokenless caller chats as desktop tier: needs a
// model), A4 (the tier reaches the hook first: needs the `full` profile or
// L9), A6 (L4's unix-socket listener), A7 (no change without the new
// variables). Nor is LISA's socket-address branch: every request comes
// from 127.0.0.1, and only the Host it names varies.
//
// The verdict, which can only ever confirm `false` (ADR 0007):
// - any LD case failing means LD1–LD3 are not met, and the lock must say
//   false;
// - every LD case passing fails the check either way: with the lock at
//   false, the pinned LISA may now meet them and a person must check A3,
//   A4, A6, A7 and decide; with the lock at true, those four were not run
//   here and nothing machine-checks their evidence, so true cannot be
//   confirmed;
// - the lock at true with an LD case failing fails: the desktop would be
//   shown a LISA view that grants owner access.
//
// One line per case, then the verdict. Exit 0 only when LD1–LD3 are not
// met, the invariants hold and the lock says false; 1 otherwise, or when
// LISA would not start; 2 on bad usage.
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

// What an answer may show in the log: a device token or a URL that carries
// one never is.
const shown = (r) => {
  let text = r.text;
  try {
    text = JSON.stringify(r.json, (key, value) =>
      /token|secret|url|code/i.test(key) && typeof value === "string" ? "<redacted>" : value,
    );
  } catch {}
  return `${r.status} ${String(text).slice(0, 160)}`;
};
const ldFailures = [];
const broken = [];
function invariant(ok, id, why) {
  console.log(ok ? `ok ${id}` : `FAIL ${id}: ${why}`);
  if (!ok) broken.push(id);
}
function ld(ok, id, why) {
  console.log(ok ? `ok ${id}` : `not met ${id}: ${why}`);
  if (!ok) ldFailures.push(id);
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
        bodies.push(`${res.statusCode} ${res.statusMessage}\n${res.rawHeaders.join("\n")}`);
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
    for (const url of ["/api/devices", "/api/config/status"]) {
      const without = await ask("GET", url);
      const withToken = await ask("GET", url, { token: true });
      const forwarded = await ask("GET", url, { host: "lisa.example" });
      invariant(withToken.status === 200, `${url} with the token answers`, `loopback with the token got ${withToken.status}`);
      invariant(refused(forwarded), `${url} from a non-loopback Host is refused`, `got ${forwarded.status}`);
      ld(refused(without), `A1 ${url} without the token is refused`, `loopback without the token got ${without.status}`);
    }
    const caps = await ask("GET", "/api/client-capabilities");
    invariant(
      caps.status === 200 && typeof caps.json?.canApprove === "boolean",
      "client-capabilities answers a tokenless loopback caller",
      shown(caps),
    );
    ld(caps.json?.canApprove === false, "A5 client-capabilities: canApprove false without the token", shown(caps));
    const list = await ask("GET", "/api/approvals");
    ld(
      refused(list) || (list.status === 200 && list.json?.canApprove === false),
      "A5 the approvals list: no approving without the token",
      shown(list),
    );
    const decide = await ask("POST", "/api/approvals/not-an-approval/approve", { body: {} });
    ld(refused(decide), "A5 deciding an approval without the token is refused", shown(decide));
    const pair = await ask("POST", "/api/pair/start", { body: {} });
    ld(refused(pair), "A5 starting a pairing without the token is refused", shown(pair));
    await ask("GET", "/");
    await ask("GET", "/", { token: true });
    const leaked = bodies.filter((b) => b.includes(TOKEN)).length + (output.includes(TOKEN) ? 1 : 0);
    invariant(leaked === 0, "A2 the token is in no response (body or headers) and not in LISA's output", `seen ${leaked} time(s)`);

    const met = ldFailures.length === 0;
    console.log("   not run here: A3 (desktop-tier chat), A4 (tier in the hook), A6 (unix-socket listener), A7 (regression);");
    console.log("   nor LISA's socket-address branch (every request comes from 127.0.0.1)");
    if (broken.length > 0) {
      console.log(`FAIL verdict: ${broken.length} invariant(s) broken, whatever LD1–LD3 say`);
    } else if (!met && !lock) {
      console.log(`ok verdict: LD1–LD3 not met (${ldFailures.length} case(s)), and lisa.lock.toml says desktop_view = false`);
      exit = 0;
    } else if (!met && lock) {
      console.log("FAIL verdict: lisa.lock.toml says desktop_view = true, but LD1–LD3 are not met: the desktop would get owner access");
    } else if (!lock) {
      console.log(
        "FAIL verdict: every LD case run here passes, but lisa.lock.toml says desktop_view = false: check A3, A4, A6 and A7 " +
          "and decide desktop_view (T11 §6.1)",
      );
    } else {
      console.log(
        "FAIL verdict: cannot confirm desktop_view = true: A3, A4, A6 and A7 are not run here and nothing checks their evidence",
      );
    }
  }
} catch (error) {
  console.log(`FAIL run: ${error.message}`);
} finally {
  // LISA stops before its home goes: SIGTERM, then SIGKILL if it has not
  // exited within 5 s.
  const exited = new Promise((r) => (child.exitCode !== null || child.signalCode !== null ? r() : child.once("exit", r)));
  child.kill("SIGTERM");
  const late = await Promise.race([exited.then(() => false), new Promise((r) => setTimeout(() => r(true), 5000))]);
  if (late) {
    child.kill("SIGKILL");
    await exited;
  }
  rmSync(home, { recursive: true, force: true });
}
process.exit(exit);

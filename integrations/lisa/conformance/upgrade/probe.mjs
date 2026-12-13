// T11 §6, T11-11: what an upgrade must keep compatible, read from an
// installed LISA package. Prints JSON on stdout:
//   {"api_version", "tools": [sorted names], "bwrap": {case: argv}}
// usage: node probe.mjs <path to node_modules/@oratis/lisa>
//
// Everything that would make the bwrap argv differ between hosts is fixed
// here: a scratch home with LISA's protected `warden` directory, TMPDIR, a
// stand-in `bwrap` on PATH (LISA wraps only when `bwrap --version` works;
// in the image that is Andromeda's shim), and `process.platform` "linux".
// The scratch directory, and its real path where they differ, are written
// as `<home>` and `<tmp>`.
import { mkdtempSync, mkdirSync, realpathSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const lisa = process.argv[2];
if (!lisa) {
  console.error("usage: node probe.mjs <path to node_modules/@oratis/lisa>");
  process.exit(2);
}
const scratch = mkdtempSync(path.join(tmpdir(), "andromeda-lisa-probe-"));
const home = path.join(scratch, "home");
const tmp = path.join(scratch, "tmp");
const stub = path.join(scratch, "bin");
for (const dir of [path.join(home, "warden"), tmp, stub]) mkdirSync(dir, { recursive: true });
writeFileSync(path.join(stub, "bwrap"), "#!/bin/sh\nexit 0\n");
chmodSync(path.join(stub, "bwrap"), 0o755);
process.env.HOME = home;
process.env.LISA_HOME = home;
process.env.TMPDIR = tmp;
process.env.PATH = `${stub}:${process.env.PATH}`;
delete process.env.LISA_SANDBOX_NETWORK;
Object.defineProperty(process, "platform", { value: "linux" });

const load = (file) => import(pathToFileURL(path.join(lisa, file)).href);
const { LISA_API_VERSION } = await load("dist/web/api-contract.generated.js");
const { buildToolRegistry } = await load("dist/tools/registry.js");
const { wrapForSandbox, wrapArgvForSandbox } = await load("dist/sandbox/sandbox.js");

const tools = [...new Set(buildToolRegistry({ includeVoice: true }).map((tool) => tool.name))].sort();

// The deployed configuration (integrations/lisa/src/launch.rs): mode
// workspace-write, network on (LISA_SANDBOX_NETWORK is never set), cwd
// under /workspace; and the shapes the shim must still read or refuse.
const workspace = { mode: "workspace-write", allowNetwork: true, cwd: "/workspace/repo" };
const grep = ["-RnE", "--exclude-dir=node_modules", "--exclude-dir=.git", "-e", "TODO", "src"];
const cases = {
  chat_bash: await wrapForSandbox(workspace, "cargo test"),
  grep: await wrapArgvForSandbox(workspace, "grep", grep),
  read_only_bash: await wrapForSandbox({ ...workspace, mode: "read-only" }, "ls"),
  // Not reachable while LISA_SANDBOX_NETWORK stays unset: the shim refuses it.
  no_network_bash: await wrapForSandbox({ ...workspace, allowNetwork: false }, "ls"),
};
const placeholders = [
  [realpathSync(home), "<home>"], [home, "<home>"],
  [realpathSync(tmp), "<tmp>"], [tmp, "<tmp>"],
];
const placed = (arg) => placeholders.reduce((text, [from, to]) => text.split(from).join(to), arg);
const bwrap = {};
for (const [name, wrapped] of Object.entries(cases)) {
  const argv = [wrapped.command, ...wrapped.args].map(placed);
  // A path and its real path that read the same now: one `--tmpfs` each.
  const kept = [];
  for (let i = 0; i < argv.length; i++) {
    const pair = argv[i] === "--tmpfs" && kept.length >= 2 && kept[kept.length - 2] === "--tmpfs"
      && kept[kept.length - 1] === argv[i + 1];
    if (pair) { i++; continue; }
    kept.push(argv[i]);
  }
  bwrap[name] = kept;
}
process.stdout.write(JSON.stringify({ api_version: LISA_API_VERSION, tools, bwrap }, null, 2) + "\n");

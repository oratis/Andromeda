// T11 §6, T11-11: what an upgrade must keep compatible, read from an
// installed LISA package. Prints JSON on stdout:
//   {"api_version", "api_header", "sandbox": {mode, allowNetwork},
//    "tools": [sorted registry names], "unregistered": [sorted names],
//    "bwrap": {case: argv}, "warden_names": {"mcp": {name: category},
//    "unknown": {name: category}}, "warden_words": {SET_NAME: [words]},
//    "input_fields": {name: [inputSchema properties]}, "apply_patch":
//    {problems: [schema mismatches], category, targets}}
// usage: node probe.mjs <path to node_modules/@oratis/lisa>
//
// The sandbox settings are LISA's own: the environment is the deployed one
// (integrations/lisa/src/launch.rs sets LISA_SANDBOX_MODE=workspace-write
// and never sets LISA_SANDBOX_NETWORK), and the spec comes from LISA's
// `defaultSandboxSpec`, so a changed default shows up in the snapshot.
// The grep argv comes from LISA's grep tool itself. Warden's categories
// for the names in warden-names.json come from LISA's own classifier: the
// gate's port of its name reading (crates/andromeda-cli/src/gate/warden.rs)
// is tested against the same file. The vocabularies the port copies are
// read from LISA's classify.js as they are, for check.py to compare.
//
// Everything that would make the bwrap argv differ between hosts is fixed
// here: a scratch home with LISA's protected `warden` directory, TMPDIR, a
// stand-in `bwrap` on PATH (LISA wraps only when `bwrap --version` works;
// in the image that is Andromeda's shim), and `process.platform` "linux".
// The scratch directory, and its real path where they differ, are written
// as `<home>` and `<tmp>`; it is removed on exit.
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync, chmodSync, symlinkSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const lisa = process.argv[2];
if (!lisa) {
  console.error("usage: node probe.mjs <path to node_modules/@oratis/lisa>");
  process.exit(2);
}
const scratch = mkdtempSync(path.join(tmpdir(), "andromeda-lisa-probe-"));
try {
  await probe();
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

async function probe() {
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
  // As launch.rs starts LISA: the mode named, the network variable never set
  // (it is on launch.rs's NEVER list), the legacy switch not set either.
  process.env.LISA_SANDBOX_MODE = "workspace-write";
  delete process.env.LISA_SANDBOX_NETWORK;
  delete process.env.LISA_SANDBOX;
  Object.defineProperty(process, "platform", { value: "linux" });

  const load = (file) => import(pathToFileURL(path.join(lisa, file)).href);
  const { LISA_API_VERSION, LISA_API_VERSION_HEADER } = await load("dist/web/api-contract.generated.js");
  const { buildToolRegistry } = await load("dist/tools/registry.js");
  const { defaultSandboxSpec, wrapForSandbox, wrapArgvForSandbox } = await load("dist/sandbox/sandbox.js");
  const { resolveSandboxMode } = await load("dist/sandbox/mode.js");
  const { grepTool } = await load("dist/tools/grep.js");
  const { createTaskTool } = await load("dist/tools/task.js");
  const { classifyToolCall, fileMutationTargets } = await load("dist/warden/classify.js");
  const { resolveChatWorkspaceRoot } = await load("dist/warden/paths.js");
  const { buildActionRequest } = await load("dist/warden/request.js");
  const { evaluate } = await load("dist/warden/policy.js");
  const { parseRules } = await load("dist/warden/rules.js");

  // A renamed LISA_SANDBOX_MODE would leave new sessions unconfined (LISA
  // would not call bwrap, so the shim would not see the call): stop here.
  const mode = resolveSandboxMode();
  if (mode !== "workspace-write") {
    throw new Error(`LISA_SANDBOX_MODE=workspace-write resolves to ${JSON.stringify(mode)}`);
  }
  const registry = buildToolRegistry({ includeVoice: true });
  const tools = [...new Set(registry.map((tool) => tool.name))].sort();
  // The input keys each tool's schema names, for check.py to hold
  // tool-map.toml's `field`s against (an `apply_patch` read as `patch`
  // while LISA sends `patches` refused every real call).
  const inputFields = {};
  for (const tool of registry) {
    inputFields[tool.name] = Object.keys(tool.inputSchema?.properties ?? {}).sort();
  }
  // Tools LISA adds outside the registry (cli.ts): their names, from LISA.
  const none = () => [];
  const task = createTaskTool({
    fullToolset: none,
    readOnlyToolset: none,
    cwd: "/workspace/repo",
    signal: new AbortController().signal,
    defaultModel: "probe",
  });
  const unregistered = [task.name].sort();
  // Each tool's inputs and their JSON types, for the gate's allowlist
  // (tool-inputs.json, T11-11): unknown keys and wrong types are refused.
  const inputTypes = {};
  for (const tool of [...registry, task]) {
    inputTypes[tool.name] = Object.fromEntries(
      Object.entries(tool.inputSchema?.properties ?? {})
        .map(([key, schema]) => [key, typeof schema?.type === "string" ? schema.type : "unknown"])
        .sort(([a], [b]) => (a < b ? -1 : 1)),
    );
  }

  // The deployed spec, and the shapes the shim must still read or refuse.
  const workspace = defaultSandboxSpec({ cwd: "/workspace/repo" });
  // The grep tool's own argv, through the sandboxed shell's `exec` path
  // (capabilities/sandboxed.ts: the spec with the call's cwd).
  let grepCall;
  await grepTool.execute(
    { pattern: "TODO", path: "src" },
    {
      cwd: workspace.cwd,
      signal: new AbortController().signal,
      caps: {
        fs: { resolvePath: (cwd, p) => path.posix.resolve(cwd, p) },
        shell: {
          exec: async (command, args, opts) => {
            grepCall = { command, args, cwd: opts.cwd };
            return { code: 1, stdout: "", stderr: "" };
          },
        },
      },
    },
  );
  if (!grepCall) throw new Error("LISA's grep tool ran no command through `shell.exec`");
  const cases = {
    chat_bash: await wrapForSandbox(workspace, "cargo test"),
    grep: await wrapArgvForSandbox({ ...workspace, cwd: grepCall.cwd }, grepCall.command, grepCall.args),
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
  // An MCP tool with no annotations (the gate never sees them) and a tool
  // the table does not list, each with an empty input.
  const names = JSON.parse(readFileSync(new URL("warden-names.json", import.meta.url), "utf8"));
  const classifyCtx = { workspaceRoot: "/workspace/repo", sandboxMode: "workspace-write" };
  const category = (tool) => classifyToolCall(tool, {}, undefined, classifyCtx).category;
  const wardenNames = { mcp: {}, unknown: {} };
  for (const name of Object.keys(names.mcp)) wardenNames.mcp[name] = category(`mcp__server__${name}`);
  for (const name of Object.keys(names.unknown)) wardenNames.unknown[name] = category(name);
  // The `*_WORDS` sets the port copies, as LISA's built classify.js has them.
  const classifyJs = readFileSync(path.join(lisa, "dist/warden/classify.js"), "utf8");
  const wardenWords = {};
  for (const name of ["CREDENTIAL_WORDS", "MEASURE_WORDS", "PURCHASE_WORDS", "DELETE_WORDS", "SEND_WORDS", "PUBLISH_WORDS"]) {
    const set = classifyJs.match(new RegExp(`const ${name} = new Set\\(\\[([^\\]]*)\\]\\)`));
    if (!set) throw new Error(`classify.js no longer declares ${name} as a Set literal`);
    wardenWords[name] = [...set[1].matchAll(/"([^"]*)"/g)].map((m) => m[1]).sort();
  }
  // Warden's verdict under Andromeda's seeded rules.json (T11 §4.10), for
  // calls in Andromeda's environment, through LISA's own request builder
  // and policy; check.py compares them with warden-seed-cases.json. No grants,
  // protected paths or task-state paths; a case with `chat` adds the Web
  // chat's permission policy (ctx.chat, src/web/warden-api.ts), without it
  // the context is the CLI's, a task's or a routine's.
  const seedRules = parseRules(
    JSON.parse(readFileSync(new URL("../../warden-rules.seed.json", import.meta.url), "utf8")),
  );
  const seedCases = JSON.parse(readFileSync(new URL("warden-seed-cases.json", import.meta.url), "utf8")).cases;
  const wardenSeed = {};
  for (const [name, c] of Object.entries(seedCases)) {
    const built = buildActionRequest(c.tool, c.input, undefined, {
      uid: null,
      surface: "local-web",
      origin: { kind: c.origin },
      workspaceRoot: "/workspace",
      sandboxMode: workspace.mode,
      tainted: c.tainted,
      trustedMcpServers: seedRules.trustedMcpServers,
      isKnownUrl: () => false,
    });
    const req = built.req;
    const chat = c.chat ? { mode: c.chat, codeRoots: ["/usr/lib/node_modules/@oratis/lisa"] } : undefined;
    wardenSeed[name] = {
      verdict: evaluate(req, { rules: seedRules, grants: [], chat }).verdict,
      taints: built.taintSource,
    };
  }
  // An apply_patch input in LISA's shape (apply-patch-input.json): checked
  // against the tool's own schema, then classified by LISA's classifier.
  const patchCase = JSON.parse(readFileSync(new URL("apply-patch-input.json", import.meta.url), "utf8"));
  const patchTool = registry.find((tool) => tool.name === "apply_patch");
  const problems = [];
  const schema = patchTool?.inputSchema;
  if (!schema) problems.push("LISA has no apply_patch tool");
  for (const key of schema?.required ?? []) {
    if (!(key in patchCase.input)) problems.push(`the input lacks ${key}`);
  }
  const item = schema?.properties?.patches?.items;
  for (const [index, patch] of (patchCase.input.patches ?? []).entries()) {
    for (const key of item?.required ?? []) {
      if (!(key in patch)) problems.push(`patches[${index}] lacks ${key}`);
    }
    for (const key of Object.keys(patch)) {
      if (!(key in (item?.properties ?? {}))) problems.push(`patches[${index}].${key} is not in the schema`);
    }
    const actions = item?.properties?.action?.enum ?? [];
    if (!actions.includes(patch.action)) problems.push(`patches[${index}].action ${patch.action} is not one of ${actions}`);
  }
  const patchClass = classifyToolCall("apply_patch", patchCase.input, patchTool, {
    workspaceRoot: "/workspace",
    sandboxMode: workspace.mode,
  });
  const applyPatch = {
    properties: Object.keys(item?.properties ?? {}).sort(),
    actions: [...(item?.properties?.action?.enum ?? [])].sort(),
    problems,
    category: patchClass.category,
    targets: [...new Set(patchClass.targets)].sort(),
  };
  // What a LISA file tool's path touches (path-resolution.json): LISA's
  // Warden on a tree with links, built under the scratch directory.
  const resolution = JSON.parse(readFileSync(new URL("path-resolution.json", import.meta.url), "utf8"));
  mkdirSync(path.join(scratch, "tree"));
  const root = realpathSync(path.join(scratch, "tree"));
  for (const dir of resolution.tree.dirs) mkdirSync(path.join(root, dir), { recursive: true });
  for (const file of resolution.tree.files) writeFileSync(path.join(root, file), "x");
  for (const [link, target] of Object.entries(resolution.tree.links)) {
    symlinkSync(path.join(root, target), path.join(root, link));
  }
  const pathTargets = {};
  for (const [name, c] of Object.entries(resolution.cases)) {
    const found = fileMutationTargets("write", { path: c.path.replace("<root>", root) }, path.join(root, resolution.cwd)) ?? [];
    pathTargets[name] = [...new Set(found.map((p) => path.relative(root, p)))].sort();
  }
  // The directory LISA's Web server runs a turn's tools in
  // (chat-workspace.json), from LISA's own resolveChatWorkspaceRoot.
  const chat = JSON.parse(readFileSync(new URL("chat-workspace.json", import.meta.url), "utf8"));
  mkdirSync(path.join(scratch, "chat"));
  const chatRoot = realpathSync(path.join(scratch, "chat"));
  for (const dir of chat.tree.dirs) mkdirSync(path.join(chatRoot, dir), { recursive: true });
  for (const [link, target] of Object.entries(chat.tree.links)) {
    symlinkSync(path.join(chatRoot, target), path.join(chatRoot, link));
  }
  const atRoot = (p) => p.replace("<root>", chatRoot);
  const chatWorkspace = {};
  for (const [name, c] of Object.entries(chat.cases)) {
    const { workspaceRoot } = resolveChatWorkspaceRoot(atRoot(c.cwd), {
      configuredRoot: atRoot(c.configured ?? chat.configured),
      homeDir: path.join(chatRoot, chat.home),
      lisaHomes: chat.lisa_homes.map((home) => path.join(chatRoot, home)),
    });
    const inside = workspaceRoot === chatRoot || workspaceRoot.startsWith(chatRoot + path.sep);
    chatWorkspace[name] = inside ? path.relative(chatRoot, workspaceRoot) : workspaceRoot;
  }
  // T11 §9 #13 (way 1): a model call with the proxy variables set, through
  // LISA's own bootstrap (lisa-proxy-call.json). One stand-in listener plays
  // the gateway's shared 7780, the proxy URL and the base URL both on it, as
  // deployed; it records what arrives and answers as the gateway would.
  // Last: the bootstrap installs a process-wide dispatcher.
  const { configureProxyFromEnv, proxyAwareFetch } = await load("dist/proxy-bootstrap.js");
  const arrived = { lines: [], connect: false, proxyAuthorization: false };
  const listener = http.createServer((req, res) => {
    arrived.lines.push(`${req.method} ${req.url} HTTP/${req.httpVersion}`);
    arrived.proxyAuthorization ||= "proxy-authorization" in req.headers;
    res.setHeader("content-type", "application/json");
    res.end("{}");
  });
  listener.on("connect", (_req, socket) => {
    arrived.connect = true;
    socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
  });
  await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const port = listener.address().port;
  process.env.HTTPS_PROXY = `http://harness-probe:pw@127.0.0.1:${port}`;
  process.env.HTTP_PROXY = process.env.HTTPS_PROXY;
  process.env.NO_PROXY = "127.0.0.1,localhost,::1";
  configureProxyFromEnv();
  const answered = await proxyAwareFetch(`http://127.0.0.1:${port}/anthropic/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": "agw_probe" },
    body: "{}",
  });
  await answered.text();
  await new Promise((resolve) => listener.close(resolve));
  const proxyCall = {
    lines: arrived.lines.map((line) => line.replaceAll(String(port), "<port>")),
    connect: arrived.connect,
    proxy_authorization: arrived.proxyAuthorization,
  };
  const result = {
    api_version: LISA_API_VERSION,
    api_header: LISA_API_VERSION_HEADER,
    sandbox: { mode: workspace.mode, allowNetwork: workspace.allowNetwork },
    tools,
    unregistered,
    bwrap,
    warden_names: wardenNames,
    warden_words: wardenWords,
    warden_seed: wardenSeed,
    proxy_call: proxyCall,
    input_fields: inputFields,
    input_types: Object.fromEntries(Object.entries(inputTypes).sort(([a], [b]) => (a < b ? -1 : 1))),
    path_targets: pathTargets,
    chat_workspace: chatWorkspace,
    apply_patch: applyPatch,
  };
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
}

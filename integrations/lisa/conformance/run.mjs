#!/usr/bin/env node
// G-E2, the LISA side (T11 §8, T11-14): every case of tests/policy-mapping.toml
// through the pinned LISA's own Warden. The Rust side (andromeda-policy's
// `mapping` test, andromeda-cli's gate translation test) checks Andromeda's
// verdicts and the gate's actions; this checks the `warden` column against
// LISA itself, so the file cannot drift from what LISA really decides.
//
//   node run.mjs --lisa <node_modules/@oratis/lisa> --mapping <policy-mapping.toml>
//                [--rules <rules.json> | --rules defaults]
//   node run.mjs --parse <file.toml>   (prints the file as this reader reads
//                it, as JSON: tests/ci/test_lisa_conformance.py compares it
//                with Python's tomllib)
//
// For each case, as LISA's own Warden session builds and judges a call
// (src/warden/session.ts `pipeline`), at LISA_HOME = the Linux layout's
// /var/lib/andromeda/lisa (the paths the file uses):
// - `classifyToolCall(tool, input, undefined, {workspaceRoot: cwd,
//   sandboxMode: "workspace-write"})` gives the case's `warden` category;
// - the request `buildActionRequest` makes for the case's context (origin
//   interactive→chat, task→task, heartbeat→routine, channel→channel; the
//   case's taint; `known_url` when the URL already appeared in the
//   conversation), judged by `evaluate` with the rules Andromeda seeds
//   (integrations/lisa/warden-rules.seed.json, or the file `--rules`
//   names; `--rules defaults` for LISA's own defaults; a missing file, or
//   one that is not Warden rules, is bad usage and never LISA's defaults
//   in its place), no grants, the case's `warden_envelope` (a
//   task's confirmed envelope) if any, Warden's protected and task-state
//   paths, and no Web chat policy, gives `expect.warden` ("handoff" counts as
//   deny). The Web chat's extra asks (F8) are not this table's.
// Also: the file's `lisa_version` is this LISA's, and its categories are
// exactly LISA's ACTION_CATEGORIES, each once (the file keeps
// andromeda_policy::warden_mapping()'s order, not LISA's).
//
// One line per case (`ok` or `FAIL` with what differed), then a count of
// the cases and the two file checks. Exit 0 when every case agrees, 1 when
// one does not, 2 on bad usage, a file this reader does not accept, or a
// mapping file without any [[case]] (nothing checked is not a pass).
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const LISA_HOME = "/var/lib/andromeda/lisa";
const ORIGINS = { interactive: "chat", task: "task", heartbeat: "routine", channel: "channel" };

function usage(message) {
  console.error(`run.mjs: ${message}`);
  console.error(
    "usage: node run.mjs --lisa <node_modules/@oratis/lisa> --mapping <policy-mapping.toml> [--rules <rules.json> | --rules defaults]",
  );
  process.exit(2);
}

function args(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const [flag, value] = [argv[i], argv[i + 1]];
    if (!["--lisa", "--mapping", "--rules", "--parse"].includes(flag) || value === undefined) {
      usage(`unexpected ${flag}`);
    }
    out[flag.slice(2)] = value;
  }
  if (out.parse !== undefined) {
    if (Object.keys(out).length !== 1) usage("--parse goes alone");
    return out;
  }
  if (!out.lisa || !out.mapping) usage("--lisa and --mapping are required");
  return out;
}

// The keys LISA's rules file has (src/warden/rules.ts `parseRules`): a
// JSON object with any other key is some other file, not rules.
const RULES_KEYS = ["version", "categories", "tools", "targets", "trustedMcpServers", "origins", "updatedAt"];

// The rules to judge with: `defaults` is LISA's own; any other value is a
// file that must exist and be Warden rules, or this is bad usage (#425
// review: a typo must not silently judge with LISA's defaults).
function readRules(file, parseRules, defaultRules) {
  if (file === "defaults") return { rules: defaultRules(), from: "LISA's defaults" };
  if (!existsSync(file)) usage(`no rules file at ${file}`);
  let value;
  try {
    value = JSON.parse(readFileSync(file, "utf8"));
  } catch (error) {
    usage(`${file}: ${error.message}`);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) usage(`${file}: not Warden rules (not a JSON object)`);
  const unknown = Object.keys(value).filter((key) => !RULES_KEYS.includes(key));
  if (unknown.length > 0) usage(`${file}: not Warden rules (unknown keys ${unknown.join(", ")})`);
  try {
    return { rules: parseRules(value), from: file };
  } catch (error) {
    usage(`${file}: ${error.message}`);
  }
}

function readMapping(file) {
  try {
    return parseToml(readFileSync(file, "utf8"));
  } catch (error) {
    if (error instanceof TomlError) usage(`${file}: ${error.message}`);
    throw error;
  }
}

// ── A reader for the TOML the mapping file uses, and nothing more ─────────
// Comments; `[[table]]` headers; `key = value` on one line, where a value
// is a basic string, an integer, a boolean, an array or an inline table.
// Anything else (multi-line values, literal strings, dates, floats, dotted
// keys) is refused rather than guessed at.

class TomlError extends Error {}

function parseToml(text) {
  const root = {};
  let table = root;
  text.split("\n").forEach((raw, index) => {
    const where = `line ${index + 1}`;
    const line = stripComment(raw, where).trim();
    if (line === "") return;
    const header = line.match(/^\[\[([A-Za-z0-9_-]+)\]\]$/);
    if (header) {
      const name = header[1];
      if (root[name] !== undefined && !Array.isArray(root[name])) throw new TomlError(`${where}: ${name} is not an array of tables`);
      (root[name] ??= []).push((table = {}));
      return;
    }
    const reader = new ValueReader(line, where);
    const key = reader.key();
    reader.expect("=");
    const value = reader.value();
    reader.end();
    if (Object.hasOwn(table, key)) throw new TomlError(`${where}: ${key} given twice`);
    table[key] = value;
  });
  return root;
}

function stripComment(line, where) {
  let inString = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (inString) {
      if (c === "\\") i++;
      else if (c === '"') inString = false;
    } else if (c === '"') inString = true;
    else if (c === "'") throw new TomlError(`${where}: literal strings are not read here`);
    else if (c === "#") return line.slice(0, i);
  }
  if (inString) throw new TomlError(`${where}: a string does not end on its line`);
  return line;
}

class ValueReader {
  constructor(text, where) {
    this.text = text;
    this.at = 0;
    this.where = where;
  }
  fail(what) {
    throw new TomlError(`${this.where}, column ${this.at + 1}: ${what}`);
  }
  space() {
    while (this.at < this.text.length && /[ \t]/.test(this.text[this.at])) this.at++;
  }
  peek() {
    this.space();
    return this.text[this.at];
  }
  expect(c) {
    if (this.peek() !== c) this.fail(`expected ${c}`);
    this.at++;
  }
  end() {
    if (this.peek() !== undefined) this.fail("unexpected text after the value");
  }
  key() {
    if (this.peek() === '"') return this.string();
    const m = this.text.slice(this.at).match(/^[A-Za-z0-9_-]+/);
    if (!m) this.fail("expected a key");
    this.at += m[0].length;
    if (this.text[this.at] === ".") this.fail("dotted keys are not read here");
    return m[0];
  }
  value() {
    const c = this.peek();
    if (c === '"') return this.string();
    if (c === "[") return this.array();
    if (c === "{") return this.table();
    const rest = this.text.slice(this.at);
    const word = rest.match(/^(true|false)\b/);
    if (word) {
      this.at += word[0].length;
      return word[0] === "true";
    }
    const int = rest.match(/^[+-]?(0|[1-9](_?[0-9])*)(?![0-9._eE:-])/);
    if (int) {
      this.at += int[0].length;
      const n = Number(int[0].replaceAll("_", ""));
      if (!Number.isSafeInteger(n)) this.fail("an integer out of range");
      return n;
    }
    this.fail("expected a string, integer, boolean, array or inline table");
  }
  string() {
    this.expect('"');
    let out = "";
    for (;;) {
      const c = this.text[this.at++];
      if (c === undefined) this.fail("a string does not end");
      if (c === '"') return out;
      if (c !== "\\") {
        out += c;
        continue;
      }
      const e = this.text[this.at++];
      const simple = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", '"': '"', "\\": "\\" };
      if (e in simple) out += simple[e];
      else if (e === "u" || e === "U") {
        const len = e === "u" ? 4 : 8;
        const hex = this.text.slice(this.at, this.at + len);
        if (!/^[0-9A-Fa-f]+$/.test(hex) || hex.length !== len) this.fail("a bad \\u escape");
        out += String.fromCodePoint(parseInt(hex, 16));
        this.at += len;
      } else this.fail(`an unknown escape \\${e}`);
    }
  }
  array() {
    this.expect("[");
    const out = [];
    if (this.peek() === "]") {
      this.at++;
      return out;
    }
    for (;;) {
      out.push(this.value());
      const c = this.peek();
      this.at++;
      if (c === "]") return out;
      if (c !== ",") this.fail("expected , or ]");
      if (this.peek() === "]") {
        this.at++;
        return out;
      }
    }
  }
  table() {
    this.expect("{");
    const out = {};
    if (this.peek() === "}") {
      this.at++;
      return out;
    }
    for (;;) {
      const key = this.key();
      this.expect("=");
      if (Object.hasOwn(out, key)) this.fail(`${key} given twice`);
      out[key] = this.value();
      const c = this.peek();
      this.at++;
      if (c === "}") return out;
      if (c !== ",") this.fail("expected , or }");
    }
  }
}

// ── The run ───────────────────────────────────────────────────────────────

async function main() {
  const opts = args(process.argv.slice(2));
  if (opts.parse !== undefined) {
    console.log(JSON.stringify(readMapping(opts.parse)));
    return;
  }
  // LISA reads its home from the environment when its modules load.
  process.env.LISA_HOME = LISA_HOME;
  process.env.HOME = path.join(LISA_HOME, ".home");
  const mapping = readMapping(opts.mapping);
  const load = (file) => import(pathToFileURL(path.join(opts.lisa, file)).href);
  const { classifyToolCall } = await load("dist/warden/classify.js");
  const { buildActionRequest } = await load("dist/warden/request.js");
  const { evaluate } = await load("dist/warden/policy.js");
  const { parseRules, defaultRules } = await load("dist/warden/rules.js");
  const { mentionsWardenState } = await load("dist/warden/session.js");
  const { ACTION_CATEGORIES } = await load("dist/warden/types.js");
  const pkg = JSON.parse(readFileSync(path.join(opts.lisa, "package.json"), "utf8"));

  const here = path.dirname(fileURLToPath(import.meta.url));
  const { rules, from: rulesFrom } = readRules(
    opts.rules ?? path.join(here, "..", "warden-rules.seed.json"),
    parseRules,
    defaultRules,
  );
  const cases = mapping.case ?? [];
  if (!Array.isArray(cases) || cases.length === 0) usage(`${opts.mapping}: no [[case]] to check`);

  const failures = [];
  const note = (ok, id, why) => {
    console.log(ok ? `ok ${id}` : `FAIL ${id}: ${why}`);
    if (!ok) failures.push(id);
  };

  note(
    mapping.lisa_version === pkg.version,
    "lisa_version",
    `the file was checked against ${mapping.lisa_version}, this LISA is ${pkg.version}`,
  );
  const listed = (mapping.category ?? []).map((c) => c.warden);
  note(
    listed.length === ACTION_CATEGORIES.length && ACTION_CATEGORIES.every((c) => listed.includes(c)),
    "categories",
    `the file lists ${JSON.stringify(listed)}, LISA has ${JSON.stringify(ACTION_CATEGORIES)}`,
  );

  // As LISA's Warden session derives them from its home (session.ts).
  const protectedPaths = [path.join(LISA_HOME, "warden")];
  const taskStatePaths = [path.join(LISA_HOME, "tasks")];
  const sensitivePaths = [path.join(LISA_HOME, "warden"), path.join(LISA_HOME, "config.env")];

  for (const c of cases) {
    const ctx = c.context ?? {};
    const origin = ORIGINS[ctx.origin];
    if (!origin) {
      note(false, c.id, `no Warden origin for context.origin ${JSON.stringify(ctx.origin)}`);
      continue;
    }
    const classified = classifyToolCall(c.tool, c.input, undefined, {
      workspaceRoot: ctx.cwd,
      sandboxMode: "workspace-write",
    });
    const { req } = buildActionRequest(c.tool, c.input, undefined, {
      uid: null,
      surface: "local-web",
      origin: { kind: origin, id: origin === "channel" ? "chat" : undefined },
      workspaceRoot: ctx.cwd,
      sandboxMode: "workspace-write",
      tainted: ctx.tainted === true,
      trustedMcpServers: rules.trustedMcpServers,
      sensitivePaths,
      lisaHomes: [LISA_HOME],
      // The case says when the URL already appeared in the conversation.
      isKnownUrl: () => c.known_url === true,
    });
    if (req.category === "exec" && mentionsWardenState(c.input, [...protectedPaths, ...taskStatePaths])) {
      req.guarded = true;
    }
    // A task's confirmed envelope, when the case gives one.
    const envelope = c.warden_envelope;
    const result = evaluate(req, { rules, grants: [], envelope, protectedPaths, taskStatePaths });
    const decided = result.verdict;
    const verdict = decided === "handoff" ? "deny" : decided;
    const wrong = [];
    if (classified.category !== c.warden) wrong.push(`category ${classified.category}, the file ${c.warden}`);
    if (verdict !== c.expect?.warden) {
      wrong.push(`verdict ${decided} (${result.ruleId || "default"}: ${result.reason}), the file ${c.expect?.warden}`);
    }
    note(wrong.length === 0, c.id, wrong.join("; "));
  }
  const total = cases.length + 2;
  console.log(
    `${total - failures.length}/${total} agree (${cases.length} cases and 2 file checks; rules: ${rulesFrom}; LISA ${pkg.version})`,
  );
  process.exit(failures.length === 0 ? 0 : 1);
}

await main();

// T11 §6, T11-11: the model variables Andromeda gives LISA (T05 §4.5.4's
// LisaModelEnv, as the gateway's golden has it) against the pinned LISA's
// own router and providers: F24's two tiers and F25's `@<provider>/<model>`
// names. An upgrade of LISA that routes a purpose to another tier, stops
// taking LISA_MODEL_SMALL as given, sends a model name somewhere else, with
// another credential, or changes how an alias is priced fails here.
//
//   node models.mjs --lisa <node_modules/@oratis/lisa>
//
// The environment is crates/andromeda-gateway/golden/lisa_model_env.json:
// every `set` variable (the gateway's base URLs pointed at a local fake
// gateway; each key variable its own test token, so which one arrives says
// which variable LISA read) and none of the `unset` ones. Then:
// - Tiers (F24, T05 §4.5.2): LISA's `resolveRoute` sends chat, plan and
//   execute to LISA_MODEL, and triage, classify, summarize and watch to
//   LISA_MODEL_SMALL as configured (never an auto-picked or strong
//   fallback), for model names of each family the gateway gives
//   (claude-*, gemini-*, gpt-*, `@<provider>/<model>`).
// - Where a name goes (T05 §4.5.3, F25): one request per kind of name
//   through LISA's own provider, recorded by the fake gateway: its path
//   under the gateway, exact with its query, POST; the one header that
//   carries a token and which variable's token it is (ANTHROPIC_API_KEY,
//   GEMINI_API_KEY, LISA_API_KEY), and no token anywhere else in the raw
//   request (headers, URL, body); and the model it names. claude-* →
//   /anthropic/v1/messages with x-api-key; gemini-* →
//   /gemini/v1beta/models/<model>:streamGenerateContent?alt=sse with
//   x-goog-api-key, the name lower-cased by LISA; gpt-*/o3 and
//   `@<provider>/<model>` → /compat/_auto (LISA_BASE_URL) with LISA_API_KEY
//   as a Bearer token, the alias unchanged in the body.
// - Pricing (F25): an alias has no row in LISA's price table and is
//   estimated at its fallback rate, like any unknown model.
//
// One line per check (`ok` or `FAIL` with what differed), then a count.
// Exit 0 when all pass, 1 when one fails, 2 on bad usage.
import http from "node:http";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

function usage(message) {
  console.error(`models.mjs: ${message}`);
  console.error("usage: node models.mjs --lisa <node_modules/@oratis/lisa>");
  process.exit(2);
}

const argv = process.argv.slice(2);
if (argv.length !== 2 || argv[0] !== "--lisa") usage("--lisa is required");
const lisa = argv[1];
const here = path.dirname(fileURLToPath(import.meta.url));
const goldenPath = path.join(here, "..", "..", "..", "..", "crates", "andromeda-gateway", "golden", "lisa_model_env.json");
let golden;
try {
  golden = JSON.parse(readFileSync(goldenPath, "utf8"));
} catch (error) {
  usage(`the gateway's LisaModelEnv golden at ${goldenPath}: ${error.message}`);
}
// The gateway's origin as the golden writes it (its base URLs share one).
const GATEWAY = new URL(Object.fromEntries(golden.set).ANTHROPIC_BASE_URL).origin;
// One test token per variable that gets "<gateway token>".
const tokenFor = (name) => `agw_test_${name.toLowerCase()}_not_real`;

const failures = [];
let checks = 0;
function note(ok, id, why) {
  checks += 1;
  console.log(ok ? `ok ${id}` : `FAIL ${id}: ${why}`);
  if (!ok) failures.push(id);
}

// The fake gateway: records each request and refuses it (400 is not
// retried by the SDKs), so nothing is answered and nothing leaves.
const seen = [];
const server = http.createServer((req, res) => {
  let body = "";
  req.on("data", (chunk) => (body += chunk));
  req.on("end", () => {
    let json = null;
    try {
      json = JSON.parse(body);
    } catch {}
    seen.push({ method: req.method, path: req.url, headers: req.headers, body: json, raw: body, rawHeaders: req.rawHeaders });
    res.writeHead(400, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: { type: "invalid_request_error", code: 400, message: "recorded by the compat check" } }));
  });
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}`;

try {
  for (const name of golden.unset) delete process.env[name];
  const set = Object.fromEntries(golden.set);
  const tokens = {};
  for (const [name, value] of golden.set) {
    if (value === "<gateway token>") tokens[name] = tokenFor(name);
    process.env[name] = value === "<gateway token>" ? tokens[name] : value.replace(GATEWAY, base);
  }
  note(
    set.LISA_MODEL_SMALL !== undefined && golden.unset.includes("LISA_EMBED_MODEL"),
    "the_golden_sets_both_tiers",
    `the golden sets ${JSON.stringify(Object.keys(set))} and unsets ${JSON.stringify(golden.unset)}`,
  );
  const load = (file) => import(pathToFileURL(path.join(lisa, file)).href);
  const { resolveRoute } = await load("dist/model/router.js");
  const { providerForExactModel } = await load("dist/providers/registry.js");
  const { priceForModel, explicitPriceForModel } = await load("dist/billing/prices.js");

  const PURPOSES = {
    chat: "strong",
    plan: "strong",
    execute: "strong",
    triage: "small",
    classify: "small",
    summarize: "small",
    watch: "small",
  };
  for (const [strong, small] of [
    [set.LISA_MODEL, set.LISA_MODEL_SMALL],
    ["claude-strong-1", "@openai/gpt-oss-120b"],
    ["gpt-5", "gemini-2.5-flash"],
    ["@deepseek/deepseek-chat", "@deepseek/deepseek-chat"],
    ["gemini-2.5-pro", "o3-mini"],
  ]) {
    const env = { ...process.env, LISA_MODEL: strong, LISA_MODEL_SMALL: small };
    const wrong = [];
    for (const [purpose, tier] of Object.entries(PURPOSES)) {
      const route = resolveRoute(purpose, { env });
      const want =
        tier === "strong"
          ? { purpose, tier, model: strong, source: "strong" }
          : { purpose, tier, model: small, source: "configured" };
      if (!isDeepStrictEqual(route, want)) wrong.push(`${purpose}: ${JSON.stringify(route)}`);
    }
    note(wrong.length === 0, `tiers ${strong} / ${small}`, wrong.join("; "));
  }

  const ANTHROPIC = (model) => ({
    path: "/anthropic/v1/messages",
    credential: ["x-api-key", tokens.ANTHROPIC_API_KEY, "ANTHROPIC_API_KEY"],
    model,
  });
  // LISA lower-cases a Gemini name (normalizeModelId) before it is sent; the
  // gateway compares names case-sensitively (a T05-5 follow-up).
  const GEMINI = (model) => ({
    path: `/gemini/v1beta/models/${model.toLowerCase()}:streamGenerateContent?alt=sse`,
    credential: ["x-goog-api-key", tokens.GEMINI_API_KEY, "GEMINI_API_KEY"],
    model: model.toLowerCase(),
  });
  const COMPAT = (model) => ({
    path: "/compat/_auto/chat/completions",
    credential: ["authorization", `Bearer ${tokens.LISA_API_KEY}`, "LISA_API_KEY"],
    model,
  });
  for (const [model, want] of [
    [set.LISA_MODEL, ANTHROPIC(set.LISA_MODEL)],
    ["gemini-2.5-pro", GEMINI("gemini-2.5-pro")],
    ["Gemini-2.5-Pro", GEMINI("Gemini-2.5-Pro")],
    ["gpt-5", COMPAT("gpt-5")],
    ["o3-mini", COMPAT("o3-mini")],
    ["@openai/gpt-oss-120b", COMPAT("@openai/gpt-oss-120b")],
    ["@deepseek/deepseek-chat", COMPAT("@deepseek/deepseek-chat")],
  ]) {
    const before = seen.length;
    try {
      await providerForExactModel(model).runTurn({
        model,
        systemPrompt: "compat check",
        tools: [],
        messages: [{ role: "user", content: "hi" }],
        maxTokens: 16,
        signal: AbortSignal.timeout(10_000),
      });
    } catch {}
    const requests = seen.slice(before);
    const got = requests[0];
    const sentModel = got?.body?.model ?? decodeURIComponent(got?.path?.match(/\/models\/([^:]+):/)?.[1] ?? "");
    // Every token, anywhere in the raw request: header names and values,
    // the URL with its query, the body. Only the expected header may hold
    // one, and only the expected variable's.
    const places = (r) => {
      const found = [];
      for (const [name, token] of Object.entries(tokens)) {
        for (let i = 0; i < r.rawHeaders.length; i += 2) {
          if (r.rawHeaders[i + 1].includes(token) || r.rawHeaders[i].includes(token))
            found.push(`${name} in header ${r.rawHeaders[i].toLowerCase()}`);
        }
        if (r.path.includes(token)) found.push(`${name} in the URL`);
        if (r.raw.includes(token)) found.push(`${name} in the body`);
      }
      return found;
    };
    const expected = [`${want.credential[2]} in header ${want.credential[0]}`];
    const wrong = requests.filter(
      (r) =>
        r.method !== "POST" ||
        r.path !== want.path ||
        r.headers[want.credential[0]] !== want.credential[1] ||
        JSON.stringify(places(r)) !== JSON.stringify(expected),
    );
    note(
      requests.length >= 1 && wrong.length === 0 && sentModel === want.model,
      `goes ${model}`,
      requests.length === 0
        ? "no request reached the gateway"
        : `${got.method} ${got.path}, tokens at ${JSON.stringify(places(got))}, model ${JSON.stringify(sentModel)}; ` +
            `wanted POST ${want.path}, ${JSON.stringify(expected)}, model ${JSON.stringify(want.model)}`,
    );
  }

  const alias = "@deepseek/deepseek-chat";
  note(
    explicitPriceForModel(alias) === null && isDeepStrictEqual(priceForModel(alias), priceForModel("not-a-model-anyone-prices")),
    "an_alias_is_priced_at_the_fallback_rate",
    `LISA prices ${alias} as ${JSON.stringify(priceForModel(alias))}`,
  );
} finally {
  server.close();
}
console.log(`${checks - failures.length}/${checks} pass (LISA at ${lisa})`);
process.exit(failures.length === 0 ? 0 : 1);

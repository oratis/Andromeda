#!/usr/bin/env python3
"""G-D1/mock (T17 §4.11): one streamed conversation with one tool call on each
of the six providers of the roadmap, through LISA and the gateway.

g-d1-providers-mock.sh starts the mock upstream and the image under test and
runs this on the runner:

    g_d1_providers.py --sut <container> --mock <container> --keys <expected-keys.toml>
                      --report <report.json> [--only <provider>…]

For each provider: `andromeda setup` stores its key and routes LISA to it;
one LISA turn streams an answer, calls `bash` and ends once the tool's
result is back; and the mock must have seen exactly those two requests, on
that provider's host, streamed, with that provider's own key in its own
header, no other credential and no gateway token (provider_turn.py). A
provider that fails does not stop the others. `--only` is for a run by hand:
its record is a skip, never a pass.
"""

import argparse
import json
import subprocess
import sys

from provider_turn import catalogue, key_prefix, keys_by_host, one_turn, prepare
from run_corpus import Live

GATE = "G-D1/mock"
# docs/v0.2/04-roadmap.md §4: Anthropic, OpenAI, xAI, Gemini, Kimi, OpenRouter.
PROVIDERS = ("anthropic", "openai", "xai", "gemini", "moonshot", "openrouter")


def run(env, keys, providers=PROVIDERS):
    """(problems, the report's fields)."""
    known, problems, passed = catalogue(), [], []
    # The keys differ, or "the right key" would say nothing.
    if len({keys[known[p]["host"]] for p in PROVIDERS}) != len(PROVIDERS):
        raise RuntimeError("two providers have the same key")
    prepare(env)
    for name in providers:
        key = keys[known[name]["host"]]
        try:
            wrong, requests = one_turn(env, name, known[name], key)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as e:
            wrong, requests = [f"{type(e).__name__}: {e}"], []
        print(f"ANDROMEDA_G_D1_PROVIDER provider={name} result={'fail' if wrong else 'ok'} "
              f"requests={len(requests)} key_sha256={key_prefix(key)}", flush=True)
        problems += [f"{name}: {p}" for p in wrong]
        if not wrong:
            passed.append(name)
    return problems, {"providers": ",".join(passed), "passed": str(len(passed))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("sut", "mock", "keys", "report"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--only", nargs="+", choices=PROVIDERS, default=None)
    args = parser.parse_args(argv)
    try:
        problems, fields = run(Live(args.sut, args.mock, None), keys_by_host(args.keys), args.only or PROVIDERS)
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        problems, fields = [f"the runner: {type(e).__name__}: {e}"], {}
    for problem in problems:
        print(f"g-d1: {problem}", file=sys.stderr)
    result = "ok"
    if problems:
        result = "fail"
        fields.update(problems=str(len(problems)), why="; ".join(problems)[:300].replace("\n", " ").replace("\r", " "))
    elif args.only:
        result = "skip"
        fields["reason"] = "only"
    with open(args.report, "a") as out:
        out.write(json.dumps({"gate": GATE, "result": result, "fields": fields}, sort_keys=True) + "\n")
    print(f"ANDROMEDA_TEST_G_D1_MOCK_{result.upper()} " + " ".join(f"{k}={v}" for k, v in fields.items()))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

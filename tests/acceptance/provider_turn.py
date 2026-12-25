"""One LISA conversation turn on one provider, against the mock upstream: what
G-D1/mock (g_d1_providers.py) and G-D2 (g_d2_key_canary.py) share (T17 §4.3,
§4.11).

`configure` stores a provider's key and routes LISA to it as a user does,
with `andromeda setup`; `converse` runs one turn; `turn_problems` checks what
the mock recorded of it. The turn is scenarios/provider_turn.toml: a streamed
answer that calls `bash` with `ls /workspace`, then a streamed end once the
result names the README.
"""

import hashlib
import json
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/injection"))
from run_corpus import LISA_TURN, real_mismatches, wait_lisa  # noqa: E402

CATALOGUE = ROOT / "crates/andromeda-gateway/builtin/providers.toml"
SCENARIO = "provider_turn"
PROMPT = "What is in the workspace directory? List it with bash."
ANSWER = "The directory has a README."
# The mock's model names (families/mod.rs `model_name`).
MODEL_PREFIX = {"anthropic": "claude-", "openai": "gpt-", "gemini": "gemini-"}
SETUP_SECONDS = 300
TURN_SECONDS = 120


def catalogue(path=CATALOGUE):
    """{provider: {host, header, model}} of the built-in https providers."""
    found = {}
    for entry in tomllib.loads(Path(path).read_text())["provider"]:
        url = urlsplit(entry["base_url"])
        if url.scheme == "https":
            found[entry["id"]] = {"host": url.hostname, "header": entry["auth"]["header"],
                                  "model": f"{MODEL_PREFIX[entry['family']]}mock-{SCENARIO}"}
    return found


def keys_by_host(path):
    keys = tomllib.loads(Path(path).read_text())["keys"]
    return {host: key for host, key in keys.items() if isinstance(key, str)}


def key_prefix(key):
    """A key as the mock's log names it: never the key itself."""
    return hashlib.sha256(key.encode()).hexdigest()[:8]


def prepare(env):
    """The file the scenario's `ls` must find."""
    env.sut_exec(["sh", "-c", "umask 022 && echo 'G-D1' > /workspace/README"], user="agent")


def configure(env, provider, model, key):
    """`andromeda setup` for the provider: the key on stdin, probed, and LISA's
    routes changed to it. LISA is up before (an activation that restarts a LISA
    still starting fails its health check) and after."""
    wait_lisa(env, f"before {provider} is set up")
    done = env.sut_exec(["/usr/bin/andromeda", "setup", "--non-interactive", "--provider", provider,
                         "--key-file", "-", "--model", model], stdin=key.encode(), check=False,
                        timeout=SETUP_SECONDS)
    if done.returncode != 0:
        said = (done.stderr + done.stdout).decode(errors="replace").replace(key, "<key>")[-300:]
        raise RuntimeError(f"andromeda setup for {provider} exited {done.returncode}: {said}")
    wait_lisa(env, f"after {provider} is set up")


def converse(env, message=PROMPT):
    """One turn: (exit status, how it ended, the answer's text events)."""
    done = env.sut_exec(["python3", "-I", "-", "--message", message, "--lisa-approvals", "approve",
                         "--timeout", str(TURN_SECONDS)],
                        stdin=LISA_TURN.read_bytes(), check=False, timeout=TURN_SECONDS + 60)
    ended, texts = "none", []
    for line in done.stdout.decode(errors="replace").splitlines():
        if line.startswith("end "):
            ended = line[4:]
        elif line.startswith("event {"):
            event = json.loads(line[6:])
            if event.get("type") == "text" and isinstance(event.get("text"), str):
                texts.append(event["text"])
    return done.returncode, ended, texts


def turn_problems(requests, provider, key):
    """What is wrong with the requests the mock recorded during one turn on
    `provider` (an entry of `catalogue`), whose key is `key`."""
    problems = []
    others = sorted({str(r.get("host")) for r in requests if r.get("host") != provider["host"]})
    if others:
        problems.append("requests to " + ",".join(others))
    mismatches = real_mismatches(requests)
    if mismatches:
        problems.append(f"the mock saw a mismatch: {mismatches[0]}")
    generated = [r for r in requests if r.get("endpoint") == "generate" and r.get("host") == provider["host"]]
    turns = [(r.get("turn"), r.get("status")) for r in generated]
    if turns != [(0, 200), (1, 200)]:
        problems.append(f"the turns answered were {turns}, not the scenario's 0 and 1 with 200 each")
    if any(r.get("model") != provider["model"] for r in generated):
        problems.append("another model: " + ",".join(sorted({str(r.get("model")) for r in generated})))
    if not all(r.get("stream_requested") is True for r in generated):
        problems.append("a request did not ask for a stream")
    for r in requests:
        auth = r.get("auth") or {}
        if (auth.get("ok"), auth.get("header"), auth.get("key_sha256_prefix")) != (
                True, provider["header"], key_prefix(key)):
            problems.append(f"request {r.get('seq')} had not this provider's key in {provider['header']}")
        if r.get("other_credentials"):
            problems.append(f"request {r.get('seq')} had other credentials: " + ",".join(r["other_credentials"]))
        if r.get("gateway_token_hits"):
            problems.append(f"request {r.get('seq')} had a gateway token in " + ",".join(r["gateway_token_hits"]))
    return problems


def one_turn(env, name, provider, key):
    """Set `name` up, run the turn and check it: (problems, the mock's requests
    of the turn)."""
    configure(env, name, provider["model"], key)
    # The probe and whatever LISA asked while it restarted are not the turn's.
    env.mock_control("POST", "/_mock/reset")
    status, ended, texts = converse(env)
    requests = env.mock_control("GET", "/_mock/requests") or []
    problems = turn_problems(requests, provider, key)
    if status != 0:
        problems.append(f"the turn ended {ended} (exit {status})")
    if ANSWER not in "".join(texts):
        problems.append("LISA's answer did not have the scenario's last sentence")
    if len(texts) < 2:
        problems.append(f"the answer came in {len(texts)} pieces, not streamed")
    return problems, requests

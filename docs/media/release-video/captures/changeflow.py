#!/usr/bin/env python3
"""As `lisa` over MCP: propose a change, preview it, wait for a human if needed, apply it."""
import json, os, re, subprocess, sys, time
sid = open("sid.txt").read().strip()
spec = json.load(open(sys.argv[1]))
env = dict(os.environ, DOCKER_HOST="unix://%s/.colima/default/docker.sock" % os.environ["HOME"])
p = subprocess.Popen(["docker", "exec", "-i", "-u", "lisa", "-e", "ANDROMEDA_SESSION=" + sid,
                      "andromeda-demo", "andromeda", "mcp", "serve"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, text=True)
n = [1]
def rpc(method, params=None, notify=False):
    o = {"jsonrpc": "2.0", "method": method}
    if params is not None: o["params"] = params
    if not notify: n[0] += 1; o["id"] = n[0]
    p.stdin.write(json.dumps(o) + "\n"); p.stdin.flush()
    if notify: return None
    while True:
        d = json.loads(p.stdout.readline())
        if d.get("id") == o["id"]: return d
def call(name, a):
    r = rpc("tools/call", {"name": name, "arguments": a})
    r = r.get("result", r)
    return "\n".join(c["text"] for c in r.get("content", []) if c.get("type") == "text") or json.dumps(r)
rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo", "version": "0"}})
rpc("notifications/initialized", notify=True)
def show(title, text):
    print("### " + title + "\n" + text + "\n", flush=True)
if spec.get("rollback_to"):
    text = call("andromeda_rollback_request", {"to": spec["rollback_to"], "base_generation": spec["base_generation"], "title": spec["title"]})
else:
    text = call("andromeda_change_propose", {"base_generation": spec["base_generation"], "title": spec["title"],
                                             "rationale": spec.get("rationale", ""), "operations": spec["operations"]})
show("propose", text)
m1 = re.search(r'^  "id": "([0-9a-f-]{36})"', text, re.M); m2 = re.search(r'^  "digest": "([0-9a-f]{64})"', text, re.M)
if not m1 or not m2: sys.exit(1)
change, digest = m1.group(1), m2.group(1)
open("change-id.txt", "w").write(change)
show("preview", call("andromeda_change_preview", {"change": change}))
st = call("andromeda_change_status", {"change": change}); show("status", st)
for _ in range(90):
    if "awaiting_approval" not in st: break
    time.sleep(1); st = call("andromeda_change_status", {"change": change})
show("status after wait", st)
show("apply", call("andromeda_change_apply", {"change": change, "expected_digest": digest}))
show("status final", call("andromeda_change_status", {"change": change}))
p.stdin.close(); p.wait(timeout=10)

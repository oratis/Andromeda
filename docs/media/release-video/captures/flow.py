#!/usr/bin/env python3
"""One MCP server process (as `lisa`): call a tool; on approval_required wait for the decision, then call again."""
import json, os, re, subprocess, sys, time
sid = open("sid.txt").read().strip()
tool = sys.argv[1]; args = json.loads(sys.argv[2])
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
    r = rpc("tools/call", {"name": name, "arguments": a})["result"]
    return "\n".join(c["text"] for c in r.get("content", []) if c.get("type") == "text"), r.get("isError", False)
rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo", "version": "0"}})
rpc("notifications/initialized", notify=True)
text, err = call(tool, args)
print("### first answer\n" + text, flush=True)
m = re.search(r"approval ([0-9a-f-]{36})", text) or re.search(r'"approval":\s*"([0-9a-f-]{36})"', text)
if m:
    open("approval-id.txt", "w").write(m.group(1))
    for _ in range(120):
        time.sleep(1)
        st, _ = call("andromeda_approval_status", {"approval": m.group(1)})
        if "pending" not in st: break
    print("### approval status\n" + st, flush=True)
    text, err = call(tool, args)
    print("### second answer\n" + text, flush=True)
p.stdin.close(); p.wait(timeout=10)

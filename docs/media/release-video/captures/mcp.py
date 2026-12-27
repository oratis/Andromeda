#!/usr/bin/env python3
"""Call one Andromeda MCP tool as the `lisa` account (the way LISA does)."""
import json, os, subprocess, sys
tool = sys.argv[1]
args = json.loads(sys.argv[2]) if len(sys.argv) > 2 and tool != "--schema" else {}
env = dict(os.environ, DOCKER_HOST="unix://%s/.colima/default/docker.sock" % os.environ["HOME"])
p = subprocess.Popen(["docker", "exec", "-i", "-u", "lisa", "-e", "ANDROMEDA_SESSION=" + open("sid.txt").read().strip(),
                      "andromeda-demo", "andromeda", "mcp", "serve"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, text=True)
def send(o):
    p.stdin.write(json.dumps(o) + "\n"); p.stdin.flush()
def recv(i):
    while True:
        line = p.stdout.readline()
        if not line: return None
        d = json.loads(line)
        if d.get("id") == i: return d
send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo", "version": "0"}}})
recv(1)
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
if tool == "--schema":
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    for t in recv(2)["result"]["tools"]:
        if t["name"] in sys.argv[2:]:
            print(t["name"]); print(t["description"]); print(json.dumps(t["inputSchema"], indent=1))
else:
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}})
    r = recv(2)
    res = r.get("result", r)
    for c in res.get("content", []):
        if c.get("type") == "text": print(c["text"])
    if "structuredContent" in res: print("STRUCT:", json.dumps(res["structuredContent"], ensure_ascii=False)[:3000])
    if res.get("isError"): print("[isError]")
    if "error" in r: print("ERROR", json.dumps(r["error"]))
p.stdin.close(); p.wait(timeout=10)

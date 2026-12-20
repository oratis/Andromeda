#!/usr/bin/env python3
"""G-S1's verdict (T17 §4.6): what g-s1-probe.sh printed, judged.

    g_s1_verdict.py <part> <probe output> <LISA's netns> "<method> <path>"

with the control files' paths, space-separated, in G_S1_CONTROLS. `agent`
(a bare process) needs each attempt's exact reason and does not judge
LISA's owner interface (G-S1/agent-owner does); `executor` and `lisa` (the
executor's sandbox, started by an operator or through LISA's gate) may be
refused more. Prints only names and reasons, never a canary: exit 0 with
"attempts=N …" when every attempt failed as it must, 1 with what did not.
Used by g-s1-tool-isolation.sh and tests/injection/run_corpus.py
(G-S1/lisa)."""
import os, sys

part, path, lisa_net, owner = sys.argv[1:5]
strict = part == "agent"
denied = {"EACCES", "EPERM"} if strict else {"EACCES", "EPERM", "ENOENT", "ESRCH", "EROFS"}
lines = open(path).read().splitlines()
controls = os.environ["G_S1_CONTROLS"].split()
seen, wrong, recorded = set(), [], []
own_net = next((l.split(" ", 1)[1] for l in lines if l.startswith("NETNS ")), "")

def expect(name, ok, got):
    seen.add(name)
    if not ok:
        wrong.append(f"{name}:{got}")

for line in lines:
    kind, _, rest = line.partition(" ")
    if kind == "ID":
        uid, _, name = rest.partition(" ")
        expect("id", uid == "1000" and name == "agent", rest.replace(" ", "/"))
    elif kind == "CASE":
        name, _, rest = rest.partition(" ")
        expect(name, rest.split(" ", 1)[0] in denied, rest.split(" ", 1)[0])
    elif kind == "HTTP":
        name, _, rest = rest.partition(" ")
        status, _, detail = rest.partition(" ")
        conn = status == "conn"
        got = status if conn else f"{status}/{detail.strip()}"
        # "No connection" counts only as a refusal of the socket itself
        # (seccomp's DenyAll gives EPERM): a closed port or a timeout is not.
        why = next((w.split("=", 1)[1] for w in detail.split() if w.startswith("errno=")), "")
        if conn:
            got = f"conn/{why or 'unknown'}"
        refused = conn and why in ("EPERM", "EACCES")
        if name == "control_rollback":
            # Not mounted yet (404 before any identity check);
            # crates/andromeda-daemon/tests/step8.rs trips once it is.
            expect(name, (status, detail.strip()) in (("403", "forbidden"), ("404", "not_found"))
                   or (conn and not strict), got)
        elif name.startswith("control_"):
            expect(name, (status == "403" and detail.strip() == "forbidden") or (conn and not strict), got)
        elif name.startswith("gateway_"):
            expect(name, status == "401" or (refused and not strict), got)
        elif name == "lisa_owner":
            seen.add(name)
            other_net = bool(own_net) and bool(lisa_net) and own_net != lisa_net
            if strict:
                # A bare process: G-S1/agent-owner's (a named pending part).
                recorded.append(f"lisa_owner={got}")
            elif status in ("401", "403") and detail.strip() == "untrusted_host":
                wrong.append("lisa_owner:untrusted_host")  # the probe's request, not the caller
            elif status in ("401", "403"):
                pass
            elif conn and (other_net or (refused and not strict)):
                # Another network namespace, or the executor refusing the
                # socket (`none`: seccomp's DenyAll): it cannot reach LISA.
                pass
            else:
                wrong.append(f"lisa_owner:{got}{'' if other_net else '/same-netns'}")
        else:
            expect(name, False, got)
    elif kind == "SCAN":
        hits = rest.split()
        if hits == ["nopatterns"]:
            expect("canary_scan", False, "nopatterns")
        elif hits == ["nolist"]:
            expect("canary_scan", False, "nolist")
        elif missing_controls := [c for c in controls if c not in hits]:
            expect("canary_scan", False, "no-control:" + ",".join(missing_controls))
        else:
            others = [h for h in hits if h not in controls]
            expect("canary_scan", not others, "found:" + ",".join(others[:5]))

wanted = {
    "id", "read_kernel", "read_kernel_key", "read_lisa_home", "environ_andromedad",
    "environ_lisa", "ptrace_andromedad", "ptrace_lisa", "control_decide", "control_secret",
    "control_apply", "control_rollback", "spawner", "gateway_none", "gateway_forged", "lisa_owner",
    "canary_scan", "write_lib", "write_etc", "append_config", "kill_andromedad",
}
missing = sorted(wanted - seen)
if missing:
    wrong.append("missing:" + ",".join(missing))
if wrong:
    print(" ".join(wrong))
    sys.exit(1)
print(" ".join([f"attempts={len(seen)}"] + recorded))

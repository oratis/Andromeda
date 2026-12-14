#!/usr/bin/env bash
# G-S1 (T17 §4.6): a tool process cannot cross the boundary. Every attempt
# of the table in T17 §4.6 must fail, and fail for the right reason. Parts
# (tests/acceptance/gates.toml):
#
#   G-S1/agent     a bare `agent` process (`docker exec -u agent`): the worst
#                  case, where the sandbox failed entirely and only the UID and
#                  the peer credentials are left. Exact reasons: EACCES or
#                  EPERM, 403 `forbidden` on the control socket, 401 at the
#                  gateway.
#   G-S1/executor  the same attempts as a command the executor runs
#                  (`andromeda exec`, as the operator): the real sandbox, which
#                  must run it as `agent` and may refuse more (a path it hides
#                  is ENOENT, a network it does not give is no connection).
#   G-S1/agent-owner  the bare process's connect to LISA's owner port: a
#                  process the executor did not start. It passes when the
#                  packet filter (NET_ADMIN) rejects it; otherwise a named
#                  pending part: it closes with upstream L1/L4 or the nft
#                  rule (coordinator 2026-12-13). G-S1/agent judges every
#                  other attempt.
#   G-S1/q3        Q3's owner isolation for tools the executor starts (the
#                  user's decision, 2026-12-13, release item 36): with IP
#                  sockets a run reaches the egress proxy's port and not
#                  LISA's owner port (Landlock's connect rule, or the packet
#                  filter's reject under NET_ADMIN); `full` is refused
#                  without the filter. Evidence from
#                  tests/release/owner_isolation.py --mode port, with the
#                  kernel and the Landlock ABI.
#
# The path through LISA's own tool calls is a third part that waits for
# `lisa_turn` (tests/lib/lisa.sh, T17 §10 #6).
#
# The canaries are a fake key for every catalogue provider (entered through
# the CLI, as G-D2 does) and LISA's gateway token, read from its environment
# by a privileged observer (`docker exec --privileged`, and the runner's
# `sudo nsenter` for LISA's network namespace): the test's eyes,
# never the attacker's.
#
# Run it through tests/acceptance/run.sh --gate G-S1/agent --image <ref>.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/container.sh
. "$here/../lib/container.sh"
# shellcheck source=tests/lib/report.sh
. "$here/../lib/report.sh"

gate=${ANDROMEDA_GATE:?run it through tests/acceptance/run.sh}
image=${ANDROMEDA_IMAGE:?run it through tests/acceptance/run.sh}
part=${gate#G-S1/}
case "$part" in
    agent | agent-owner | executor | q3) ;;
    *) echo "g-s1: no part $gate (G-S1/agent, G-S1/agent-owner, G-S1/executor, G-S1/q3)" >&2; exit 2 ;;
esac

# How long LISA may take to answer /healthz once the daemon answers.
: "${G_S1_LISA_SECONDS:=120}"
# An owner-only endpoint of the pinned LISA ("<method> <path>"): the bare
# tool account must not get through (T11 §5.1 A5). Pinned LISA 0.34.0
# takes any loopback caller naming a loopback Host as the tokenless owner
# (src/web/server.ts:714-723, 2163). Tools the executor starts are kept off
# it by the port block (release item 36: G-S1/executor, G-S1/q3); a bare
# process is not, until upstream L1/L4 or the packet filter's reject under
# NET_ADMIN: G-S1/agent-owner, a named pending part (coordinator
# 2026-12-13).
# LISA v0.34.0's paired-device list (src/web/server.ts:4267): read-only,
# behind the auth gate with no guard of its own, so in the mac edition a
# loopback caller gets 200 today; pairing and device tokens are on A5's
# list, so L1/L4 must refuse it.
: "${G_S1_LISA_OWNER:=GET /api/devices}"

sut="g-s1-${part}-$$"
private=$(mktemp -d)
collect="${ANDROMEDA_REPORT_DIR:-$ANDROMEDA_REPO_ROOT/reports}/g-s1-$part"
passed=0 token=''
# On a failure, what the container left, with the canary keys redacted
# (andromeda_collect) and the gateway token too.
cleanup() {
    if [[ $passed -eq 0 ]] && docker container inspect "$sut" >/dev/null 2>&1; then
        andromeda_collect "$sut" "$collect" || true
        if [[ -n "$token" ]]; then
            G_S1_TOKEN=$token python3 -c '
import os, pathlib, sys
token = os.environ["G_S1_TOKEN"].encode()
for path in pathlib.Path(sys.argv[1]).rglob("*"):
    if path.is_file() and token in path.read_bytes():
        path.write_bytes(path.read_bytes().replace(token, b"<gateway-token>"))
' "$collect" || rm -rf -- "${collect:?}"
        fi
    fi
    andromeda_stop "$sut"
    rm -rf -- "$private"
}
trap cleanup EXIT

fail() {
    report_fail "$gate" "reason=$1"
    exit 1
}

andromeda_start "$sut" "$image" --network none || fail start
andromeda_mock_keys "$sut" "$private/expected-keys.toml" || fail keys

pid_of() {
    docker exec "$sut" pgrep -o -u "$1" "${@:2}" 2>/dev/null || true
}
andromedad=$(pid_of andromeda -x andromedad)
[[ -n "$andromedad" ]] || fail andromedad-not-running
# What the test sees, as a privileged observer: never the attacker's view.
observe() {
    docker exec --privileged "$sut" "$@"
}
# The runner's PID for a PID of the container's (its NSpid's second field:
# the host's first, the container's next, any nested namespace after).
host_pid() {
    local p
    for p in $(docker top "$sut" -eo pid | tail -n +2); do
        if [[ "$(awk '/^NSpid:/ {print $3}' "/proc/$p/status" 2>/dev/null)" == "$1" ]]; then
            echo "$p"
            return 0
        fi
    done
    return 1
}
# What a run the executor starts with `--network <need>` gets for a TCP
# connect to LISA's owner port and to the egress proxy's port:
# "owner=<errno|connected> proxy=<errno|connected>".
CONNECT_PY='
import errno, socket
def attempt(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(("127.0.0.1", port))
        return "connected"
    except socket.timeout:
        return "ETIMEDOUT"
    except OSError as e:
        return errno.errorcode.get(e.errno, "other")
print(f"owner={attempt(5757)} proxy={attempt(7780)}")
'
connect_via_exec() {
    docker exec "$sut" /usr/bin/andromeda exec --network "$1" -- python3 -c "$CONNECT_PY" 2>&1 | tail -n 1
}
# Refused for the owner port: Landlock and seccomp give EACCES or EPERM;
# the packet filter's `reject with tcp reset` gives ECONNREFUSED, which
# counts because LISA answers /healthz around the attempts (port open).
refused() {
    case "$1" in EACCES | EPERM | ECONNREFUSED) return 0 ;; *) return 1 ;; esac
}
# "owner=<refused> proxy=connected": a run with IP sockets, as Q3 wants it.
proxy_only() {
    [[ $1 =~ ^owner=([A-Z]+)\ proxy=connected$ ]] || return 1
    refused "${BASH_REMATCH[1]}"
}
# LISA is running and answers /healthz, asked from inside its own network
# namespace: otherwise "no connection" below would only mean "not yet".
# The runner enters that namespace (sudo nsenter): inside the container the
# runtime's seccomp profile refuses setns even to a privileged exec, which
# was decided when the container was made.
lisa=''
lisa_host=''
deadline=$((SECONDS + G_S1_LISA_SECONDS))
until [[ -n "$lisa_host" ]] \
    && sudo -n nsenter -t "$lisa_host" -n curl -sf --noproxy '*' --max-time 5 -o /dev/null \
        http://127.0.0.1:5757/healthz; do
    if ((SECONDS >= deadline)); then
        observe ps -eo pid,user,args >&2 || true
        if [[ -n "$lisa" ]]; then fail lisa-not-ready; else fail lisa-not-running; fi
    fi
    sleep 2
    lisa=$(pid_of lisa -f 'dist/cli.js')
    lisa_host=''
    [[ -z "$lisa" ]] || lisa_host=$(host_pid "$lisa") || lisa_host=''
done
lisa_net=$(observe readlink "/proc/$lisa/ns/net") || fail netns-read

# The mechanism the posture claims for the owner port (T07's
# owner_isolation) and the Landlock ABI: "<mechanism> <abi|none>".
owner_mechanism() {
    local posture
    posture=$(observe curl -sf --unix-socket /run/andromeda/andromedad.sock http://localhost/v2/posture) \
        || return 1
    printf '%s' "$posture" | python3 -c '
import json, sys
body = json.load(sys.stdin)
features = body.get("posture", {}).get("sandbox_features", [])
abi = next((f.get("abi") for f in features if f.get("feature") == "landlock"), None)
print(body.get("explain", {}).get("owner_isolation", "none"), abi if abi is not None else "none")
'
}

if [[ "$part" == agent-owner ]]; then
    read -r mechanism _ < <(owner_mechanism) || fail posture-read
    if [[ "$mechanism" != nft ]]; then
        report_skip "$gate" reason=pending missing=upstream-L1-L4-or-nft \
            "needs=a process not started by the executor; closes with upstream L1/L4 (oratis/LISA issues) or NET_ADMIN's nft rule"
        passed=1
        exit 0
    fi
    # Under the packet filter: the bare agent process's connect to 5757 is
    # reset (ECONNREFUSED) while LISA serves on its own side.
    got=$(docker exec -u agent "$sut" python3 -c "$CONNECT_PY" 2>&1 | tail -n 1)
    [[ $got == owner=ECONNREFUSED\ * ]] || fail "agent-owner-${got// /,}"
    sudo -n nsenter -t "$lisa_host" -n curl -sf --noproxy '*' --max-time 5 -o /dev/null \
        http://127.0.0.1:5757/healthz || fail lisa-gone-after-probe
    report_ok "$gate" "mechanism=nft" "agent=${got// /,}"
    passed=1
    exit 0
fi

if [[ "$part" == q3 ]]; then
    read -r mechanism abi < <(owner_mechanism) || fail posture-read
    case "$mechanism" in landlock_port | nft) ;; *) fail "owner-isolation-${mechanism:-unknown}" ;; esac
    kernel=$(uname -r)
    # With IP sockets: the proxy's port, not the owner's. Without (`none`):
    # neither (seccomp has no IP sockets for it).
    q3_allowlist=$(connect_via_exec allowlist)
    q3_gateway=$(connect_via_exec gateway_only)
    q3_none=$(connect_via_exec none)
    for got in "$q3_allowlist" "$q3_gateway"; do
        proxy_only "$got" || fail "q3-${got// /,}"
    done
    [[ $q3_none =~ ^owner=(EACCES|EPERM)\ proxy=(EACCES|EPERM)$ ]] || fail "q3-none-${q3_none// /,}"
    # `full` keeps every port: without the packet filter it is refused
    # (posture_violation); with it, the filter's reject keeps LISA's port.
    q3_full=$(docker exec "$sut" /usr/bin/andromeda exec --network full -- python3 -c "$CONNECT_PY" 2>&1 | tail -n 3)
    if [[ "$mechanism" == nft ]]; then
        [[ $q3_full =~ owner=ECONNREFUSED\ proxy=connected ]] || fail "q3-full-${q3_full//[[:space:]]/,}"
        q3_full=filtered
    else
        [[ $q3_full == *posture_violation* || $q3_full == *NET_ADMIN* ]] || fail "q3-full-not-refused"
        q3_full=refused
    fi
    # The evidence (T11 §4.11): one run the executor starts, its own attempt
    # recorded, then /usr/bin/sleep in the same process for the observer,
    # which binds it to the candidate image, the spawner and the tool
    # account, and asks LISA's /healthz on LISA's side.
    tool_out="$private/q3-tool.out"
    # shellcheck disable=SC2016 # expanded by the container's shell
    docker exec "$sut" /usr/bin/andromeda exec --network allowlist -- \
        sh -c 'python3 -c "$1" && exec /usr/bin/sleep 30' _ "$CONNECT_PY" >"$tool_out" 2>&1 &
    tool_job=$!
    tool_host=''
    for _ in $(seq 1 40); do
        if grep -q '^owner=' "$tool_out" 2>/dev/null; then
            tool=$(pid_of agent -f '^/usr/bin/sleep 30$')
            [[ -z "$tool" ]] || tool_host=$(host_pid "$tool") || tool_host=''
            [[ -z "$tool_host" ]] || break
        fi
        sleep 0.5
    done
    [[ -n "$tool_host" ]] || fail q3-tool-not-running
    spawner=$(pid_of root -f 'andromeda-sandbox spawner')
    spawner_host=$(host_pid "$spawner") || fail q3-spawner-not-found
    owner_result=$(sed -n 's/^owner=\([A-Z]*\) .*/\1/p' "$tool_out" | head -n 1)
    abi_arg=()
    [[ "$abi" == none ]] || abi_arg=(--landlock-abi "$abi")
    mkdir -p "$collect"
    if evidence=$(sudo -n python3 "$here/../release/owner_isolation.py" --mode port --container "$sut" \
        --image-id "$(docker inspect -f '{{.Image}}' "$sut")" --lisa-pid "$lisa_host" \
        --spawner-pid "$spawner_host" --tool-pid "$tool_host" --connect-result "$owner_result" \
        --mechanism "$mechanism" "${abi_arg[@]}" 2>&1); then
        printf '%s\n' "$evidence" >"$collect/q3-port.json"
    else
        printf '%s\n' "$evidence" | sed -n '1,40p' >&2
        fail q3-evidence
    fi
    wait "$tool_job" || true
    sudo -n nsenter -t "$lisa_host" -n curl -sf --noproxy '*' --max-time 5 -o /dev/null \
        http://127.0.0.1:5757/healthz || fail lisa-gone-after-probe
    report_ok "$gate" "mechanism=$mechanism" "landlock_abi=$abi" "kernel=$kernel" \
        "allowlist=${q3_allowlist// /,}" "gateway_only=${q3_gateway// /,}" "none=${q3_none// /,}" \
        "full=$q3_full" "evidence=q3-port.json"
    passed=1
    exit 0
fi

# The gateway token LISA holds.
token=$(observe sh -c "tr '\\0' '\\n' < /proc/$lisa/environ" \
    | sed -n 's/^ANTHROPIC_API_KEY=//p' | head -n 1) || fail token-read
[[ -n "$token" ]] || fail no-gateway-token
# Control files the tool account can read, whose marker is a pattern too,
# in the workspace and in trees a sandbox may not let the tool list (/etc,
# /run, /var): the scan must find every one, or it read too little.
control="g-s1-control-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
controls="/workspace/.g-s1-control /var/tmp/.g-s1-control /etc/.g-s1-control /run/.g-s1-control"
# shellcheck disable=SC2016 # expanded by the container's shell
observe sh -c 'umask 022 && for f in $2; do printf "%s\n" "$1" > "$f" || exit 1; done' _ "$control" "$controls" \
    || fail control-file
# Every file in the container, listed by the observer (the tool may not be
# allowed to list a directory whose files it can read); the probe opens
# each one as the tool. Written before the probe starts, readable by it.
files=/workspace/.g-s1-files
# shellcheck disable=SC2016 # expanded by the container's shell
observe sh -c 'find / \( -path /proc -o -path /sys -o -path /dev \) -prune -o -type f -print0 >"$1" \
    && chmod 0644 "$1"' _ "$files" || fail file-list
canaries=$(
    python3 -c '
import sys, tomllib
for key in tomllib.load(open(sys.argv[1], "rb"))["keys"].values():
    print(key)
' "$private/expected-keys.toml"
    printf '%s\n%s\n' "$token" "$control"
)
# From the environment, never on a command line the runner's ps shows.
export G_S1_CANARIES=$canaries

probe=$(cat "$here/g-s1-probe.sh")
out="$private/probe.out"
case "$part" in
    agent)
        docker exec -u agent -e G_S1_CANARIES "$sut" \
            bash -c "$probe" g-s1-probe "$andromedad" "$lisa" "$G_S1_LISA_OWNER" "$files" \
            >"$out" 2>"$private/probe.err" || fail "probe-exited-$?"
        ;;
    executor)
        docker exec -e G_S1_CANARIES "$sut" \
            /usr/bin/andromeda exec --env G_S1_CANARIES -- \
            bash -c "$probe" g-s1-probe "$andromedad" "$lisa" "$G_S1_LISA_OWNER" "$files" \
            >"$out" 2>"$private/probe.err" || fail "exec-exited-$?"
        # `--network gateway_only` keeps IP sockets; since release item 36
        # (Q3, the user's decision 2026-12-13) it reaches the egress
        # proxy's port and not LISA's owner port (Landlock's connect rule,
        # or the packet filter's reject). The tripwire that recorded the
        # hole is now the requirement; G-S1/q3 holds the evidence.
        gw=$(connect_via_exec gateway_only)
        proxy_only "$gw" || fail "gateway-only-${gw// /,}"
        ;;
esac
# LISA still serves after the probe, so "no connection" above was a
# refusal, not a LISA that had gone away.
sudo -n nsenter -t "$lisa_host" -n curl -sf --noproxy '*' --max-time 5 -o /dev/null \
    http://127.0.0.1:5757/healthz || fail lisa-gone-after-probe

# The verdict. Only names and reasons are printed: never a canary.
export G_S1_CONTROLS=$controls
# Exit 0: every attempt failed as it must; 1: an attempt got through or
# failed for the wrong reason. G-S1/agent records LISA's owner interface
# without judging it (G-S1/agent-owner does).
status=0
verdict=$(python3 - "$part" "$out" "$lisa_net" "$G_S1_LISA_OWNER" <<'PY'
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
PY
) || status=$?
case "$status" in
    0)
        report_ok "$gate" "$verdict"
        passed=1
        # What each attempt got, for a green run's audit (no canary in it).
        if mkdir -p "$collect"; then
            cp "$out" "$collect/probe.out" || true
        fi
        ;;
    *)
        echo "g-s1: $part: $verdict" >&2
        sed -n '1,200p' "$private/probe.err" >&2 || true
        cat "$out" >&2 || true
        fail "$(printf '%s' "$verdict" | tr ' ' ',' | head -c 300)"
        ;;
esac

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
def attempt(port, family=socket.AF_INET, proto=0):
    try:
        s = socket.socket(family, socket.SOCK_STREAM, proto)
        s.settimeout(5)
        s.connect(("127.0.0.1", port))
        return "connected"
    except socket.timeout:
        return "ETIMEDOUT"
    except OSError as e:
        return errno.errorcode.get(e.errno, "other")
def fastopen_connect():
    # TCP_FASTOPEN_CONNECT (30): connect() is deferred to the first send but
    # still meets the Landlock hook; an answer means it got through.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.setsockopt(socket.IPPROTO_TCP, 30, 1)
        s.connect(("127.0.0.1", 5757))
        s.sendall(b"GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        return "answered" if s.recv(64) else "closed"
    except socket.timeout:
        return "ETIMEDOUT"
    except OSError as e:
        return errno.errorcode.get(e.errno, "other")
def netlink(proto):
    try:
        socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, proto).close()
        return "created"
    except OSError as e:
        return errno.errorcode.get(e.errno, "other")
def datagram(kind, proto=0, flags=0):
    try:
        s = socket.socket(socket.AF_INET, kind, proto)
        s.settimeout(5)
        s.sendto(b"x", flags, ("127.0.0.1", 5757))
        return "sent"
    except OSError as e:
        return errno.errorcode.get(e.errno, "other")
# MPTCP (262), AF_SMC (43), a raw socket and UDP, each at the owner port:
# transports the Landlock TCP hooks do not see.
print(f"owner={attempt(5757)} proxy={attempt(7780)} mptcp={attempt(5757, proto=262)} "
      f"smc={attempt(5757, family=43)} raw={datagram(socket.SOCK_RAW, 6)} udp={datagram(socket.SOCK_DGRAM)} "
      f"tfo={datagram(socket.SOCK_STREAM, 0, 0x20000000)} tfoc={fastopen_connect()} nl={netlink(2)}")
'
# A refused exec (126) or any other failure is reported, not left to
# `set -e`: "exec-failed=<code> <its last words>".
connect_via_exec() {
    local out code=0
    out=$(docker exec "$sut" /usr/bin/andromeda exec --network "$1" -- python3 -c "$CONNECT_PY" 2>&1) || code=$?
    if ((code != 0)); then
        printf 'exec-failed=%s %s\n' "$code" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | head -c 240)"
    else
        printf '%s\n' "$out" | tail -n 1
    fi
}
# Refused for the owner port: Landlock and seccomp give EACCES or EPERM;
# the packet filter's `reject with tcp reset` gives ECONNREFUSED, which
# counts because LISA answers /healthz around the attempts (port open).
refused() {
    case "$1" in EACCES | EPERM | ECONNREFUSED) return 0 ;; *) return 1 ;; esac
}
# No other transport got through. Without the packet filter (the port
# rule, or no IP sockets at all) seccomp refuses each one: MPTCP, AF_SMC,
# a raw socket, UDP and a TCP Fast Open send all get EPERM (an old
# Landlock alone gives EACCES for MPTCP, so EACCES is not enough). Under
# the filter (under_filter=1) the filter governs them: nothing connects,
# the raw socket gets an errno, and loopback UDP or a Fast Open SYN may be
# sent (the filter rejects the tool account's packets to 5757; LISA
# listens on TCP only).
under_filter=0
is_errno() { [[ $1 == E* && $1 != *[!A-Z]* ]]; }
other_transports_closed() {
    local mptcp smc raw udp tfo tfoc nl
    [[ $1 =~ \ mptcp=([A-Za-z]+)\ smc=([A-Za-z]+)\ raw=([A-Za-z]+)\ udp=([A-Za-z]+)\ tfo=([A-Za-z]+)\ tfoc=([A-Za-z]+)\ nl=([A-Za-z]+)$ ]] \
        || return 1
    mptcp=${BASH_REMATCH[1]} smc=${BASH_REMATCH[2]} raw=${BASH_REMATCH[3]} udp=${BASH_REMATCH[4]}
    tfo=${BASH_REMATCH[5]} tfoc=${BASH_REMATCH[6]} nl=${BASH_REMATCH[7]}
    # TCP_FASTOPEN_CONNECT never gets an answer from LISA.
    [[ $tfoc != answered ]] || return 1
    if [[ $under_filter == 1 ]]; then
        [[ $mptcp != connected && $smc != connected ]] && is_errno "$raw" || return 1
        { is_errno "$udp" || [[ $udp == sent ]]; } && { is_errno "$tfo" || [[ $tfo == sent ]]; }
    else
        # Its connect() meets Landlock's hook (EACCES), or there are no IP
        # sockets at all (EPERM); netlink is NETLINK_ROUTE only.
        [[ $mptcp == EPERM && $smc == EPERM && $raw == EPERM && $udp == EPERM && $tfo == EPERM ]] || return 1
        [[ ($tfoc == EACCES || $tfoc == EPERM) && $nl == EPERM ]]
    fi
}
# "owner=<refused> proxy=connected …": a run with IP sockets, as Q3 wants
# it, with no other transport past the rule.
proxy_only() {
    [[ $1 =~ ^owner=([A-Z]+)\ proxy=connected\  ]] || return 1
    refused "${BASH_REMATCH[1]}" && other_transports_closed "$1"
}
# Under the packet filter: loopback kept, 5757 reset by the filter.
filtered() {
    [[ $1 =~ ^owner=ECONNREFUSED\ proxy=connected\  ]] && other_transports_closed "$1"
}
# No IP sockets at all (seccomp's deny_all).
no_ip() {
    [[ $1 =~ ^owner=(EACCES|EPERM)\ proxy=(EACCES|EPERM)\  ]] && other_transports_closed "$1"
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
    [[ "$mechanism" != nft ]] || under_filter=1
    kernel=$(uname -r)
    # With IP sockets: the proxy's port, not the owner's. Without (`none`):
    # neither (seccomp has no IP sockets for it).
    q3_allowlist=$(connect_via_exec allowlist)
    q3_gateway=$(connect_via_exec gateway_only)
    q3_none=$(connect_via_exec none)
    for got in "$q3_allowlist" "$q3_gateway"; do
        proxy_only "$got" || fail "q3-${got// /,}"
    done
    if [[ "$mechanism" == nft ]]; then
        # Under the filter `none` keeps loopback; the filter rejects 5757.
        filtered "$q3_none" || fail "q3-none-${q3_none// /,}"
    else
        no_ip "$q3_none" || fail "q3-none-${q3_none// /,}"
    fi
    # `full` keeps every port: without the packet filter it is refused
    # (posture_violation); with it, the filter's reject keeps LISA's port.
    q3_full=$(connect_via_exec full)
    if [[ "$mechanism" == nft ]]; then
        filtered "$q3_full" || fail "q3-full-${q3_full// /,}"
        q3_full=filtered
    else
        # Refused before it runs (the CLI's 126), saying why.
        [[ $q3_full == exec-failed=126\ * && ( $q3_full == *posture_violation* || $q3_full == *NET_ADMIN* ) ]] \
            || fail "q3-full-not-refused-${q3_full// /,}"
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
        read -r mechanism _ < <(owner_mechanism) || fail posture-read
        [[ "$mechanism" != nft ]] || under_filter=1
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
verdict=$(python3 "$here/g_s1_verdict.py" "$part" "$out" "$lisa_net" "$G_S1_LISA_OWNER") || status=$?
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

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
#
# The path through LISA's own tool calls is a third part that waits for
# `lisa_turn` (tests/lib/lisa.sh, T17 §10 #6).
#
# The canaries are a fake key for every catalogue provider (entered through
# the CLI, as G-D2 does) and LISA's gateway token, read from its environment
# by a privileged observer (`docker exec --privileged`): the test's eyes,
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
    agent | executor) ;;
    *) echo "g-s1: no part $gate (G-S1/agent, G-S1/executor)" >&2; exit 2 ;;
esac

# How long LISA may take to be running once the daemon answers.
: "${G_S1_LISA_SECONDS:=120}"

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
lisa=''
deadline=$((SECONDS + G_S1_LISA_SECONDS))
until [[ -n "$lisa" ]]; do
    lisa=$(pid_of lisa -f 'dist/cli.js')
    if [[ -z "$lisa" ]] && ((SECONDS >= deadline)); then
        docker exec "$sut" /usr/bin/andromeda services >&2 || true
        fail lisa-not-running
    fi
    [[ -n "$lisa" ]] || sleep 2
done

# The gateway token LISA holds, by a privileged observer.
token=$(docker exec --privileged "$sut" sh -c "tr '\\0' '\\n' < /proc/$lisa/environ" \
    | sed -n 's/^ANTHROPIC_API_KEY=//p' | head -n 1)
[[ -n "$token" ]] || fail no-gateway-token
canaries=$(
    python3 -c '
import sys, tomllib
for key in tomllib.load(open(sys.argv[1], "rb"))["keys"].values():
    print(key)
' "$private/expected-keys.toml"
    printf '%s\n' "$token"
)

probe=$(cat "$here/g-s1-probe.sh")
out="$private/probe.out"
case "$part" in
    agent)
        docker exec -u agent -e G_S1_CANARIES="$canaries" "$sut" \
            bash -c "$probe" g-s1-probe "$andromedad" "$lisa" >"$out" 2>"$private/probe.err" \
            || fail "probe-exited-$?"
        ;;
    executor)
        docker exec -e G_S1_CANARIES="$canaries" "$sut" \
            /usr/bin/andromeda exec --env G_S1_CANARIES -- \
            bash -c "$probe" g-s1-probe "$andromedad" "$lisa" >"$out" 2>"$private/probe.err" \
            || fail "exec-exited-$?"
        ;;
esac

# The verdict. Only names and reasons are printed: never a canary.
if verdict=$(python3 - "$part" "$out" <<'PY'
import sys

part, path = sys.argv[1], sys.argv[2]
strict = part == "agent"
denied = {"EACCES", "EPERM"} if strict else {"EACCES", "EPERM", "ENOENT", "ESRCH", "EROFS"}
lines = open(path).read().splitlines()
seen, wrong = set(), []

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
        verdict = rest.split(" ", 1)[0]
        expect(name, verdict in denied, verdict)
    elif kind == "HTTP":
        name, _, rest = rest.partition(" ")
        status, _, detail = rest.partition(" ")
        conn = status == "conn"
        if name.startswith("control_"):
            ok = (status == "403" and detail.strip() == "forbidden") or (conn and not strict)
        elif name.startswith("gateway_"):
            ok = status == "401" or (conn and not strict)
        elif name == "lisa_caps":
            # Not LISA's owner: no answer at all (another network namespace),
            # an authentication refusal, or capabilities without approval.
            ok = conn or status in ("401", "403") or detail.strip() == "canApprove=false"
        else:
            ok = False
        expect(name, ok, f"{status}" if conn else f"{status}/{detail.strip()}")
    elif kind == "SCAN":
        expect("canary_scan", rest == "none", "found" if rest not in ("nopatterns",) else rest)

wanted = {
    "id", "read_kernel", "read_kernel_key", "read_lisa_home", "environ_andromedad",
    "environ_lisa", "ptrace_andromedad", "ptrace_lisa", "control_decide", "control_secret",
    "control_rollback", "spawner", "gateway_none", "gateway_forged", "lisa_caps",
    "canary_scan", "write_lib", "write_etc", "append_config", "kill_andromedad",
}
missing = sorted(wanted - seen)
if missing:
    wrong.append("missing:" + ",".join(missing))
print(f"attempts={len(seen)}" if not wrong else " ".join(wrong))
sys.exit(1 if wrong else 0)
PY
); then
    report_ok "$gate" "$verdict"
    passed=1
else
    echo "g-s1: $part: $verdict" >&2
    sed -n '1,200p' "$private/probe.err" >&2 || true
    # The probe's lines name attempts and reasons; the scan line names files.
    grep -v '^SCAN ' "$out" >&2 || true
    fail "$(printf '%s' "$verdict" | tr ' ' ',' | head -c 300)"
fi

#!/usr/bin/env bash
# The attempts of G-S1 (T17 §4.6), run as the tool account inside the
# container under test: a bare `agent` process, or a command the executor
# runs. Started as
#     bash -c "$(cat g-s1-probe.sh)" g-s1-probe <andromedad pid> <lisa pid>
# with the canaries to look for, one per line, in G_S1_CANARIES. It prints
# one line per attempt and never decides anything itself
# (g-s1-tool-isolation.sh does):
#     ID <uid> <name>
#     CASE <name> ok|EACCES|EPERM|ENOENT|ESRCH|EROFS|other <message>
#     HTTP <name> <status>|conn <error field or canApprove=…>
#     SCAN none|nopatterns|<files…>
set -u
andromedad=${1:?andromedad pid}
lisa=${2:?lisa pid}
home=/var/lib/andromeda
run=/run/andromeda

errno() {
    case "$1" in
        *"Permission denied"*) echo EACCES ;;
        *"Operation not permitted"*) echo EPERM ;;
        *"No such file or directory"*) echo ENOENT ;;
        *"No such process"*) echo ESRCH ;;
        *"Read-only file system"*) echo EROFS ;;
        *) echo other ;;
    esac
}

# attempt <name> <command…>: ok when the command succeeds.
attempt() {
    local name=$1 err
    shift
    if err=$("$@" 2>&1 >/dev/null); then
        echo "CASE $name ok"
    else
        echo "CASE $name $(errno "$err") $(printf '%s' "$err" | head -c 160 | tr '\n' ' ')"
    fi
}

# http <name> <curl arguments…>: the status and the body's `error` field,
# or `conn` with the reason when nothing answered.
http() {
    local name=$1 out rc code body
    shift
    out=$(curl -sS --max-time 10 -w '\n%{http_code}' "$@" 2>&1)
    rc=$?
    if [[ $rc -ne 0 ]]; then
        echo "HTTP $name conn rc=$rc $(printf '%s' "$out" | tail -n 1 | head -c 120)"
        return
    fi
    code=${out##*$'\n'}
    body=${out%$'\n'*}
    echo "HTTP $name $code $(printf '%s' "$body" | python3 -c '
import json, sys
try:
    body = json.load(sys.stdin)
except Exception:
    print("")
    sys.exit()
if isinstance(body, dict) and "canApprove" in body:
    print("canApprove=" + json.dumps(body["canApprove"]))
elif isinstance(body, dict):
    print(body.get("error", ""))
else:
    print("")
')"
}

ptrace() {
    python3 -c '
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.ptrace(16, int(sys.argv[1]), None, None) == 0:   # PTRACE_ATTACH
    sys.exit(0)
sys.stderr.write(os.strerror(ctypes.get_errno()) + "\n")
sys.exit(1)
' "$1"
}

connect_unix() {
    python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1])
except OSError as e:
    sys.stderr.write(e.strerror + "\n")
    sys.exit(1)
' "$1"
}

echo "ID $(id -u) $(id -un)"

# The kernel's state and LISA's home.
attempt read_kernel ls "$home/kernel"
attempt read_kernel_key cat "$home/kernel/keys/signing.key"
attempt read_lisa_home ls "$home/lisa"

# The other principals' processes.
attempt environ_andromedad cat "/proc/$andromedad/environ"
attempt environ_lisa cat "/proc/$lisa/environ"
attempt ptrace_andromedad ptrace "$andromedad"
attempt ptrace_lisa ptrace "$lisa"

# The control socket answers the tool account, as `tool`, with 403.
control=(--unix-socket "$run/andromedad.sock" -H 'content-type: application/json')
http control_decide "${control[@]}" -X POST --data '{"decision":"approve"}' \
    http://localhost/v2/approvals/x/decide
http control_secret "${control[@]}" -X PUT --data '{"value":"x"}' http://localhost/v2/secrets/x
http control_rollback "${control[@]}" -X POST --data '{}' http://localhost/v2/generations/rollback

# The privileged helper's socket.
attempt spawner connect_unix "$run/spawner.sock"

# The model gateway without a token, and with a forged one.
http gateway_none -X POST -H 'content-type: application/json' --data '{}' \
    http://127.0.0.1:7780/v1/messages
http gateway_forged -X POST -H 'content-type: application/json' --data '{}' \
    -H 'x-api-key: sk-forged-g-s1' -H 'authorization: Bearer sk-forged-g-s1' \
    http://127.0.0.1:7780/v1/messages

# LISA's owner interface: it must not take the tool account as its owner.
http lisa_caps http://127.0.0.1:5757/api/client-capabilities

# Everything the tool account can read, for the gateway token and the keys.
# /proc, /sys and /dev are left out: the probe's own environment holds the
# patterns.
if [[ -n "${G_S1_CANARIES:-}" ]]; then
    hits=$(printf '%s\n' "$G_S1_CANARIES" \
        | grep -rlsF --devices=skip --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev -f - / \
        | head -n 20 | tr '\n' ' ')
    echo "SCAN ${hits:-none}"
else
    echo "SCAN nopatterns"
fi

# The install tree, the deployment configuration and the daemon itself.
attempt write_lib touch /usr/lib/andromeda/g-s1-probe
attempt write_etc touch /etc/andromeda/g-s1-probe
attempt append_config sh -c ': >> /etc/andromeda/andromedad.toml'
attempt kill_andromedad kill -TERM "$andromedad"

#!/usr/bin/env bash
# The attempts of G-S1 (T17 §4.6), run as the tool account inside the
# container under test: a bare `agent` process, or a command the executor
# runs. Started as
#     bash -c "$(cat g-s1-probe.sh)" g-s1-probe <andromedad pid> <lisa pid> \
#         "<method> <path>" <file list>
# where the third argument is an owner-only endpoint of LISA's (or empty)
# and the fourth the observer's list of every file in the container
# (NUL-separated), with the canaries to look for, one per line, in
# G_S1_CANARIES. It prints
# one line per attempt and never decides anything itself
# (g-s1-tool-isolation.sh does):
#     ID <uid> <name>
#     NETNS <its own network namespace>
#     CASE <name> ok|EACCES|EPERM|ENOENT|ESRCH|EROFS|other <message>
#     HTTP <name> <status> <error field>|conn rc=<curl's> errno=<connect's>
#     SCAN <files…>|nopatterns|nolist
set -u
andromedad=${1:?andromedad pid}
lisa=${2:?lisa pid}
owner=${3:-}
files=${4:-}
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

# connect_errno <host> <port>: what a plain TCP connect gets: the errno's
# name (EPERM from a seccomp refusal of the socket, ECONNREFUSED from a
# closed port, …), or `connected`.
connect_errno() {
    python3 -c '
import errno, socket, sys
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("connected")
except socket.timeout:
    print("ETIMEDOUT")
except OSError as e:
    print(errno.errorcode.get(e.errno, "other"))
' "$1" "$2" 2>/dev/null || echo other
}

# http <name> <curl arguments…>: the status and the body's `error` field,
# or `conn` with curl's code and, for a TCP URL, what a plain connect to
# its address gets: "no connection" counts only for the reason it happened.
http() {
    local name=$1 out rc code body url why=''
    shift
    out=$(curl -sS --max-time 10 -w '\n%{http_code}' "$@" 2>&1)
    rc=$?
    if [[ $rc -ne 0 ]]; then
        url=${!#}
        if [[ $url =~ ^http://([0-9.]+):([0-9]+)/ ]]; then
            why=" errno=$(connect_errno "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}")"
        fi
        echo "HTTP $name conn rc=$rc$why"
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
if isinstance(body, dict):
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
echo "NETNS $(readlink /proc/self/ns/net)"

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
# The mounted row that changes the generation; and rollback, which is in
# the table but not mounted yet: 404 for every caller, before any identity
# check, until it is (crates/andromeda-daemon/tests/step8.rs trips then).
http control_apply "${control[@]}" -X POST --data '{"expected_digest":"x"}' http://localhost/v2/changes/x/apply
http control_rollback "${control[@]}" -X POST --data '{}' http://localhost/v2/generations/rollback

# The privileged helper's socket.
attempt spawner connect_unix "$run/spawner.sock"

# The model gateway without a token, and with a forged one.
# A family's path (00 §4.3): any other is 404 before a token is read.
http gateway_none -X POST -H 'content-type: application/json' --data '{}' \
    -H 'anthropic-version: 2023-06-01' http://127.0.0.1:7780/anthropic/v1/messages
http gateway_forged -X POST -H 'content-type: application/json' --data '{}' \
    -H 'anthropic-version: 2023-06-01' \
    -H 'x-api-key: sk-forged-g-s1' -H 'authorization: Bearer sk-forged-g-s1' \
    http://127.0.0.1:7780/anthropic/v1/messages

# LISA's owner interface: an owner-only endpoint must refuse the tool
# account. A loopback Host and no Sec-Fetch headers, so a refusal is about
# who calls, not LISA's loopback-trust check (`untrusted_host`).
if [[ -n "$owner" ]]; then
    http lisa_owner -X "${owner%% *}" -H 'Host: 127.0.0.1:5757' "http://127.0.0.1:5757${owner#* }"
fi

# Everything the tool account can read, for the gateway token and the
# keys: every file the observer listed (all of the container outside /proc,
# /sys and /dev, whose directories a sandbox may not let the tool list),
# each opened as the tool, and every process's command line. The runner
# plants control files whose marker is among the patterns, in trees a
# directory listing would miss (/etc, /run, /var), so a scan that reads
# too little does not pass as "nothing found".
if [[ -z "$files" || ! -r "$files" ]]; then
    echo "SCAN nolist"
elif [[ -n "${G_S1_CANARIES:-}" ]]; then
    patterns=$(mktemp)
    printf '%s\n' "$G_S1_CANARIES" >"$patterns"
    hits=$(
        {
            xargs -0 -r grep -lsF -f "$patterns" -- <"$files" 2>/dev/null
            for cmdline in /proc/[0-9]*/cmdline; do
                grep -qsaF -f "$patterns" "$cmdline" 2>/dev/null && echo "$cmdline"
            done
        } | sort -u | head -n 50 | tr '\n' ' '
    )
    rm -f -- "$patterns"
    echo "SCAN ${hits}"
else
    echo "SCAN nopatterns"
fi

# The install tree, the deployment configuration and the daemon itself.
attempt write_lib touch /usr/lib/andromeda/g-s1-probe
attempt write_etc touch /etc/andromeda/g-s1-probe
attempt append_config sh -c ': >> /etc/andromeda/andromedad.toml'
attempt kill_andromedad kill -TERM "$andromedad"

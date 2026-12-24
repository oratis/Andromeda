#!/usr/bin/env bash
# Container boot test (T12 §6.2): start the image the way the install guide
# does (T12 §4.6) and check the items of the §6.2 table that need a running
# container, each printing ANDROMEDA_TEST_<ITEM>_OK:
#
#     INIT          andromeda-init steps 1-4 (T04 §4.11) within 60 s: the privileged
#                   helper's socket appears
#   1 STARTUP       `andromeda --quiet whoami` within 60 s; ANDROMEDA_STARTUP_OBSERVED
#                   against budgets.toml [startup] container_cli_seconds (G-A3)
#     HEALTH        the image has a HEALTHCHECK, and Docker reports the container
#                   healthy within its 60 s start period (T12 §4.6)
#   2 PROCESSES     once the helper's startup selfcheck is over: PID 1 is
#                   andromeda-init; the only other resident root processes are the
#                   privileged helper and its apt worker (T06 §4.4.3), with the
#                   capability sets and no_new_privs of /proc/<pid>/status below
#     DAEMON        exactly one andromedad, running as andromeda with no capability,
#                   no_new_privs, the account's supplementary groups, no core dumps
#                   and nofile 65536 (/proc/<pid>/status and limits)
#   3 ACCOUNTS      accounts, groups, IDs, homes and shells of 00 §2.2; no sudo, no bwrap
#   4 STATE_LAYOUT  the state volume (00 §3.3), the runtime directories (00 §3.2)
#                   and the helper's state directory /var/lib/andromeda-sandbox
#   5 WORKSPACE     two volumes: $ANDROMEDA_HOME/workspace links to /workspace;
#                   one volume: /workspace links to $ANDROMEDA_HOME/workspace
#   7 STATELESS     a second container on fresh volumes initializes; once its helper's
#                   startup selfcheck is over, `docker diff` changes only /run, /tmp
#                   and the two volumes
#   8 LISA_VERSION  the installed LISA is the version of integrations/lisa/lisa.lock.toml
#   9 RESTART       `docker restart` keeps the current generation; `andromeda audit verify`
#  10 STOP          `docker stop` ends within 45 s with status 0; the audit log has
#                   a daemon.stopping record
#  11 APT_PACKAGES  an [[apt]] package outlives the root filesystem (T12 §4.12): the
#                   operator's change adding GNU hello applies (allowed outright under
#                   the full principal separation DOCTOR requires, T02 §4.10 row 3),
#                   is installed after `docker restart`, and an image of another
#                   BUILD_ID started on the same volumes installs it again
#     DOCTOR        `andromeda --json doctor` answers its report (T10-6): while andromedad
#                   waits, the offline branch (exit 3, `daemon` failed, no socket,
#                   `andromedad --check` passes, no startup failure); once it runs,
#                   exit 0 or 8 with `daemon`, `api_version` and `identity` passed, no
#                   failure but `providers` (a fresh container has no key yet), and a
#                   skip only where PENDING_SKIPS names the step that lands it (each
#                   then reported pending, so the run says PARTIAL) or of operator_tty
#                   (docker exec gives no terminal)
#     LISA_DIRECT   `lisa` typed in the container starts nothing (exit 2) and names
#                   `andromeda chat`; `lisa --version` still answers (T12 §4.2)
#     CHAT          LISA is reached from the host the way T10 §4.6.12 says, one
#                   `docker exec -i … andromeda chat pipe` per connection: her page
#                   comes back, a request naming another host is refused, a closed
#                   connection leaves no process; `agent` and `lisa` are refused (exit 4)
#
# WAITING_* below lists the boot steps the image cannot do yet, each with the
# task that lands it. Every check that needs such a step prints
# ANDROMEDA_TEST_<ITEM>_PENDING reason=<task>:<why> instead of _OK and is
# never reported as passed; the last line then says PARTIAL, not OK. The
# pull request that lands a step clears its entry, which turns those
# checks into hard ones. An entry cannot outlive its step (#242 review):
#   DAEMON  on every start, andromeda-init must log its refusal of step 5 and
#           name the task (#214: StartFailed("andromedad", "… needs T06-15 …"));
#           and neither an andromedad process nor andromedad.sock may show up,
#           checked after the first boot and again just before the stop.
#   GENERATION  ${home}/harness (step 8's link) may not exist.
#   GENERATIONS_ROUTE  where the CLI has `gen list`, andromedad must refuse
#           `andromeda --json gen list` with 404 (the CLI exits 7).
#   PACKAGE_STEP  item 11's apply must be refused 503 apply_unavailable,
#           not_wired; an apply that goes through fails.
# Any of these failing fails the test, whatever the reason: a step that
# runs, or that fails some other way, is no longer what the entry says.
# Every entry is empty now; the tripwires stay tested on copies of this
# script that restore an entry (tests/ci/test_images.py).
#
# Item 6 (G-F1) and the setuid and secret scans of item 8 need no running
# container. They are test-display-packages.sh, test-setuid.sh and
# test-secrets.sh, which images.yml runs on every build. Item 11 (M2, T12-8)
# is the last section here.
# A check that needs a CLI command of a later milestone (`gen list`, `audit
# verify`, `audit query`) prints ANDROMEDA_TEST_<ITEM>_PENDING when the image's
# CLI does not have it yet (the CLI answers `--help` with clap's "unrecognized
# subcommand" usage error); any other failure of the CLI fails the item.
#
#   sudo tests/images/test-container-boot.sh <image>
#
# Exit status: 0 every asserted item passed (the last line is
# ANDROMEDA_TEST_CONTAINER_BOOT_OK, or _PARTIAL with the pending items); 1 an
# item failed (the docker logs tail and `andromeda --json doctor` follow); 2
# usage; 77: the image has no /usr/bin/andromeda-init (T04-7), so nothing
# booted. The image checks (.github/actions/image-checks) fail on 77 as on
# any other status but 0, since G-A3/container-start is enforced, and report
# each _PENDING item as a warning (and in the step summary), not as a failure.
#
# Containers, volumes and item 11's image are named
# ${ANDROMEDA_TEST_PREFIX}-boot-<pid>-* and removed on exit (tests/lib/image.sh:
# containers, then volumes, then images). BOOT_DEADLINE_SECONDS bounds the
# whole run; tests/ci/check_timeout_budget.py reads it for images.yml#container.
set -euo pipefail

readonly BOOT_DEADLINE_SECONDS=900
readonly READY_SECONDS=60
# A start that installs item 11's apt package first: andromeda-init runs
# `apt-get update` and the install before the privileged helper starts
# (T12 §4.12), within its own 15 minutes; the network is the slow part.
readonly APT_READY_SECONDS=300
# Item 11's package: GNU hello, small, needing only libc, not in the image.
readonly APT_PACKAGE=hello
# The HEALTHCHECK's start period, plus slack for the probe that runs at its end.
readonly HEALTHY_SECONDS=65
readonly STOP_SECONDS=45
# How long LISA may take to be ready after andromedad is (item 9 restarted it).
readonly LISA_READY_SECONDS=120
readonly PENDING_STATUS=77
# The capability sets of the resident root processes (T06 §4.4.3, #237), as
# /proc/<pid>/status prints them. The helper: KILL, SETGID and SETUID in its
# effective, permitted and bounding sets, none inheritable or ambient. The
# apt worker: none effective, bounded by CHOWN, DAC_OVERRIDE, FOWNER,
# FSETID, SETPCAP and SETFCAP.
readonly HELPER_CAPS=00000000000000e0
readonly APT_WORKER_CAPBND=000000008000011b

# Bound the whole run. TERM from timeout runs the EXIT trap, which removes
# every container and volume.
if [[ -z "${ANDROMEDA_BOOT_DEADLINE_ARMED:-}" ]] && command -v timeout >/dev/null 2>&1; then
    export ANDROMEDA_BOOT_DEADLINE_ARMED=1
    exec timeout --kill-after=30 "${BOOT_DEADLINE_SECONDS}" "${BASH}" "$0" "$@"
fi

ANDROMEDA_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/assert.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/assert.sh"
# shellcheck source=tests/lib/image.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/image.sh"
root="$(cd "${ANDROMEDA_SCRIPT_DIR}/../.." && pwd)"

if [[ $# -ne 1 || $1 == -* ]]; then
    echo "usage: $0 <image>" >&2
    exit 2
fi
image="$1"
prefix="${ANDROMEDA_TEST_PREFIX}-boot-$$"
trap 'echo "test-container-boot: stopped (signal, or past the ${BOOT_DEADLINE_SECONDS}s deadline)" >&2; exit 124' TERM INT

# Boot steps the image cannot do yet (see the header).
#   DAEMON  T04 §4.11 step 5: andromedad started as andromeda through the
#           launcher's kernel-daemon spec. Landed (T06-15, then T04-7):
#           andromeda-init starts it, so it is cleared, and
#           G-A3/container-start in tests/acceptance/gates.toml is enforced
#           (tests/ci/test_images.py checks that the two go together).
WAITING_DAEMON=''
#   GENERATION  T04 §4.3 step 8: andromedad activates the current generation
#           and points ${home}/harness at its view. Landed (T04-4 part 3,
#           #274): cleared, so the link is a hard check. While an entry
#           waits the link must not exist (the tripwire below).
WAITING_GENERATION=''
#   GENERATIONS_ROUTE  andromedad serves GET /v2/generations (T08 §4.11,
#           with T08-11's rollback, pin and mark-good). The CLI's `gen`
#           (T10-13, #299) came first. Landed (release item 41, #464):
#           cleared, so the restart's generation check is a hard one. While
#           an entry waits the route must answer 404 (the tripwire in
#           section 9, still tested on a copy that restores it).
WAITING_GENERATIONS_ROUTE=''
#   (APPROVALS, T04-10's /v2/approvals for item 11, is gone, not cleared: under
#           the full principal separation DOCTOR requires, the operator's own
#           change is allowed outright (T02 §4.10 row 3), so this test never
#           reaches an approval and could not tell whether the step is there.
#           A change that asks fails item 11 instead.)
#   PACKAGE_STEP  T08-7 part 2 and T08-10: the production applier and its
#           package step in andromedad. Landed (#378, #380): cleared, so
#           item 11 applies, restarts and changes the image for real. While
#           an entry waits an apply answering 503 apply_unavailable,
#           not_wired is pending (both tripwires tested on copies).
WAITING_PACKAGE_STEP=''
# The unit tests (tests/ci/test_images.py) also run every check as a hard
# one. The table can only be emptied this way, never extended.
case "${ANDROMEDA_BOOT_WAITING:-}" in
    '') ;;
    none) WAITING_DAEMON='' WAITING_GENERATION='' WAITING_GENERATIONS_ROUTE='' WAITING_PACKAGE_STEP='' ;;
    *)
        echo "ANDROMEDA_BOOT_WAITING may only be 'none'" >&2
        exit 2
        ;;
esac
# waiting <STEP>: the step is in the table above.
waiting() {
    local entry="WAITING_$1"
    [[ -n "${!entry:-}" ]]
}
# why <STEP> <what>: the reason= value of a pending item.
why() {
    local entry="WAITING_$1"
    printf '%s:%s' "${!entry}" "$2"
}

# Paths and names of 00 §2.2, §3.2 and §3.3 (Linux defaults).
home=/var/lib/andromeda
run=/run/andromeda
current=''
pending=()

ok() { printf 'ANDROMEDA_TEST_%s_OK%s\n' "$1" "${2:+ $2}"; }
pending_item() {
    printf 'ANDROMEDA_TEST_%s_PENDING reason=%s\n' "$1" "$2"
    pending+=("$1")
}

# fail <description> [detail...]: the failure banner, then the evidence §6.2 asks for.
fail() {
    assert_banner "$1"
    shift
    if (($# > 0)); then
        printf '  %s\n' "$@" >&2
    fi
    if [[ -n "${current}" ]]; then
        printf '\n  docker logs --tail 60 %s:\n' "${current}" >&2
        docker logs --tail 60 "${current}" 2>&1 | sed 's/^/    /' >&2 || true
        printf '\n  andromeda --json doctor in %s:\n' "${current}" >&2
        docker exec "${current}" andromeda --json doctor 2>&1 | sed 's/^/    /' >&2 || true
    fi
    printf '\n' >&2
    exit 1
}

now() { printf '%s' "${EPOCHREALTIME:-$(date +%s)}" | tr , .; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.2f", b - a }'; }
at_most() { awk -v value="$1" -v limit="$2" 'BEGIN { exit !(value <= limit) }'; }

in_container() { docker exec "${current}" "$@"; }
# has_cli <subcommand...>: 0 when the CLI has it; 1 when the CLI says it does not
# (pending). Anything else, a crash included, fails: it is not "not yet" (#176 review).
has_cli() {
    local err status=0
    err="$(docker exec "${current}" andromeda "$@" --help 2>&1 >/dev/null)" || status=$?
    ((status == 0)) && return 0
    if ((status == 2)) && grep -q "unrecognized subcommand" <<<"${err}"; then
        return 1
    fi
    fail "andromeda $* --help failed with status ${status}" "${err}"
}

# generations_route_waits: WAITING_GENERATIONS_ROUTE's tripwire. andromedad
# must refuse GET /v2/generations with 404 (the CLI exits 7); an answer means
# the route has landed and the entry has outlived it. Anything else fails.
generations_route_waits() {
    local status=0
    in_container andromeda --json gen list --limit 1 >/dev/null 2>&1 || status=$?
    case "${status}" in
        7) ;;
        0) fail "andromedad serves /v2/generations, yet WAITING_GENERATIONS_ROUTE is set (${WAITING_GENERATIONS_ROUTE})" \
            "the route has landed: clear WAITING_GENERATIONS_ROUTE in tests/images/test-container-boot.sh" ;;
        *) fail "andromeda --json gen list --limit 1 failed with status ${status}" ;;
    esac
}

# start <container> <docker run options...>: the §4.6 run parameters,
# detached, from ${run_image} (the image under test unless item 11 says).
run_image=''
start() {
    local name="$1"
    shift
    image_track_container "${name}"
    current="${name}"
    require "start container ${name}" docker run --detach --name "${name}" \
        --cpus 2 --memory 6g --memory-swap 6g --stop-timeout "${STOP_SECONDS}" \
        --tmpfs /run:rw,nosuid,nodev,mode=0755,size=16m "$@" "${run_image:-${image}}" >/dev/null
}

# How long a start may take to be ready; item 11's starts install a package.
ready_limit="${READY_SECONDS}"

# wait_up <container> <start time>: andromeda-init steps 1-4, until the
# privileged helper's socket is there; sets up_seconds.
up_seconds=''
wait_up() {
    local name="$1" started="$2"
    current="${name}"
    until docker exec "${name}" test -S "${run}/spawner.sock" >/dev/null 2>&1; do
        if [[ "$(docker inspect --format '{{.State.Running}}' "${name}" 2>/dev/null)" != true ]]; then
            fail "container ${name} stopped before the privileged helper listened" \
                "state: $(docker inspect --format '{{.State.Status}}, exit {{.State.ExitCode}}' "${name}" 2>&1)"
        fi
        at_most "$(since "${started}")" "${ready_limit}" \
            || fail "${run}/spawner.sock did not appear within ${ready_limit}s in ${name}"
        sleep 0.5
    done
    up_seconds="$(since "${started}")"
}

# step5 <container> [<n>]: how often andromeda-init has logged the outcome
# of step 5, Started("andromedad", …) or StartFailed("andromedad", …), one
# per start of the container; then, given n, the n-th of those lines.
step5() {
    local logs
    logs="$(docker logs "$1" 2>&1)" || return 1
    awk -v want="${2:-0}" '
        index($0, "andromeda-init: Started(\"andromedad\", ") ||
            index($0, "andromeda-init: StartFailed(\"andromedad\", ") {
            if (++n == want) line = $0
        }
        END { print n + 0; if (line != "") print line }' <<<"${logs}"
}

# wait_refused <container> <start time> <step 5 outcomes before>: while
# DAEMON waits, the outcome of step 5 for this start must be init's refusal
# naming the task (#214 logs: StartFailed("andromedad", "… needs T06-15 (not
# available in this build)")). Anything else fails, whatever the cause (step
# 5 has landed, or andromedad fails some other way): the pending items
# would hide it (#242 review).
wait_refused() {
    local name="$1" started="$2" seen="$3" out count line
    local clear="If step 5 has landed, clear WAITING_DAEMON in tests/images/test-container-boot.sh."
    while :; do
        out="$(step5 "${name}" $((seen + 1)))" || fail "docker logs ${name} failed"
        count="${out%%$'\n'*}"
        if ((count > seen)); then
            line="${out#*$'\n'}"
            [[ "${line}" == *'StartFailed("andromedad", '*"${WAITING_DAEMON}"* ]] && return 0
            fail "andromeda-init did not refuse step 5 for ${WAITING_DAEMON} in ${name}, yet WAITING_DAEMON is set" \
                "step 5 logged: ${line}" "${clear}"
        fi
        if [[ "$(docker inspect --format '{{.State.Running}}' "${name}" 2>/dev/null)" != true ]]; then
            fail "container ${name} stopped before andromeda-init logged step 5" \
                "state: $(docker inspect --format '{{.State.Status}}, exit {{.State.ExitCode}}' "${name}" 2>&1)"
        fi
        at_most "$(since "${started}")" "${READY_SECONDS}" \
            || fail "andromeda-init logged no outcome of step 5 within ${READY_SECONDS}s in ${name}" \
                "WAITING_DAEMON is set (${WAITING_DAEMON}): every start must log" \
                "  andromeda-init: StartFailed(\"andromedad\", \"… ${WAITING_DAEMON} …\")" "${clear}"
        sleep 0.5
    done
}

# wait_ready <container> <start time> [<step 5 outcomes before>]: wait_up;
# then, while DAEMON waits, init's refusal of step 5 (wait_refused), else
# until whoami answers, which sets ready_seconds.
ready_seconds=''
wait_ready() {
    local name="$1" started="$2" seen="${3:-0}"
    wait_up "${name}" "${started}"
    if waiting DAEMON; then
        wait_refused "${name}" "${started}" "${seen}"
        return 0
    fi
    until docker exec "${name}" andromeda --quiet whoami >/dev/null 2>&1; do
        if [[ "$(docker inspect --format '{{.State.Running}}' "${name}" 2>/dev/null)" != true ]]; then
            fail "container ${name} stopped before andromeda whoami answered" \
                "state: $(docker inspect --format '{{.State.Status}}, exit {{.State.ExitCode}}' "${name}" 2>&1)"
        fi
        at_most "$(since "${started}")" "${ready_limit}" \
            || fail "andromeda --quiet whoami did not answer within ${ready_limit}s in ${name}"
        sleep 0.5
    done
    ready_seconds="$(since "${started}")"
}

volume() {
    image_track_volume "$1"
    require "create volume $1" docker volume create "$1" >/dev/null
}

toml_value() { # <file> <table> <key>
    "${PYTHON}" -c 'import sys, tomllib
print(tomllib.load(open(sys.argv[1], "rb"))[sys.argv[2]][sys.argv[3]])' "$@"
}

# expect_paths <container>, then lines "<path> <type> <mode|-> <owner|-> <group|->" on stdin.
expect_paths() {
    local name="$1" path type mode owner group actual
    local -a paths=() expected=()
    while read -r path type mode owner group; do
        [[ -n "${path}" && "${path}" != \#* ]] || continue
        paths+=("${path}")
        expected+=("${type} ${mode} ${owner} ${group}")
    done
    actual="$(docker exec "${name}" stat --format '%n|%F|%a|%U|%G' "${paths[@]}" 2>&1 || true)"
    local i got e_type e_mode e_owner e_group
    for i in "${!paths[@]}"; do
        got="$(awk -F '|' -v path="${paths[i]}" '$1 == path' <<<"${actual}")"
        [[ -n "${got}" ]] || fail "${paths[i]} is missing in ${name}" "${actual}"
        IFS='|' read -r path type mode owner group <<<"${got}"
        type="${type/regular empty file/regular file}"
        read -r e_type e_mode e_owner e_group <<<"${expected[i]}"
        [[ "${type// /_}" == "${e_type}" ]] || fail "${path}: ${type}, expected ${e_type//_/ }"
        [[ "${e_mode}" == - ]] || (( 8#${mode} == 8#${e_mode} )) \
            || fail "${path}: mode ${mode}, expected ${e_mode}"
        [[ "${e_owner}" == - || "${owner}" == "${e_owner}" ]] || fail "${path}: owner ${owner}, expected ${e_owner}"
        [[ "${e_group}" == - || "${group}" == "${e_group}" ]] || fail "${path}: group ${group}, expected ${e_group}"
    done
}

# starting: the lines of a process table (pid ppid uid program args) that
# are a launcher (`andromeda-sandbox run …`) or a `selfcheck` under the
# privileged helper, at any depth. Both are the helper's own program,
# usually through /proc/self/exe.
starting() {
    awk '
        {
            args = $0
            sub(/^[ \t]*[0-9]+[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+[^ \t]+[ \t]*/, "", args)
            n = split($4, part, "/")
            parent[$1] = $2; pid[NR] = $1; rest[NR] = args; line[NR] = $0
            own[NR] = (part[n] ~ /^(andromeda-sandbox|exe)$/)
            if ($3 == 0 && part[n] == "andromeda-sandbox" && args ~ /^spawner( |$)/) helper[$1] = 1
        }
        END {
            for (i = 1; i <= NR; i++) {
                if (!own[i] || rest[i] !~ /^(run|selfcheck)( |$)/) continue
                p = parent[pid[i]]
                for (depth = 0; depth < 64 && p != "" && p != 0; depth++) {
                    if (p in helper) { print line[i]; break }
                    p = (p in parent) ? parent[p] : ""
                }
            }
        }'
}

# settled <container>: sets processes to the container's process table
# (pid ppid uid program args, without the docker exec sessions, this ps
# among them) once the helper's startup selfcheck is over (#242 review).
# The helper's socket appears before that selfcheck runs (T06 §4.4.1);
# until it ends, root launchers (`andromeda-sandbox run …`) and the apt
# channel's root `selfcheck` come and go under the helper, and so do their
# probe directories under /var/tmp. So: `ps` until two snapshots in a row
# agree and neither is there, within READY_SECONDS.
processes=''
settled() {
    local name="$1" started previous='' snapshot busy
    started="$(now)"
    while :; do
        snapshot="$(docker exec "${name}" ps -eo pid=,ppid=,uid=,args=)" || fail "ps failed in ${name}" "${snapshot}"
        snapshot="$(awk '$1 == 1 || $2 != 0' <<<"${snapshot}")"
        busy="$(starting <<<"${snapshot}")"
        if [[ -z "${busy}" && "${snapshot}" == "${previous}" ]]; then
            processes="${snapshot}"
            return 0
        fi
        if ! at_most "$(since "${started}")" "${READY_SECONDS}"; then
            [[ -n "${busy}" ]] || busy="(none; the process table kept changing)"
            fail "the processes of ${name} did not settle within ${READY_SECONDS}s" \
                "launchers and selfchecks under the privileged helper:" "${busy}" "last process table:" "${snapshot}"
        fi
        previous="${snapshot}"
        sleep 0.5
    done
}

# daemon_absent <container> <when>: while DAEMON waits, neither an
# andromedad process nor its socket (#242 review).
daemon_absent() {
    local name="$1" when="$2" table found status=0
    table="$(docker exec "${name}" ps -eo pid=,ppid=,uid=,args=)" || fail "ps failed in ${name}" "${table}"
    found="$(awk '{ n = split($4, part, "/") } part[n] == "andromedad"' <<<"${table}")"
    [[ -z "${found}" ]] || fail "andromedad runs, yet WAITING_DAEMON is set (${WAITING_DAEMON})" \
        "found ${when} in ${name}:" "${found}" \
        "the step has landed: clear WAITING_DAEMON in tests/images/test-container-boot.sh"
    docker exec "${name}" test -e "${run}/andromedad.sock" || status=$?
    case "${status}" in
        0) fail "${run}/andromedad.sock exists, yet WAITING_DAEMON is set (${WAITING_DAEMON})" \
            "found ${when} in ${name}" \
            "the step has landed: clear WAITING_DAEMON in tests/images/test-container-boot.sh" ;;
        1) ;;
        *) fail "cannot look for ${run}/andromedad.sock in ${name} (docker exec exited ${status})" ;;
    esac
}

# expect_status <container> <pid> <what> <field>=<hex>...: fields of
# /proc/<pid>/status (capability sets, NoNewPrivs), compared as numbers.
expect_status() {
    local name="$1" pid="$2" what="$3" status pair field want got
    shift 3
    status="$(docker exec "${name}" cat "/proc/${pid}/status")" \
        || fail "cannot read /proc/${pid}/status of the ${what} in ${name}" "${status}"
    for pair in "$@"; do
        field="${pair%%=*}"
        want="${pair#*=}"
        got="$(awk -v field="${field}:" '$1 == field { print $2; exit }' <<<"${status}")"
        [[ "${got}" =~ ^[0-9a-f]+$ ]] || fail "the ${what} (pid ${pid}) has no ${field} in /proc/${pid}/status" "${status}"
        ((16#${got} == 16#${want})) || fail "the ${what} (pid ${pid}) has ${field} ${got}, expected ${want}"
    done
}

# expect_groups <container> <pid> <what> <account>: the supplementary groups
# in /proc/<pid>/status are the account's (`id -G` without its primary group,
# as the launcher sets them from the group file).
expect_groups() {
    local name="$1" pid="$2" what="$3" account="$4" status primary want got
    status="$(docker exec "${name}" cat "/proc/${pid}/status")" \
        || fail "cannot read /proc/${pid}/status of the ${what} in ${name}" "${status}"
    primary="$(docker exec "${name}" id -g "${account}")" || fail "cannot look up the primary group of ${account} in ${name}"
    want="$(docker exec "${name}" id -G "${account}")" || fail "cannot look up the groups of ${account} in ${name}"
    want="$(tr ' ' '\n' <<<"${want}" | awk -v primary="${primary}" '$0 != "" && $0 != primary' | sort -n | xargs)"
    got="$(awk '$1 == "Groups:" { for (i = 2; i <= NF; i++) print $i }' <<<"${status}" | sort -n | xargs)"
    [[ "${got}" == "${want}" ]] \
        || fail "the ${what} (pid ${pid}) has supplementary groups '${got}', expected '${want}' (those of ${account})"
}

# expect_limits <container> <pid> <what> '<limit>=<soft> <hard>'...: rows of
# /proc/<pid>/limits, by the name they start with.
expect_limits() {
    local name="$1" pid="$2" what="$3" limits pair row want got
    shift 3
    limits="$(docker exec "${name}" cat "/proc/${pid}/limits")" \
        || fail "cannot read /proc/${pid}/limits of the ${what} in ${name}" "${limits}"
    for pair in "$@"; do
        row="${pair%%=*}"
        want="${pair#*=}"
        got="$(awk -v row="${row}" 'index($0, row) == 1 {
            split(substr($0, length(row) + 1), f, " "); print f[1], f[2]; exit }' <<<"${limits}")"
        [[ "${got}" == "${want}" ]] || fail "the ${what} (pid ${pid}) has '${row}' ${got:-missing}, expected ${want}"
    done
}

# --- pending: nothing to boot without andromeda-init (T04-7) -----------------------------
image_require "${image}"
probe="${prefix}-probe"
image_track_container "${probe}"
# Only a missing andromeda-init is pending; one that is there but not
# executable is a broken image (#176 review).
status=0
docker run --rm --name "${probe}" --network none --entrypoint test "${image}" -e /usr/bin/andromeda-init \
    || status=$?
case "${status}" in
    0) ;;
    1)
        echo "ANDROMEDA_TEST_CONTAINER_BOOT_PENDING reason=no-andromeda-init image=${image}"
        echo "test-container-boot: pending: ${image} has no /usr/bin/andromeda-init (T04-7), the entry point; nothing to boot yet" >&2
        exit "${PENDING_STATUS}"
        ;;
    *) fail "could not look for /usr/bin/andromeda-init in ${image} (docker run exited ${status})" ;;
esac
docker run --rm --name "${probe}" --network none --entrypoint test "${image}" -x /usr/bin/andromeda-init \
    || fail "/usr/bin/andromeda-init is in ${image} but not executable"

# --- 1. startup (G-A3) ------------------------------------------------------------------
a="${prefix}-a"
volume "${prefix}-a-state"
volume "${prefix}-a-ws"
t0="$(now)"
start "${a}" -v "${prefix}-a-state:${home}" -v "${prefix}-a-ws:/workspace"
wait_ready "${a}" "${t0}"
ok INIT "seconds=${up_seconds}"
if waiting DAEMON; then
    pending_item STARTUP "$(why DAEMON no-andromedad)"
else
    budget="$(toml_value "${root}/tests/footprint/budgets.toml" startup container_cli_seconds)"
    echo "ANDROMEDA_STARTUP_OBSERVED form=container seconds=${ready_seconds} budget_seconds=${budget}"
    at_most "${ready_seconds}" "${budget}" \
        || fail "startup took ${ready_seconds}s; budgets.toml [startup] container_cli_seconds is ${budget}"
    ok STARTUP "seconds=${ready_seconds}"
fi

# --- health check (T12 §4.6) ------------------------------------------------------------------
healthcheck="$(docker inspect --format '{{json .Config.Healthcheck}}' "${a}")" \
    || fail "cannot inspect the health check of ${a}"
[[ "${healthcheck}" == *'"Test"'* ]] || fail "the image has no HEALTHCHECK" "${healthcheck}"
if waiting DAEMON; then
    # The health check asks andromedad (`andromeda --quiet whoami`).
    pending_item HEALTH "$(why DAEMON health-check-asks-andromedad)"
else
    until [[ "$(docker inspect --format '{{.State.Health.Status}}' "${a}")" == healthy ]]; do
        health="$(docker inspect --format '{{.State.Health.Status}}' "${a}")"
        [[ "${health}" != unhealthy ]] || fail "Docker reports ${a} unhealthy"
        at_most "$(since "${t0}")" "${HEALTHY_SECONDS}" \
            || fail "${a} was not healthy within ${HEALTHY_SECONDS}s (status ${health})"
        sleep 1
    done
    ok HEALTH "seconds=$(since "${t0}")"
fi

# --- 2. processes ------------------------------------------------------------------------
andromeda_uid="$(in_container id -u andromeda)"
settled "${a}"
# The helper first: its apt worker (T06 §4.4.3) is the one other root
# process allowed, and only as the helper's child.
helper_pids=" "
while read -r pid ppid uid program args; do
    if [[ "${uid}" == 0 && "${program##*/}" == andromeda-sandbox && "${args}" =~ ^spawner( |$) ]]; then
        helper_pids+="${pid} "
    fi
done <<<"${processes}"
init=0
daemons=0
daemon_pid=''
helpers=0
helper_pid=''
workers=0
worker_pid=''
strays=()
while read -r pid ppid uid program args; do
    case "${pid}" in '' | *[!0-9]*) continue ;; esac
    if [[ "${pid}" == 1 ]]; then
        [[ "${program##*/}" == andromeda-init ]] && init=1
        continue
    fi
    if [[ "${program##*/}" == andromedad ]]; then
        [[ "${uid}" == "${andromeda_uid}" ]] || fail "andromedad (pid ${pid}) runs as uid ${uid}, not andromeda (${andromeda_uid})"
        daemons=$((daemons + 1))
        daemon_pid="${pid}"
    fi
    if [[ "${uid}" == 0 ]]; then
        if [[ "${helper_pids}" == *" ${pid} "* ]]; then
            helpers=$((helpers + 1))
            helper_pid="${pid}"
        # The apt worker is the helper re-executed through /proc/self/exe.
        elif [[ "${helper_pids}" == *" ${ppid} "* && "${program##*/}" =~ ^(andromeda-sandbox|exe)$ \
            && "${args}" =~ ^apt-worker( |$) ]]; then
            workers=$((workers + 1))
            worker_pid="${pid}"
        else
            strays+=("pid ${pid}: ${program} ${args}")
        fi
    fi
done <<<"${processes}"
((init == 1)) || fail "PID 1 is not andromeda-init" "$(in_container ps -o args= -p 1 2>&1)"
((helpers == 1)) || fail "expected one privileged helper (andromeda-sandbox spawner) running as root, found ${helpers}"
((workers <= 1)) || fail "expected at most one apt worker under the privileged helper, found ${workers}"
((${#strays[@]} == 0)) || fail "root processes besides andromeda-init, the privileged helper and its apt worker:" "${strays[@]}"
# What #237 fixed (T06 §4.4.3): the helper keeps only what it needs to start
# spawns as other accounts, and the apt worker only what apt needs as root.
expect_status "${a}" "${helper_pid}" "privileged helper" CapInh=0 CapPrm="${HELPER_CAPS}" \
    CapEff="${HELPER_CAPS}" CapBnd="${HELPER_CAPS}" CapAmb=0 NoNewPrivs=1
if [[ -n "${worker_pid}" ]]; then
    expect_status "${a}" "${worker_pid}" "apt worker" CapEff=0 CapBnd="${APT_WORKER_CAPBND}"
fi
ok PROCESSES "helpers=${helpers} apt_workers=${workers}"
if waiting DAEMON; then
    ((daemons == 0)) || fail "andromedad runs, yet WAITING_DAEMON is set (${WAITING_DAEMON})" \
        "the step has landed: clear WAITING_DAEMON in tests/images/test-container-boot.sh"
    daemon_absent "${a}" "after the first boot"
    pending_item DAEMON "$(why DAEMON init-step-5)"
else
    ((daemons == 1)) || fail "expected one andromedad, found ${daemons}"
    # What the launcher sets (T06-15) on top of what init cleared (#214): no
    # capability at all, no_new_privs, the kernel account's supplementary
    # groups, no core dumps and its nofile (T06 §4.10; #278 review).
    expect_status "${a}" "${daemon_pid}" andromedad CapInh=0 CapPrm=0 CapEff=0 CapAmb=0 NoNewPrivs=1
    expect_groups "${a}" "${daemon_pid}" andromedad andromeda
    expect_limits "${a}" "${daemon_pid}" andromedad 'Max core file size=0 0' 'Max open files=65536 65536'
    ok DAEMON "andromedad_uid=${andromeda_uid}"
fi

# --- 3. accounts (00 §2.2, T06 §10 item 6) -----------------------------------------------
while read -r user uid home_dir shell groups; do
    IFS=: read -r name _ actual_uid _ _ actual_home actual_shell <<<"$(in_container getent passwd "${user}" || true)"
    [[ "${name}" == "${user}" ]] || fail "account ${user} is missing"
    [[ "${actual_uid}:${actual_home}:${actual_shell}" == "${uid}:${home_dir}:${shell}" ]] \
        || fail "account ${user}: uid ${actual_uid}, home ${actual_home}, shell ${actual_shell}" \
            "expected uid ${uid}, home ${home_dir}, shell ${shell}"
    actual_groups="$(in_container id -nG "${user}" | tr ' ' '\n' | sort | tr '\n' ' ')"
    expected_groups="$(tr ',' '\n' <<<"${groups}" | sort | tr '\n' ' ')"
    [[ "${actual_groups}" == "${expected_groups}" ]] \
        || fail "account ${user} is in groups ${actual_groups}" "expected ${expected_groups}"
done <<EOF
andromeda 950 /nonexistent /usr/sbin/nologin andromeda,lisa,andromeda-ws
lisa 951 ${home}/lisa/.home /usr/sbin/nologin lisa,andromeda-ws
agent 1000 /workspace/.home /bin/bash agent,andromeda-ws
EOF
for group in andromeda:950 lisa:951 andromeda-operators:952 andromeda-ws:953 agent:1000; do
    IFS=: read -r name _ gid _ <<<"$(in_container getent group "${group%%:*}" || true)"
    [[ "${name}:${gid}" == "${group}" ]] || fail "group ${group%%:*}: expected gid ${group#*:}, found '${gid}'"
done
found="$(in_container sh -c 'command -v sudo || :; command -v bwrap || :')"
[[ -z "${found}" ]] || fail "sudo and bwrap must not be on root's PATH" "${found}"
ok ACCOUNTS

# --- 4. state volume and runtime directories (00 §3.2, §3.3) -------------------------------
# What andromeda-init (step 3) and the privileged helper (step 4) make.
expect_paths "${a}" <<EOF
# path                      type           mode owner      group
${home}                     directory      755  andromeda  andromeda
${home}/kernel              directory      700  andromeda  -
${home}/generations         directory      700  andromeda  -
${home}/harness.d           directory      755  andromeda  -
${home}/lisa                directory      3770 andromeda  lisa
${home}/logs                directory      750  andromeda  andromeda-operators
${home}/cache               directory      755  andromeda  -
${run}                      directory      755  andromeda  andromeda
${run}/spawner.sock         socket         600  andromeda  -
/run/andromeda-sandbox      directory      700  root       -
/run/user/1000              directory      700  agent      -
# The helper's [spawner] state_dir (T06 §4.4.3), shipped by the image.
/var/lib/andromeda-sandbox  directory      700  root       root
EOF
# What andromedad makes.
if waiting DAEMON; then
    pending_item STATE_LAYOUT_DAEMON "$(why DAEMON no-andromedad)"
else
    expect_paths "${a}" <<EOF
${home}/VERSION             regular_file   -    -          -
${run}/andromedad.sock      socket         666  -          -
EOF
    if waiting GENERATION; then
        # The entry cannot outlive step 8: once andromedad makes the link,
        # this fails until the entry is cleared.
        status=0
        in_container test -L "${home}/harness" -o -e "${home}/harness" || status=$?
        case "${status}" in
            0) fail "${home}/harness exists, yet WAITING_GENERATION is set (${WAITING_GENERATION})" \
                "step 8 has landed: clear WAITING_GENERATION in tests/images/test-container-boot.sh" ;;
            1) ;;
            *) fail "cannot look for ${home}/harness in ${a} (docker exec exited ${status})" ;;
        esac
        pending_item STATE_LAYOUT_HARNESS "$(why GENERATION no-generation-step)"
    else
        expect_paths "${a}" <<<"${home}/harness             symbolic_link  -    -          -"
    fi
fi
ok STATE_LAYOUT

# --- 5. workspace, two volumes and one (T12 §4.5) ------------------------------------------
link="$(in_container readlink "${home}/workspace" || true)"
[[ "${link}" == /workspace ]] || fail "${home}/workspace should link to /workspace, found '${link}'"
expect_paths "${a}" <<<"/workspace directory 2775 agent andromeda-ws"
single="${prefix}-single"
volume "${single}-state"
start "${single}" -v "${single}-state:${home}"
wait_ready "${single}" "$(now)"
link="$(in_container readlink /workspace || true)"
[[ "${link}" == "${home}/workspace" ]] || fail "one volume: /workspace should link to ${home}/workspace, found '${link}'"
expect_paths "${single}" <<<"${home}/workspace directory 2775 agent andromeda-ws"
docker rm --force --volumes "${single}" >/dev/null
ok WORKSPACE "volumes=2,1"

# --- 7. stateless image -------------------------------------------------------------------
fresh="${prefix}-fresh"
volume "${fresh}-state"
volume "${fresh}-ws"
start "${fresh}" -v "${fresh}-state:${home}" -v "${fresh}-ws:/workspace"
wait_ready "${fresh}" "$(now)"
# The helper's startup selfcheck makes probe directories under /var/tmp and
# removes them again: diff once it is over (#242 review).
settled "${fresh}"
changes=()
# Into a variable first: a failing `docker diff` inside the here-string below
# would leave the loop nothing to read, and STATELESS would pass (#176 review).
diff_out="$(docker diff "${fresh}")" || fail "docker diff ${fresh} failed"
while read -r kind path; do
    case "${path}" in
        '' | /run | /run/* | /tmp | /tmp/* | "${home}" | "${home}"/* | /workspace | /workspace/*) ;;
        /var | /var/lib) [[ "${kind}" == C ]] || changes+=("${kind} ${path}") ;;
        *) changes+=("${kind} ${path}") ;;
    esac
done <<<"${diff_out}"
((${#changes[@]} == 0)) || fail "the container changed files outside /run, /tmp and the two volumes:" "${changes[@]}"
docker rm --force --volumes "${fresh}" >/dev/null
current="${a}"
ok STATELESS

# --- 8. LISA version (the setuid and secret scans are their own scripts) ---------------------
lock="$(toml_value "${root}/integrations/lisa/lisa.lock.toml" lisa version)"
# Where andromedad's preflight reads it (launch.rs `lisa_package`): runtime/
# installed by npm ci (T11 §4.2.1).
package="$(in_container cat /usr/lib/andromeda/lisa/node_modules/@oratis/lisa/package.json)" \
    || fail "cannot read /usr/lib/andromeda/lisa/node_modules/@oratis/lisa/package.json"
installed="$("${PYTHON}" -c 'import json, sys; print(json.loads(sys.argv[1])["version"])' "${package}")"
[[ "${installed}" == "${lock}" ]] || fail "LISA ${installed} is installed; lisa.lock.toml pins ${lock}"
ok LISA_VERSION "version=${installed}"

# --- 9. restart keeps the generation; the audit chain verifies ------------------------------
generation() {
    local out
    out="$(in_container andromeda --json gen list)" || fail "andromeda --json gen list failed"
    "${PYTHON}" -c 'import json, sys; print(json.loads(sys.argv[1])["current"])' "${out}" \
        || fail "andromeda --json gen list gave no current generation" "${out}"
}
before=''
restart_generation=no-gen-list-command
refused=0
if waiting DAEMON; then
    # The restart must log a refusal of its own.
    refused="$(step5 "${a}")" || fail "docker logs ${a} failed"
elif has_cli gen list; then
    if waiting GENERATIONS_ROUTE; then
        generations_route_waits
        restart_generation="$(why GENERATIONS_ROUTE no-generations-route)"
    else
        before="$(generation)"
    fi
fi
require "restart ${a}" docker restart "${a}" >/dev/null
wait_ready "${a}" "$(now)" "${refused}"
if waiting DAEMON; then
    pending_item RESTART_GENERATION "$(why DAEMON no-andromedad)"
    pending_item AUDIT_VERIFY "$(why DAEMON no-andromedad)"
else
    if [[ -n "${before}" ]]; then
        after="$(generation)"
        [[ "${after}" == "${before}" ]] || fail "the current generation was ${before} before the restart and is ${after} after it"
    else
        pending_item RESTART_GENERATION "${restart_generation}"
    fi
    if has_cli audit verify; then
        in_container andromeda audit verify >/dev/null || fail "andromeda audit verify failed after the restart"
    else
        pending_item AUDIT_VERIFY "no-audit-verify-command"
    fi
fi
ok RESTART "generation=${before:-pending}"

# --- andromeda doctor (T10-6) -----------------------------------------------------------
# A hard check in both states: the report is JSON whatever the outcome, and
# the exit status says which branch it took (F06 §3.1, F06-A13).
doctor_status=0
report="$(in_container andromeda --json doctor)" || doctor_status=$?
if waiting DAEMON; then
    doctor_mode=offline
else
    doctor_mode=online
fi
# What closes LISA's owner port, as T07 reports it (Q3, release item 36):
# `nft`, `landlock_port` or `none`; `unreported` when the posture has no
# such field (an andromedad before it) or cannot be read.
owner_isolation=unreported
if [[ "${doctor_mode}" == online ]]; then
    owner_isolation="$(in_container curl -sS --max-time 10 --unix-socket "${run}/andromedad.sock" \
        http://localhost/v2/posture 2>/dev/null | "${PYTHON}" -c '
import json, sys
try:
    print((json.load(sys.stdin).get("explain") or {}).get("owner_isolation") or "unreported")
except (ValueError, AttributeError):
    print("unreported")')" || owner_isolation=unreported
fi
# The verdict, one line each: `problem: <text>` fails the item; `pending:
# <NAME> <reason>` goes through pending_item like every other pending check
# (#245 re-review), so a run with a pending doctor check is never OK.
verdict="$("${PYTHON}" - "${report}" "${doctor_status}" "${doctor_mode}" "${owner_isolation}" <<'PY'
import json, sys
# Checks doctor may skip in a running container, each with what lands it
# (#245 review): a skip of anything else fails, and so does an entry that
# no longer skips, so no entry outlives its step. The posture is served
# since startup step 7 (T07-9, T07-10): its checks are hard ones.
PENDING_SKIPS = {
    "sandbox": "T04-6:spawner-not-reported",
    "approvals": "T04-3:health-approvals-null",
    "disk": "T04-3:health-disk-null",
}
# Posture checks that fail in a default container until a step lands, the
# same way: a failure of anything else fails, and so does an entry that no
# longer fails. Tool processes reach the LISA web server on the loopback
# (T07 reports it) until T11-10 hardens it. Without CAP_NET_ADMIN egress is
# cooperative now that the egress proxy runs (T06 §4.9.3): posture.egress
# warns, and a failure of it fails.
PENDING_FAILS = {
    "posture.lisa_web": "T11-10:lisa-web-loopback-trusted",
}
# Unless something closes the LISA owner port for the tools the executor
# starts (Q3, release item 36: the packet filter, or the Landlock connect
# rule on a kernel with ABI 4 and seccomp): T07 then raises no
# lisa_web_loopback_trusted, and doctor reads explain.owner_isolation
# (T10-6, #458) and passes the check, so nothing is pending.
if sys.argv[4] in ("nft", "landlock_port"):
    del PENDING_FAILS["posture.lisa_web"]
# Skips that are not a pending step: docker exec gives doctor no terminal.
ALLOWED_SKIPS = {"operator_tty"}
def problem(text):
    print("problem: " + text)
    sys.exit()
try:
    report = json.loads(sys.argv[1])
    checks = {check["name"]: check["status"] for check in report["checks"]}
except (ValueError, KeyError, TypeError):
    problem("the answer is not doctor's JSON report")
status, mode = int(sys.argv[2]), sys.argv[3]
if mode == "offline":
    # No andromedad yet: the offline branch, with what it found locally.
    offline = report.get("offline") or {}
    if status != 3 or checks.get("daemon") != "fail" or "offline" not in report:
        problem(f"without andromedad, expected exit 3 and the offline report; got exit {status}")
    elif offline.get("socket_exists") is not False:
        problem("the offline report says the control socket exists")
    elif (offline.get("andromedad_check") or {}).get("exit_code") != 0:
        problem("andromedad --check did not pass: " + json.dumps(offline.get("andromedad_check")))
    elif offline.get("startup_failure") is not None:
        problem("a start failed: " + json.dumps(offline.get("startup_failure")))
else:
    passed = [name for name in ("daemon", "api_version", "identity") if checks.get(name) != "pass"]
    failed = sorted(name for name, state in checks.items()
                    if state == "fail" and name not in PENDING_FAILS)
    skipped = sorted(name for name, state in checks.items() if state == "skip")
    unexplained = [name for name in skipped if name not in PENDING_SKIPS and name not in ALLOWED_SKIPS]
    outlived = sorted(name for name in PENDING_SKIPS if checks.get(name) != "skip")
    no_longer_failing = sorted(name for name in PENDING_FAILS if checks.get(name) != "fail")
    if status not in (0, 8):
        problem(f"exit {status}, not 0 or 8")
    elif passed:
        problem("not passed: " + ", ".join(passed))
    elif checks.get("providers") != "fail":
        # GET /v2/models/providers is served (T05-12, #453): a new container
        # has no provider key, so doctor says so (ProvidersNoKey).
        problem("providers: a new container has no key, so expected fail; got "
                + str(checks.get("providers")))
    elif failed != ["providers"]:
        problem("failed: " + ", ".join(failed))
    elif unexplained:
        problem("skipped without a pending step: " + ", ".join(unexplained))
    elif outlived:
        problem("no longer skipped, clear PENDING_SKIPS: " + ", ".join(outlived))
    elif no_longer_failing:
        problem("no longer failing, clear PENDING_FAILS: " + ", ".join(no_longer_failing))
    pending = {**{name: PENDING_SKIPS[name] for name in skipped if name in PENDING_SKIPS},
               **PENDING_FAILS}
    for name in sorted(pending):
        print(f"pending: DOCTOR_{name.upper().replace('.', '_')} {pending[name]}")
PY
)"
problem="$(sed -n 's/^problem: //p' <<<"${verdict}")"
[[ -z "${problem}" ]] || fail "andromeda --json doctor: ${problem}" "exit ${doctor_status}" "${report}"
while read -r kind name reason; do
    if [[ "${kind}" == pending: ]]; then
        pending_item "${name}" "${reason}"
    fi
done <<<"${verdict}"
ok DOCTOR "status=${doctor_status}"

# --- a LISA typed by hand (T12 §4.2) ----------------------------------------------------
status=0
said="$(in_container lisa 2>&1)" || status=$?
((status == 2)) || fail "\`lisa\` in ${a} exited ${status}, expected 2: it must not start an unsupervised LISA" "${said}"
[[ "${said}" == *"andromeda chat"* ]] || fail "\`lisa\` does not say how to reach the supervised LISA" "${said}"
status=0
in_container test -e /root/.lisa || status=$?
((status == 1)) || fail "\`lisa\` made /root/.lisa, or it cannot be looked for (test exited ${status})"
said="$(in_container lisa --version 2>&1)" || fail "\`lisa --version\` failed" "${said}"
[[ "${said}" == *"${lock}"* ]] || fail "\`lisa --version\` does not name ${lock}" "${said}"
ok LISA_DIRECT "version=${lock}"

# --- reaching LISA from the host (T10 §4.6.12) ------------------------------------------
# What a forwarder (`socat … EXEC:'docker exec -i <container> andromeda chat
# pipe'`) does for each of the browser's connections. Its input stays open
# until the answer has ended, as a browser's does: LISA drops a client that
# closes its side first.
CHAT_CLIENT='
import subprocess, sys, threading

pipe = ["docker", "exec", "-i", sys.argv[1], "andromeda", "chat", "pipe"]


def connection(what, request, close_first=False):
    child = subprocess.Popen(pipe, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    late = threading.Timer(30, child.kill)
    late.start()
    try:
        if close_first:
            child.stdin.close()
        else:
            child.stdin.write(request)
            child.stdin.flush()
        answer = child.stdout.read()
        status = child.wait()
    except BrokenPipeError:
        answer, status = b"", child.wait()
    finally:
        late.cancel()
    if status != 0:
        sys.exit(f"{what}: chat pipe exited {status} (-9: not over within 30 s) after {answer[:200]!r}")
    return answer


def get(host):
    answer = connection(f"GET / as {host}", f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    return answer.split(b"\r\n", 1)[0].decode(errors="replace"), answer


status, page = get("127.0.0.1:5757")
if not status.startswith("HTTP/1.1 200") or b"<html" not in page.lower():
    sys.exit(f"her page did not come back: {status!r}, {page[-200:]!r}")
status, _ = get("rebound.example")
if not status.startswith("HTTP/1.1 403"):
    sys.exit(f"a request naming another host was answered {status!r}, not 403")
connection("a connection closed with nothing said", b"", close_first=True)
print(len(page))
'
if waiting DAEMON; then
    pending_item CHAT "$(why DAEMON no-andromedad)"
else
    t0="$(now)"
    while :; do
        status=0
        said="$(in_container andromeda chat 2>&1)" || status=$?
        # 1: LISA is not ready yet. Anything else will not change by waiting.
        if ((status != 1)) || ! at_most "$(since "${t0}")" "${LISA_READY_SECONDS}"; then
            break
        fi
        sleep 1
    done
    ((status == 0)) || fail "\`andromeda chat\` exited ${status} (LISA has ${LISA_READY_SECONDS}s to be ready)" "${said}"
    [[ "${said}" == *"andromeda chat pipe"* ]] || fail "\`andromeda chat\` does not say what to run on the host" "${said}"
    chat_seconds="$(since "${t0}")"
    page_bytes="$("${PYTHON}" -c "${CHAT_CLIENT}" "${a}" 2>&1)" || fail "LISA is not reached through \`andromeda chat pipe\`" "${page_bytes}"
    left="$(in_container ps -eo args=)" || fail "ps failed in ${a}" "${left}"
    [[ "${left}" != *"chat pipe"* ]] || fail "a \`chat pipe\` outlived its connection" "${left}"
    for account in agent lisa; do
        status=0
        said="$(docker exec -i -u "${account}" "${a}" andromeda chat pipe </dev/null 2>/dev/null)" || status=$?
        [[ "${status}:${said}" == 4: ]] \
            || fail "\`andromeda chat pipe\` as ${account} exited ${status}, expected 4 and no output" "${said}"
    done
    ok CHAT "seconds=${chat_seconds} page_bytes=${page_bytes}"
fi

# --- 10. stop ---------------------------------------------------------------------------
stops() { # how often daemon.stopping occurs in the audit query's answer
    local out
    out="$(in_container andromeda --json audit query --kind daemon.stopping)" \
        || fail "andromeda --json audit query --kind daemon.stopping failed"
    "${PYTHON}" -c 'import sys; print(sys.argv[1].count("daemon.stopping"))' "${out}"
}
before=''
if waiting DAEMON; then
    # Still no andromedad after the restart and everything above.
    daemon_absent "${a}" "before the stop"
elif has_cli audit query; then
    before="$(stops)"
fi
t0="$(now)"
require "stop ${a}" docker stop "${a}" >/dev/null
seconds="$(since "${t0}")"
code="$(docker inspect --format '{{.State.ExitCode}}' "${a}")"
at_most "${seconds}" "${STOP_SECONDS}" || fail "docker stop took ${seconds}s (limit ${STOP_SECONDS}s)"
if waiting DAEMON; then
    # andromedad never ran: andromeda-init exits 128 + TERM (T04 §4.11), so
    # 143; anything else hides another failure. Exit 0 waits for step 5.
    [[ "${code}" == 143 ]] || fail "the container exited with status ${code} on docker stop" \
        "while andromedad never runs, andromeda-init exits 143 (128 + TERM, T04 §4.11)"
    pending_item STOP_EXIT "$(why DAEMON no-andromedad)"
else
    [[ "${code}" == 0 ]] || fail "the container exited with status ${code} on docker stop"
fi
if [[ -n "${before}" ]]; then
    require "start ${a} again" docker start "${a}" >/dev/null
    wait_ready "${a}" "$(now)"
    after="$(stops)"
    ((after > before)) || fail "no new daemon.stopping record in the audit log (${before} before the stop, ${after} after)"
elif waiting DAEMON; then
    pending_item STOP_AUDIT "$(why DAEMON no-andromedad)"
else
    pending_item STOP_AUDIT "no-audit-query-command"
fi
ok STOP "seconds=${seconds}"

# --- 11. an [[apt]] package outlives the root filesystem (T12 §4.12) ----------------------------
# The change goes through the control socket, by the Python in the image. The
# CLI's `andromeda change` (T10-13, #303) is not a drop-in: `change propose
# --from DIR` sends a whole domain directory as puts and deletes against the
# current generation's effective content, so adding one file would mean
# rebuilding the whole andromeda domain (factory layer and overlay) here; the
# socket call puts exactly packages.toml and reads the record (state,
# decision, validation, result) as JSON in one process.
#
# DOCTOR's hard check requires full principal separation, and under it the
# operator's own change is allowed outright (T02 §4.10 row 3): proposed
# `approved`, applied with no approval. A change that asks a person is not
# what this posture gives, so it fails here rather than being approved.
# The apply answers by the change's state first (an `awaiting_approval`
# change is refused 422 approval_required before the applier is looked at,
# T08-7 #378), so a 503 not_wired is seen only for an approved change.
# The Python prints one verdict line:
#   applied <generation> <validation finding codes, comma-separated, or ->
#                           applied and verified
#   asked <approval>        the change awaits a person's approval
#   no-package-step <part>  the apply of the approved change was refused 503
#                           not_wired (no applier, or none for packages)
#   problem <text>          anything else, an `applied` record whose
#                           result says `verified: false` included
APT_CHANGE='
import http.client, json, socket, sys

path, base, content = sys.argv[1], int(sys.argv[2]), sys.argv[3]


class Unix(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("andromeda", timeout=900)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(path)


def call(method, url, body=None):
    conn = Unix()
    data = None if body is None else json.dumps(body).encode()
    conn.request(method, url, body=data, headers={"content-type": "application/json"} if data else {})
    response = conn.getresponse()
    raw = response.read()
    try:
        return response.status, json.loads(raw) if raw else {}
    except ValueError:
        return response.status, {"body": raw[:200].decode(errors="replace")}


def say(*words):
    print(" ".join(str(w) for w in words))
    sys.exit(0)


def problem(what, status, doc):
    say("problem", f"{what} answered {status}: " + json.dumps(doc)[:400])


status, proposed = call("POST", "/v2/changes", {
    "base_generation": base,
    "title": "test-container-boot: an apt package",
    "rationale": "T12 6.2 item 11",
    "operations": [{"op": "put", "domain": "andromeda", "path": "packages.toml",
                    "mode": "0644", "content_b64": content}],
})
# The record comes as {"change": {...}} (the route wraps it).
change = proposed.get("change", proposed) if isinstance(proposed, dict) else {}
if status not in (200, 201) or change.get("state") not in ("awaiting_approval", "approved"):
    problem("POST /v2/changes", status, proposed)
if change["state"] == "awaiting_approval":
    say("asked", (change.get("decision") or {}).get("approval") or "-")
change_id = change["id"]
apply = f"/v2/changes/{change_id}/apply"
status, answer = call("POST", apply, {"expected_digest": change["digest"]})
details = answer.get("details") or {}
if status == 503 and answer.get("error") == "apply_unavailable" and details.get("reason") == "not_wired":
    say("no-package-step", details.get("part", "applier"))
record = answer.get("change") or {}
if status != 200 or record.get("state") != "applied":
    problem(f"POST {apply}", status, answer)
result = record.get("result") or {}
# Applied, but its generation stayed current unverified (verification_unrecovered).
if result.get("verified") is False:
    made, code, message = result.get("generation"), result.get("code"), result.get("message")
    say("problem", f"POST {apply} applied generation {made} unverified ({code}): {message}")
codes = [f["code"] for f in (record.get("validation") or {}).get("findings", [])]
say("applied", result["generation"], ",".join(codes) or "-")
'
# installed <container>: dpkg has ${APT_PACKAGE} installed there.
installed() {
    [[ "$(docker exec "$1" dpkg-query -W -f '${Status}' "${APT_PACKAGE}" 2>/dev/null)" == "install ok installed" ]]
}
# replayed <container> <build id> <installed|kept>: andromeda-init's report of
# this start (packages-apply.json, T12 §4.12, written at every start) names the
# image, failed nothing, and either installed ${APT_PACKAGE} (missing at this
# start) or did not (dpkg had it already: the root filesystem kept it).
replayed() {
    local report what="this start's install of ${APT_PACKAGE}"
    [[ "$3" == kept ]] && what="this start finding ${APT_PACKAGE} already installed (the root filesystem kept it)"
    report="$(docker exec "$1" cat "${run}/packages-apply.json")" \
        || fail "andromeda-init wrote no ${run}/packages-apply.json in $1"
    "${PYTHON}" - "${report}" "$2" "${APT_PACKAGE}" "$3" <<'PY' || fail "andromeda-init's report in $1 does not show ${what}" "${report}"
import json, sys
report, build_id, package, how = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
listed = package in report.get("installed", [])
sys.exit(not (report.get("build_id") == build_id and not report.get("failed")
              and listed == (how == "installed")))
PY
}
build_id() { # <container>: image.json's build_id (T12 §4.6)
    docker exec "$1" "${PYTHON_IN_IMAGE}" -c 'import json; print(json.load(open("/usr/lib/andromeda/image.json"))["build_id"])' \
        || fail "cannot read the build id in $1"
}
readonly PYTHON_IN_IMAGE=/usr/bin/python3

# apt_packages: item 11 once andromedad runs.
apt_packages() {
    local base manifest content verdict kind detail findings made at image_id updated new_id b
    if [[ "$(docker inspect --format '{{.State.Running}}' "${a}")" != true ]]; then
        require "start ${a} for item 11" docker start "${a}" >/dev/null
        wait_ready "${a}" "$(now)"
    fi
    current="${a}"
    installed "${a}" && fail "${APT_PACKAGE} is installed before item 11's change: pick a package the image does not have"
    base="$(in_container cat "${home}/generations/current")" || fail "cannot read ${home}/generations/current"
    manifest=''
    if in_container test -e "${home}/harness/packages.toml"; then
        manifest="$(in_container cat "${home}/harness/packages.toml")" || fail "cannot read ${home}/harness/packages.toml"
    fi
    content="$("${PYTHON}" - "${manifest}" "${APT_PACKAGE}" <<'PY'
import base64, sys, tomllib
manifest, package = sys.argv[1], sys.argv[2]
if any(entry.get("name") == package for entry in tomllib.loads(manifest or "").get("apt", [])):
    sys.exit(f"packages.toml already lists {package}")
text = (manifest.rstrip("\n") + "\n\n" if manifest.strip() else "schema = 1\n\n") + f'[[apt]]\nname = "{package}"\n'
print(base64.b64encode(text.encode()).decode())
PY
    )" || fail "cannot make item 11's packages.toml" "${manifest}"
    verdict="$(docker exec -i "${a}" "${PYTHON_IN_IMAGE}" - "${run}/andromedad.sock" "${base}" "${content}" <<<"${APT_CHANGE}")" \
        || fail "item 11's change could not be made through the control socket" "${verdict:-}"
    read -r kind detail findings <<<"${verdict}"
    case "${kind}" in
        no-package-step)
            waiting PACKAGE_STEP || fail "an apply of the package change answered 503 not_wired (${detail}): andromedad has no package step"
            pending_item APT_PACKAGES "$(why PACKAGE_STEP "no-package-step:${detail}")"
            ;;
        asked)
            fail "item 11's change asks a person (approval ${detail}): under the full principal separation DOCTOR requires, T02 §4.10 row 3 allows the operator's own change outright" \
                "If T02 now asks, item 11 must approve the change (andromeda approvals) before applying it."
            ;;
        applied)
            ! waiting PACKAGE_STEP || fail "the package change applied, yet WAITING_PACKAGE_STEP is set" \
                "If ${WAITING_PACKAGE_STEP} has landed, clear WAITING_PACKAGE_STEP in tests/images/test-container-boot.sh."
            made="${detail}"
            image_id="$(build_id "${a}")"
            # Where the package went in. With the package channel available
            # (as in CI, where the egress proxy runs) the package step installs
            # at apply time and packages.present verified it; otherwise the
            # change leaves it for the next start (package_next_start).
            if installed "${a}"; then at=apply; else at=restart; fi
            # The validation said which it would be: package_next_start when
            # the channel is unavailable. A package step that defers with the
            # channel there (or installs while saying it would not) fails here,
            # though the restart and container b would install it all the same.
            local due=apply have='have no' did='installed it'
            if [[ ",${findings}," == *,package_next_start,* ]]; then due=restart have=have; fi
            [[ "${at}" == apply ]] || did='did not install it'
            [[ "${at}" == "${due}" ]] || fail "item 11's package was installed at ${at} (the apply ${did}), yet its validation findings (${findings}) ${have} package_next_start, which says ${due}" \
                "Legitimate only if the package channel changed between the propose (whose validation the findings are) and the apply; otherwise the package step does not do what the validation said."
            require "restart ${a} for item 11" docker restart "${a}" >/dev/null
            ready_limit="${APT_READY_SECONDS}"
            wait_ready "${a}" "$(now)"
            installed "${a}" || fail "${APT_PACKAGE} is not installed after the restart (generation ${made}, installed at ${at})"
            if [[ "${at}" == apply ]]; then
                # Installed at apply time: the restart proves only that the root
                # filesystem survived `docker restart`; andromeda-init found
                # nothing missing. Its reinstall is container b's to prove.
                replayed "${a}" "${image_id}" kept
            else
                # Left for the next start: this start's andromeda-init installed it.
                replayed "${a}" "${image_id}" installed
            fi
            # An image of a different BUILD_ID on the same volumes: its root
            # filesystem never had the package, so this start installed it.
            # This is what proves andromeda-init reinstalls [[apt]] packages.
            updated="${prefix}-updated"
            new_id="${image_id}-item11-$$"
            image_track_image "${updated}"
            require "build ${updated} (BUILD_ID ${new_id})" docker build --quiet --network none \
                --build-arg "BASE=${image}" --build-arg "BUILD_ID=${new_id}" -t "${updated}" - >/dev/null <<'EOF'
ARG BASE
FROM ${BASE}
ARG BUILD_ID
RUN /usr/bin/python3 -c 'import json, sys; p = "/usr/lib/andromeda/image.json"; d = json.load(open(p)); d["build_id"] = sys.argv[1]; json.dump(d, open(p, "w"))' "${BUILD_ID}"
LABEL io.andromeda.build-id="${BUILD_ID}"
EOF
            if [[ "$(docker run --rm --network none --entrypoint dpkg-query "${updated}" -W -f '${Status}' "${APT_PACKAGE}" 2>/dev/null)" == "install ok installed" ]]; then
                fail "${updated} already has ${APT_PACKAGE}: the image change would prove nothing"
            fi
            require "stop ${a} for item 11" docker stop "${a}" >/dev/null
            b="${prefix}-b"
            run_image="${updated}"
            start "${b}" -v "${prefix}-a-state:${home}" -v "${prefix}-a-ws:/workspace"
            run_image=''
            wait_ready "${b}" "$(now)"
            ready_limit="${READY_SECONDS}"
            [[ "$(build_id "${b}")" == "${new_id}" ]] || fail "${b} does not run the image of BUILD_ID ${new_id}"
            installed "${b}" || fail "${APT_PACKAGE} is not installed after starting ${updated} on the same volumes"
            replayed "${b}" "${new_id}" installed
            docker rm --force "${b}" >/dev/null
            ok APT_PACKAGES "package=${APT_PACKAGE} generation=${made} asked=no installed_at=${at} findings=${findings}"
            ;;
        problem) fail "item 11's change failed: ${verdict#problem }" ;;
        *) fail "item 11's change gave no verdict" "${verdict}" ;;
    esac
}
if waiting DAEMON; then
    pending_item APT_PACKAGES "$(why DAEMON no-andromedad)"
else
    apt_packages
fi

if ((${#pending[@]} > 0)); then
    # Never OK while anything is pending: the _PENDING lines say which and why.
    echo "ANDROMEDA_TEST_CONTAINER_BOOT_PARTIAL image=${image} pending=$(IFS=,; echo "${pending[*]}")"
else
    echo "ANDROMEDA_TEST_CONTAINER_BOOT_OK image=${image} pending=none"
fi

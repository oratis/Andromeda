#!/usr/bin/env bash
# Weekly live check of one model provider (T17 §4.8.4, providers-live.yml).
#
#     PROVIDER_KEY=… tests/acceptance/providers-live.sh --provider anthropic \
#         [--image REF] [--shapes-bin PATH] [--out DIR]
#
# Without PROVIDER_KEY the provider is reported "not configured" and the
# script succeeds (Q13: no test keys yet). With a key:
#
# 1. Probe: one streamed request that must call the `bash` tool and one
#    plain request, sent straight to the provider with curl. The key reaches
#    curl only through a config on stdin, never argv or the environment.
#    Only the field paths of the responses are kept and compared with
#    tests/mock-upstream/shapes/ (drift is a warning for a human to act on;
#    a failed request or a missing tool call fails the run). Raw responses
#    stay in a private temporary directory that is removed on exit.
# 2. With --image: the key is entered into a fresh container through
#    `andromeda keys add <p> --stdin` and forgotten, and one LISA turn is
#    run through the gateway. This needs `andromeda keys add` in the image
#    (T10-5, with the T05-3 secret endpoints) and a real `lisa_turn` (T11,
#    which also defines `lisa_turn_ready`). Until both exist the phase is
#    reported "pending": a `pending` record (not `ok`), a `::warning`, exit 0,
#    and the key is never entered anywhere.
#
# Test-only options run the probe against the mock upstream: --connect-to
# ADDR:PORT (curl --connect-to for the provider's host), --cacert FILE,
# --model-stream M and --model-plain M (the mock picks scenarios by model).
#
# Never run with `set -x`: the key would be printed.
set -euo pipefail
umask 077
# Out of the environment before anything else runs.
key=${PROVIDER_KEY:-}
unset PROVIDER_KEY

readonly DEADLINE_SECONDS=1200
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ROOT
# shellcheck source=tests/lib/report.sh
. "${ROOT}/tests/lib/report.sh"
# The part of G-D1 this script is (tests/acceptance/gates.toml).
readonly GATE=${ANDROMEDA_GATE:-G-D1/live}

provider='' image='' connect_to='' cacert='' model_stream='' model_plain=''
shapes_bin="${ANDROMEDA_SHAPES_BIN:-${ROOT}/target/debug/andromeda-provider-shapes}"
out="${ANDROMEDA_REPORT_DIR:-${PWD}/providers-live-report}"
usage() {
    echo "usage: $0 --provider P [--image REF] [--shapes-bin PATH] [--out DIR]" >&2
    exit 2
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --provider) provider=${2:-}; shift 2 ;;
        --image) image=${2:-}; shift 2 ;;
        --shapes-bin) shapes_bin=${2:-}; shift 2 ;;
        --out) out=${2:-}; shift 2 ;;
        --connect-to) connect_to=${2:-}; shift 2 ;;
        --cacert) cacert=${2:-}; shift 2 ;;
        --model-stream) model_stream=${2:-}; shift 2 ;;
        --model-plain) model_plain=${2:-}; shift 2 ;;
        *) usage ;;
    esac
done
[[ "$provider" =~ ^[a-z0-9_-]+$ ]] || usage
mkdir -p "$out"
ANDROMEDA_REPORT_JSON="${out}/report.json"
export ANDROMEDA_REPORT_JSON

summary() {
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        printf '%s\n' "$*" >>"$GITHUB_STEP_SUMMARY"
    fi
    printf '%s\n' "$*"
}

if [[ -z "$key" ]]; then
    summary "providers-live ${provider}: 未配置 (no test key in the providers-live environment)"
    echo "::notice title=providers-live ${provider}::未配置: no test key in the providers-live environment; nothing was sent"
    report_skip "$GATE" reason=not_configured "provider=${provider}"
    exit 0
fi
# The key goes into a curl config line in double quotes, and into a bash
# replacement where `&` is special: refuse anything unusual.
key_shape='^[A-Za-z0-9._~+/=:-]+$'
if [[ ! "$key" =~ $key_shape ]]; then
    report_fail "$GATE" "provider=${provider}" reason=key-has-unexpected-characters || true
    exit 1
fi

work="$(mktemp -d)"
container=''
cleanup() {
    rm -rf "$work"
    if [[ -n "$container" ]]; then
        andromeda_stop "$container"
    fi
}
trap cleanup EXIT

fail() {
    summary "providers-live ${provider}: FAIL $1"
    report_fail "$GATE" "provider=${provider}" "reason=$1" || true
    exit 1
}

plan_args=(plan --provider "$provider"
    --catalogue "${ROOT}/crates/andromeda-gateway/builtin/providers.toml"
    --live "${ROOT}/tests/acceptance/providers-live.toml" --out "$work")
if [[ -n "$model_stream" ]]; then plan_args+=(--model-stream "$model_stream"); fi
if [[ -n "$model_plain" ]]; then plan_args+=(--model-plain "$model_plain"); fi
plan="$("$shapes_bin" "${plan_args[@]}")" || fail plan
family='' host='' port='' auth_header='' auth_template='' url_stream='' url_plain='' extra_header=''
while IFS='=' read -r name value; do
    case "$name" in
        family) family=$value ;;
        host) host=$value ;;
        port) port=$value ;;
        auth_header) auth_header=$value ;;
        auth_template) auth_template=$value ;;
        url_stream) url_stream=$value ;;
        url_plain) url_plain=$value ;;
        extra_header) extra_header=$value ;;
        *) fail "unexpected-plan-line" ;;
    esac
done <<<"$plan"

# post <url> <body file> <response file>: prints the HTTP status.
post() {
    local url=$1 body=$2 response=$3
    {
        printf 'url = "%s"\n' "$url"
        printf 'header = "%s: %s"\n' "$auth_header" "${auth_template/"{secret}"/$key}"
        printf 'header = "content-type: application/json"\n'
        if [[ -n "$extra_header" ]]; then printf 'header = "%s"\n' "$extra_header"; fi
        if [[ -n "$connect_to" ]]; then printf 'connect-to = "%s:%s:%s"\n' "$host" "$port" "$connect_to"; fi
        if [[ -n "$cacert" ]]; then printf 'cacert = "%s"\n' "$cacert"; fi
    } | curl --config - --silent --show-error --request POST --max-time 120 \
        --data-binary "@${body}" --output "$response" --write-out '%{http_code}'
}

# Phase 1: probe the provider directly.
status="$(post "$url_stream" "${work}/stream.json" "${work}/stream.out")" || fail "stream-request-failed"
[[ "$status" == 2?? ]] || fail "stream-status-${status}"
status="$(post "$url_plain" "${work}/plain.json" "${work}/plain.out")" || fail "plain-request-failed"
[[ "$status" == 2?? ]] || fail "plain-status-${status}"
grep -Eq '"name" *: *"bash"' "${work}/stream.out" || fail "no-tool-call"
# A streamed answer must end the way the family ends a complete one.
case "$family" in
    anthropic) end_marker='"type" *: *"message_stop"' ;;
    openai) end_marker='^data: \[DONE\]' ;;
    gemini) end_marker='"finishReason" *: *"[A-Z_]+"' ;;
    *) fail "unknown-family" ;;
esac
grep -Eq "$end_marker" "${work}/stream.out" || fail "stream-not-finished"

shapes=ok
compare_status=0
"$shapes_bin" compare --family "$family" --shapes-dir "${ROOT}/tests/mock-upstream/shapes" \
    "${work}/stream.out" "${work}/plain.out" >"${out}/shapes-${provider}.json" || compare_status=$?
case "$compare_status" in
    0) ;;
    1)
        shapes=drift
        echo "::warning title=providers-live ${provider}::the responses have fields tests/mock-upstream/shapes/${family}.json lacks; see shapes-${provider}.json"
        ;;
    *) fail "shape-compare" ;;
esac
# A 2xx answer can still carry an error (OpenRouter-style bodies, in-stream
# error events); `error` is a known kind, so it is not drift: fail on it.
python3 - "${out}/shapes-${provider}.json" <<'PY' || fail "error-in-response"
import json, sys
kinds = json.load(open(sys.argv[1]))["diff"]["kinds"]
sys.exit(1 if "error" in kinds else 0)
PY

((SECONDS < DEADLINE_SECONDS)) || fail deadline

# Phase 2: through Andromeda.
#
# The one exception to the isolated test network (T17 §4.8.4, decided
# 2026-12-06): this job's container may reach the provider's API host,
# and nothing else, through a host-pinned relay; never in an acceptance
# gate. The relay (`andromeda_live_egress`) lands with the first runnable
# phase 2; until it, `keys add` (T10-5) and `lisa_turn` (T11) exist, the
# phase is skipped as pending without entering the key.
andromeda=skipped
if [[ -n "$image" ]]; then
    # shellcheck source=tests/lib/lisa.sh
    . "${ROOT}/tests/lib/lisa.sh"
    # Before the checks: the relay will most likely live in container.sh.
    # shellcheck source=tests/lib/container.sh
    . "${ROOT}/tests/lib/container.sh"
    missing=()
    # Only the CLI's own argument parser runs: no network, no daemon, no
    # key. Exit 2 with clap's "unrecognized subcommand" is the one answer
    # that means "not built yet"; anything else is a broken image.
    probe_status=0
    probe_output=$(docker run --rm --pull never --network none --entrypoint /usr/bin/andromeda \
        "$image" keys add --help 2>&1) || probe_status=$?
    if ((probe_status == 2)) && [[ "$probe_output" == *"unrecognized subcommand"* ]]; then
        missing+=(keys-add)
    elif ((probe_status != 0)); then
        fail "keys-probe-${probe_status}"
    fi
    if ! declare -F lisa_turn_ready >/dev/null || ! lisa_turn_ready; then
        missing+=(lisa-turn)
    fi
    if ! declare -F andromeda_live_egress >/dev/null; then
        missing+=(live-egress)
    fi
    if ((${#missing[@]} > 0)); then
        key=''
        pending=$(IFS=,; printf '%s' "${missing[*]}")
        summary "providers-live ${provider}: probe ok, shapes ${shapes}, andromeda pending (not in this build yet: ${pending})"
        echo "::warning title=providers-live ${provider}::phase 2 (through Andromeda) did not run: ${pending} not available yet (T10-5, T11, T17); the key was not entered"
        report_skip "$GATE" reason=pending "provider=${provider}" probe=ok "shapes=${shapes}" \
            "missing=${pending}"
        exit 0
    fi
    container="andromeda-live-${provider}-$$"
    andromeda_live_egress "$container" "$image" "$provider" || fail "container-start"
    printf '%s' "$key" | docker exec -i "$container" /usr/bin/andromeda keys add "$provider" --stdin >/dev/null ||
        fail "keys-add"
    key=''
    # No andromeda_collect: logs and the audit hold conversation content,
    # and the report directory is uploaded.
    lisa_turn "$container" "List the files in the current directory with the bash tool." \
        --lisa-approvals approve ||
        fail "lisa-turn"
    andromeda=ok
fi
key=''
((SECONDS < DEADLINE_SECONDS)) || fail deadline

summary "providers-live ${provider}: probe ok, shapes ${shapes}, andromeda ${andromeda}"
report_ok "$GATE" "provider=${provider}" probe=ok "shapes=${shapes}" "andromeda=${andromeda}"

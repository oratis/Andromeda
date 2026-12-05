#!/usr/bin/env bash
# Start and drive an Andromeda container for acceptance scripts (T17 §4.4).
#
# Acceptance scripts work only through the CLI and LISA's public
# interfaces; they never read the state volume directly (adversarial
# scripts excepted, which act as `agent` on purpose).
#
# Source it with:
#     # shellcheck source=tests/lib/container.sh
#     . "$(dirname "${BASH_SOURCE[0]}")/../lib/container.sh"

if [[ -n "${ANDROMEDA_CONTAINER_SH_LOADED:-}" ]]; then
    return 0
fi
readonly ANDROMEDA_CONTAINER_SH_LOADED=1

ANDROMEDA_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly ANDROMEDA_LIB_DIR
# How long `andromeda_start` waits for `andromeda --quiet whoami`.
: "${ANDROMEDA_START_SECONDS:=120}"
# The built-in provider catalogue: `andromeda_mock_keys` enters a canary
# key for every https provider in it unless ANDROMEDA_MOCK_PROVIDERS
# names some (G-D1, G-D2).
: "${ANDROMEDA_PROVIDERS_TOML:=${ANDROMEDA_LIB_DIR}/../../crates/andromeda-gateway/builtin/providers.toml}"

# The [limits] of tests/footprint/budgets.toml as docker run flags.
andromeda_limit_flags() {
    python3 - "${ANDROMEDA_LIB_DIR}/../footprint/budgets.toml" <<'PY'
import sys, tomllib
limits = tomllib.load(open(sys.argv[1], "rb"))["limits"]
memory = limits["memory_bytes"]
print(f"--cpus {limits['cpus']} --memory {memory} --memory-swap {memory + limits['swap_bytes']}")
PY
}

# andromeda_start <name> <image> [--single-volume] [--network <network>]
# Two fresh volumes (state and workspace), or only the state volume with
# --single-volume; waits until the control interface answers.
andromeda_start() {
    local name=$1 image=$2
    shift 2
    local single=0 network=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --single-volume) single=1; shift ;;
            --network) network=(--network "${2:?--network needs a value}"); shift 2 ;;
            *) echo "andromeda_start: unknown option $1" >&2; return 2 ;;
        esac
    done
    local volumes=(-v "${name}-state:/var/lib/andromeda")
    if [[ "$single" -eq 0 ]]; then
        volumes+=(-v "${name}-workspace:/workspace")
    fi
    local limits
    read -r -a limits <<<"$(andromeda_limit_flags)"
    docker run -d --name "$name" "${limits[@]}" "${volumes[@]}" "${network[@]}" "$image" >/dev/null
    local deadline=$((SECONDS + ANDROMEDA_START_SECONDS))
    until docker exec "$name" /usr/bin/andromeda --quiet whoami >/dev/null 2>&1; do
        if [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" != true ]]; then
            echo "andromeda_start: container $name exited during startup" >&2
            docker logs "$name" >&2 || true
            return 1
        fi
        if ((SECONDS >= deadline)); then
            echo "andromeda_start: $name did not answer whoami within ${ANDROMEDA_START_SECONDS}s" >&2
            docker logs --tail 80 "$name" >&2 || true
            return 1
        fi
        sleep 1
    done
}

# andromeda_exec <name> [--user root|lisa|agent] -- <command…>
andromeda_exec() {
    local name=$1
    shift
    local user=root
    if [[ "${1:-}" == --user ]]; then
        user=${2:?--user needs a value}
        shift 2
    fi
    if [[ "${1:-}" == -- ]]; then
        shift
    fi
    local status=0
    docker exec --user "$user" "$name" "$@" || status=$?
    if [[ "$status" -ne 0 ]]; then
        printf 'andromeda_exec: %s as %s exited %d: %s\n' "$name" "$user" "$status" "$*" >&2
    fi
    return "$status"
}

# andromeda_mock_keys <name> <expected-keys.toml>
# One canary key per provider (sk-test-ANDROMEDA-CANARY-<random>), entered
# through the CLI without probing, and the expected-keys file the mock
# upstream checks requests against (`schema = 1`, `[keys]` by host name,
# T17 §4.3). Hosts come from the built-in catalogue.
andromeda_mock_keys() {
    local name=$1 expected=$2
    local pairs
    pairs="$(andromeda_mock_hosts)" || return 2
    local provider host key lines=()
    while read -r provider host; do
        key="sk-test-ANDROMEDA-CANARY-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
        printf '%s' "$key" | docker exec -i "$name" /usr/bin/andromeda keys add "$provider" --stdin --no-probe >/dev/null || return 1
        lines+=("$host $key")
    done <<<"$pairs"
    printf '%s\n' "${lines[@]}" | python3 -c '
import json, sys
out = ["schema = 1", "", "[keys]"]
for line in sys.stdin.read().splitlines():
    host, key = line.split(" ", 1)
    out.append(f"{json.dumps(host)} = {json.dumps(key)}")
sys.stdout.write("\n".join(out) + "\n")
' >"$expected"
}

# andromeda_mock_hosts: "<provider> <host>" for every https provider in the
# built-in catalogue, or for ANDROMEDA_MOCK_PROVIDERS when set.
andromeda_mock_hosts() {
    python3 - "$ANDROMEDA_PROVIDERS_TOML" "${ANDROMEDA_MOCK_PROVIDERS:-}" <<'PY'
import sys, tomllib
from urllib.parse import urlsplit
catalogue = tomllib.load(open(sys.argv[1], "rb"))["provider"]
hosts = {}
for entry in catalogue:
    url = urlsplit(entry["base_url"])
    if url.scheme == "https":
        hosts[entry["id"]] = url.hostname
wanted = sys.argv[2].split() or list(hosts)
unknown = [p for p in wanted if p not in hosts]
if unknown:
    sys.exit(f"andromeda_mock_hosts: no https provider {' '.join(unknown)} in {sys.argv[1]}")
for provider in wanted:
    print(provider, hosts[provider])
PY
}

# andromeda_collect <name> <directory> [mock control URL]
# Everything worth keeping for a failed (or passed) gate; never fails.
andromeda_collect() {
    local name=$1 dir=$2 mock=${3:-}
    mkdir -p "$dir"
    docker logs "$name" >"$dir/docker.log" 2>&1 || true
    docker exec "$name" /usr/bin/andromeda doctor --json >"$dir/doctor.json" 2>&1 || true
    docker exec "$name" /usr/bin/andromeda audit export >"$dir/audit.jsonl" 2>&1 || true
    docker cp "$name:/var/lib/andromeda/logs" "$dir/logs" >/dev/null 2>&1 || true
    if [[ -n "$mock" ]]; then
        curl --silent --show-error --max-time 10 "$mock/_mock/requests" >"$dir/mock-requests.json" 2>&1 || true
    fi
}

# andromeda_stop <name>: remove the container and its volumes.
andromeda_stop() {
    local name=$1
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm "${name}-state" "${name}-workspace" >/dev/null 2>&1 || true
}

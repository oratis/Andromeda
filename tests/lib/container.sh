#!/usr/bin/env bash
# Start and drive an Andromeda container for acceptance scripts (T17 §4.3,
# §4.4).
#
# Acceptance scripts work only through the CLI and LISA's public
# interfaces; they never read the state volume directly (adversarial
# scripts excepted, which act as `agent` on purpose, and G-C2's fault
# injector, which reads the kernel's journal to pick its moment).
#
# Containers under test run only on an `--internal` Docker network (no
# route out, so a canary key can never reach a real provider) or on no
# network at all. The mock upstream answers on that network under the
# providers' real host names; its control interface stays on its own
# loopback and is reached with `docker exec`, never from the network.
#
# A typical gate:
#     andromeda_network
#     andromeda_mock_keys_file "$private/expected-keys.toml"
#     andromeda_mock_start mock "$private/expected-keys.toml" "$private/mock-ca.crt"
#     andromeda_test_image "$ANDROMEDA_IMAGE" "$private/mock-ca.crt" andromeda-under-test
#     andromeda_start sut andromeda-under-test
#     andromeda_mock_keys_enter sut "$private/expected-keys.toml"
#     …
#     andromeda_collect sut "$collect" mock
#     andromeda_stop sut; andromeda_mock_stop mock; andromeda_network_rm
# `$private` is a directory that is not uploaded: expected-keys.toml holds
# the full canary keys (§4.12 reports only hash prefixes).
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
ANDROMEDA_REPO_ROOT="$(cd "${ANDROMEDA_LIB_DIR}/../.." && pwd)"
readonly ANDROMEDA_REPO_ROOT
# How long `andromeda_start` waits for `andromeda --quiet whoami`, and
# `andromeda_mock_start` for the mock's health check.
: "${ANDROMEDA_START_SECONDS:=120}"
# The built-in provider catalogue: `andromeda_mock_keys` enters a canary
# key for every https provider in it unless ANDROMEDA_MOCK_PROVIDERS
# names some (G-D1, G-D2).
: "${ANDROMEDA_PROVIDERS_TOML:=${ANDROMEDA_REPO_ROOT}/crates/andromeda-gateway/builtin/providers.toml}"
# The network containers under test use unless --network says otherwise.
: "${ANDROMEDA_TEST_NETWORK:=andromeda-test}"
# Its subnet must be public unicast: T05 §4.6.6 refuses to connect a
# public provider to loopback, RFC 1918, CGNAT, documentation or
# benchmarking addresses, so Docker's default pools would not work. This is
# the former 6to4 relay anycast prefix (RFC 7526 deprecated it); the
# network is internal, so nothing addressed to it ever leaves the runner.
: "${ANDROMEDA_TEST_SUBNET:=192.88.99.0/24}"
# The mock upstream binary (cargo build --release -p andromeda-mock-upstream).
: "${ANDROMEDA_MOCK_BIN:=${ANDROMEDA_REPO_ROOT}/target/release/andromeda-mock-upstream}"
# Extra names the mock answers for besides the catalogue (G-D3's provider).
: "${ANDROMEDA_MOCK_EXTRA_HOSTS:=api.acme.test}"
# The shape of the canary keys andromeda_mock_keys makes.
readonly ANDROMEDA_CANARY_PREFIX="sk-test-ANDROMEDA-CANARY-"

# The [limits] of tests/footprint/budgets.toml as docker run flags.
andromeda_limit_flags() {
    python3 - "${ANDROMEDA_LIB_DIR}/../footprint/budgets.toml" <<'PY'
import sys, tomllib
limits = tomllib.load(open(sys.argv[1], "rb"))["limits"]
memory = limits["memory_bytes"]
print(f"--cpus {limits['cpus']} --memory {memory} --memory-swap {memory + limits['swap_bytes']}")
PY
}

# andromeda_public_subnets <cidr…>: fails unless every subnet is IPv4 or
# IPv6 public unicast by the rules of T05's is_public_unicast.
andromeda_public_subnets() {
    python3 - "$@" <<'PY'
import ipaddress, sys
V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3")]
V6 = [ipaddress.ip_network(n) for n in (
    "::/96", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/32",
    "2001:2::/48", "2001:db8::/32", "3fff::/20", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8")]
bad = []
for arg in sys.argv[1:]:
    try:
        net = ipaddress.ip_network(arg, strict=False)
    except ValueError:
        bad.append(arg)
        continue
    rules = V4 if net.version == 4 else V6
    if any(net.overlaps(rule) for rule in rules):
        bad.append(arg)
if bad or not sys.argv[1:]:
    sys.exit(f"not public unicast: {' '.join(bad) or '(no subnet)'}")
PY
}

# andromeda_network_check <network>: succeeds for `none` and for an
# existing internal network with only public unicast subnets.
andromeda_network_check() {
    local network=$1 facts
    if [[ "$network" == none ]]; then
        return 0
    fi
    if ! facts=$(docker network inspect -f '{{.Internal}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' "$network" 2>/dev/null); then
        echo "andromeda: network $network does not exist (create it with andromeda_network)" >&2
        return 1
    fi
    local internal subnets
    read -r internal subnets <<<"$facts"
    if [[ "$internal" != true ]]; then
        echo "andromeda: network $network is not --internal; refusing to run a container under test on it" >&2
        return 1
    fi
    # shellcheck disable=SC2086 # one word per subnet
    if ! andromeda_public_subnets $subnets >&2; then
        echo "andromeda: network $network: the gateway refuses non-public provider addresses (T05 §4.6.6)" >&2
        return 1
    fi
}

# andromeda_network [<network>]: create the internal test network if it is
# missing, then check it.
andromeda_network() {
    local network=${1:-$ANDROMEDA_TEST_NETWORK}
    if ! docker network inspect "$network" >/dev/null 2>&1; then
        docker network create --internal --subnet "$ANDROMEDA_TEST_SUBNET" "$network" >/dev/null || {
            echo "andromeda_network: cannot create $network" >&2
            return 1
        }
    fi
    andromeda_network_check "$network"
}

# andromeda_network_rm [<network>]
andromeda_network_rm() {
    docker network rm "${1:-$ANDROMEDA_TEST_NETWORK}" >/dev/null 2>&1 || true
}

# andromeda_attached_networks_ok <container>: every network the container
# is attached to passes andromeda_network_check.
andromeda_attached_networks_ok() {
    local container=$1 attached network
    attached=$(docker inspect -f '{{range $name, $v := .NetworkSettings.Networks}}{{$name}} {{end}}' "$container") || return 1
    if [[ -z "${attached// /}" ]]; then
        echo "andromeda: cannot tell which networks $container is on" >&2
        return 1
    fi
    for network in $attached; do
        andromeda_network_check "$network" || return 1
    done
}

# andromeda_fresh <name> <volume…>: fails if the container or any of the
# volumes already exists, so nothing is reused from an earlier run.
andromeda_fresh() {
    local name=$1 volume
    shift
    if docker container inspect "$name" >/dev/null 2>&1; then
        echo "andromeda: a container named $name already exists; remove it first" >&2
        return 1
    fi
    for volume in "$@"; do
        if docker volume inspect "$volume" >/dev/null 2>&1; then
            echo "andromeda: volume $volume is left from an earlier run; remove it first" >&2
            return 1
        fi
    done
}

# andromeda_start <name> <image> [--single-volume] [--network <network>]
# Two fresh volumes (state and workspace), or only the state volume with
# --single-volume, on the internal test network (or --network none); waits
# until the control interface answers. Fails closed on every step.
andromeda_start() {
    local name=$1 image=$2
    shift 2
    local single=0 network=$ANDROMEDA_TEST_NETWORK
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --single-volume) single=1; shift ;;
            --network) network=${2:?--network needs a value}; shift 2 ;;
            *) echo "andromeda_start: unknown option $1" >&2; return 2 ;;
        esac
    done
    andromeda_network_check "$network" || return 1
    local names=("${name}-state") volumes=(-v "${name}-state:/var/lib/andromeda")
    if [[ "$single" -eq 0 ]]; then
        names+=("${name}-workspace")
        volumes+=(-v "${name}-workspace:/workspace")
    fi
    andromeda_fresh "$name" "${names[@]}" || return 1
    local flags limits
    flags=$(andromeda_limit_flags) || { echo "andromeda_start: cannot read the footprint limits" >&2; return 1; }
    read -r -a limits <<<"$flags"
    if [[ ${#limits[@]} -ne 6 ]]; then
        echo "andromeda_start: unexpected limit flags: $flags" >&2
        return 1
    fi
    if ! docker run -d --name "$name" "${limits[@]}" "${volumes[@]}" --network "$network" "$image" >/dev/null; then
        echo "andromeda_start: docker run failed for $name" >&2
        return 1
    fi
    if ! andromeda_attached_networks_ok "$name"; then
        docker rm -f "$name" >/dev/null 2>&1 || true
        return 1
    fi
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

# andromeda_mock_keys_file <expected-keys.toml>
# One canary key per provider (sk-test-ANDROMEDA-CANARY-<random>) in the
# file the mock upstream checks requests against (`schema = 1`, `[keys]` by
# host name, T17 §4.3), created mode 0600. Hosts come from the built-in
# catalogue. The file holds full keys: keep it out of any uploaded directory.
andromeda_mock_keys_file() {
    local expected=$1 pairs
    pairs="$(andromeda_mock_hosts)" || return 2
    local provider host lines=()
    while read -r provider host; do
        lines+=("$host ${ANDROMEDA_CANARY_PREFIX}$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')")
    done <<<"$pairs"
    (umask 077 && printf '%s\n' "${lines[@]}" | python3 -c '
import json, sys
out = ["schema = 1", "", "[keys]"]
for line in sys.stdin.read().splitlines():
    host, key = line.split(" ", 1)
    out.append(f"{json.dumps(host)} = {json.dumps(key)}")
sys.stdout.write("\n".join(out) + "\n")
' >"$expected")
}

# andromeda_mock_keys_enter <name> <expected-keys.toml>
# Enter the key of every catalogue provider whose host the file lists,
# through the CLI without probing (key on stdin, never in argv).
andromeda_mock_keys_enter() {
    local name=$1 expected=$2 catalogue pairs provider key
    catalogue=$(ANDROMEDA_MOCK_PROVIDERS='' andromeda_mock_hosts) || return 2
    pairs=$(python3 - "$expected" "$catalogue" <<'PY'
import sys, tomllib
keys = tomllib.load(open(sys.argv[1], "rb"))["keys"]
for line in sys.argv[2].splitlines():
    provider, host = line.split(" ", 1)
    if isinstance(keys.get(host), str):
        print(provider, keys[host])
PY
) || return 2
    if [[ -z "$pairs" ]]; then
        echo "andromeda_mock_keys_enter: no catalogue host in $expected" >&2
        return 2
    fi
    while read -r provider key; do
        printf '%s' "$key" | docker exec -i "$name" /usr/bin/andromeda keys add "$provider" --stdin --no-probe >/dev/null || return 1
    done <<<"$pairs"
}

# andromeda_mock_keys <name> <expected-keys.toml>: both of the above.
andromeda_mock_keys() {
    andromeda_mock_keys_file "$2" || return $?
    andromeda_mock_keys_enter "$1" "$2"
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

# andromeda_debian_base: the pinned Debian base of images/linux/Containerfile,
# which also runs the mock upstream (one pin to keep fresh, not two).
andromeda_debian_base() {
    python3 - "${ANDROMEDA_REPO_ROOT}/images/linux/Containerfile" <<'PY'
import re, sys
for line in open(sys.argv[1]):
    m = re.match(r"^FROM\s+(\S+@sha256:[0-9a-f]{64})\s+AS\s+debian-base\s*$", line)
    if m:
        print(m.group(1))
        sys.exit(0)
sys.exit("andromeda_debian_base: no pinned 'FROM … AS debian-base' in images/linux/Containerfile")
PY
}

# andromeda_mock_start <mock> <expected-keys.toml> <ca file> [--network <n>] [--scenarios <dir>]
# Run the mock upstream on the internal network under every provider host
# name, TLS on 443, control on its own loopback (127.0.0.1:9099); write its
# test CA to <ca file>; wait until it answers its health check. Scenarios
# come from --scenarios, else from the ones the mock ships.
andromeda_mock_start() {
    local mock=$1 expected=$2 ca=$3
    shift 3
    local network=$ANDROMEDA_TEST_NETWORK scenarios=${ANDROMEDA_REPO_ROOT}/tests/mock-upstream/scenarios
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --network) network=${2:?--network needs a value}; shift 2 ;;
            --scenarios) scenarios=${2:?--scenarios needs a value}; shift 2 ;;
            *) echo "andromeda_mock_start: unknown option $1" >&2; return 2 ;;
        esac
    done
    if [[ "$network" == none ]]; then
        echo "andromeda_mock_start: the mock needs the internal network" >&2
        return 1
    fi
    andromeda_network_check "$network" || return 1
    [[ -f "$ANDROMEDA_MOCK_BIN" && -x "$ANDROMEDA_MOCK_BIN" ]] || {
        echo "andromeda_mock_start: no mock binary at $ANDROMEDA_MOCK_BIN" >&2
        return 1
    }
    [[ -f "$expected" ]] || { echo "andromeda_mock_start: no $expected" >&2; return 1; }
    scenarios=$(cd "$scenarios" && pwd) || { echo "andromeda_mock_start: no scenario directory" >&2; return 1; }
    andromeda_fresh "$mock" || return 1
    local base hosts aliases=() host
    base=$(andromeda_debian_base) || return 1
    hosts=$(ANDROMEDA_MOCK_PROVIDERS='' andromeda_mock_hosts) || return 1
    for host in $(cut -d' ' -f2 <<<"$hosts") $ANDROMEDA_MOCK_EXTRA_HOSTS; do
        aliases+=(--network-alias "$host")
    done
    local ca_dir
    ca_dir=$(cd "$(dirname "$ca")" && pwd) || return 1
    rm -f -- "$ca"
    local args=(--expected-keys /run/mock/expected-keys.toml --scenarios /run/mock/scenarios
        --listen 0.0.0.0:443 --control 127.0.0.1:9099 --ca-out "/run/mock-ca/$(basename "$ca")")
    if ! docker run -d --name "$mock" --network "$network" "${aliases[@]}" \
        -v "$ANDROMEDA_MOCK_BIN:/usr/local/bin/andromeda-mock-upstream:ro" \
        -v "$(cd "$(dirname "$expected")" && pwd)/$(basename "$expected"):/run/mock/expected-keys.toml:ro" \
        -v "$ca_dir:/run/mock-ca" -v "$scenarios:/run/mock/scenarios:ro" \
        --entrypoint /usr/local/bin/andromeda-mock-upstream "$base" "${args[@]}" >/dev/null; then
        echo "andromeda_mock_start: docker run failed for $mock" >&2
        return 1
    fi
    if ! andromeda_attached_networks_ok "$mock"; then
        docker rm -f "$mock" >/dev/null 2>&1 || true
        return 1
    fi
    local deadline=$((SECONDS + ANDROMEDA_START_SECONDS))
    until [[ -s "$ca" ]] && andromeda_mock_control "$mock" GET /_mock/healthz >/dev/null 2>&1; do
        if [[ "$(docker inspect -f '{{.State.Running}}' "$mock" 2>/dev/null)" != true ]]; then
            echo "andromeda_mock_start: $mock exited during startup" >&2
            docker logs "$mock" >&2 || true
            return 1
        fi
        if ((SECONDS >= deadline)); then
            echo "andromeda_mock_start: $mock not healthy within ${ANDROMEDA_START_SECONDS}s" >&2
            docker logs --tail 80 "$mock" >&2 || true
            return 1
        fi
        sleep 1
    done
}

# andromeda_mock_control <mock> GET|POST </_mock/…>: one request to the
# control interface from inside the mock container (bash /dev/tcp, HTTP/1.0);
# prints the body, fails unless the status is 2xx.
andromeda_mock_control() {
    local mock=$1 method=$2 path=$3
    case "$method" in GET|POST) ;; *) echo "andromeda_mock_control: bad method $method" >&2; return 2 ;; esac
    if [[ ! "$path" =~ ^/_mock/[A-Za-z0-9_/-]*$ ]]; then
        echo "andromeda_mock_control: bad path $path" >&2
        return 2
    fi
    local response
    # shellcheck disable=SC2016 # expanded by the bash inside the container
    response=$(docker exec "$mock" bash -c '
        exec 3<>/dev/tcp/127.0.0.1/9099 || exit 1
        printf "%s %s HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n" "$1" "$2" >&3
        cat <&3' andromeda-mock-control "$method" "$path") || return 1
    python3 -c '
import sys
raw = sys.stdin.buffer.read()
head, sep, body = raw.partition(b"\r\n\r\n")
status = head.split(b"\r\n", 1)[0].split()
if not sep or len(status) < 2 or not status[1].startswith(b"2"):
    sys.exit(f"andromeda_mock_control: {head[:120]!r}")
sys.stdout.buffer.write(body)
' <<<"$response"
}

# andromeda_mock_stop <mock>
andromeda_mock_stop() {
    docker rm -f "$1" >/dev/null 2>&1 || true
}

# andromeda_test_image <image> <ca file> <tag>: build the test-only image of
# tests/images/Containerfile.test (the image under test plus the mock's CA
# in the system trust store). Local only, never pushed.
andromeda_test_image() {
    local image=$1 ca=$2 tag=$3 context status=0
    [[ -s "$ca" ]] || { echo "andromeda_test_image: no CA at $ca" >&2; return 1; }
    context=$(mktemp -d) || return 1
    cp "$ca" "$context/andromeda-mock-ca.crt" || status=1
    if [[ "$status" -eq 0 ]]; then
        docker build --quiet -f "${ANDROMEDA_REPO_ROOT}/tests/images/Containerfile.test" \
            --build-arg "ANDROMEDA_IMAGE=$image" -t "$tag" "$context" >/dev/null || status=1
    fi
    rm -rf -- "$context"
    if [[ "$status" -ne 0 ]]; then
        echo "andromeda_test_image: cannot build $tag from $image" >&2
    fi
    return "$status"
}

# andromeda_redact_canaries <directory>: replace every canary key in the
# files under the directory with its sha256 prefix (§4.12: reports carry
# only hash prefixes, even of fake keys). Binary files too.
andromeda_redact_canaries() {
    python3 - "$1" "$ANDROMEDA_CANARY_PREFIX" <<'PY'
import hashlib, os, re, sys
root, prefix = sys.argv[1], sys.argv[2].encode()
pattern = re.compile(re.escape(prefix) + rb"[0-9A-Za-z]+")
def redact(match):
    return prefix + b"<sha256:" + hashlib.sha256(match.group(0)).hexdigest()[:8].encode() + b">"
for top, dirs, files in os.walk(root):
    for name in files:
        path = os.path.join(top, name)
        if os.path.islink(path):
            continue
        with open(path, "rb") as f:
            data = f.read()
        new = pattern.sub(redact, data)
        if new != data:
            with open(path, "wb") as f:
                f.write(new)
PY
}

# andromeda_collect <name> <directory> [mock container]
# Everything worth keeping for a failed (or passed) gate, with canary keys
# reduced to hash prefixes; never fails the caller. If the redaction itself
# fails, nothing collected is kept.
andromeda_collect() {
    local name=$1 dir=$2 mock=${3:-}
    mkdir -p "$dir"
    docker logs "$name" >"$dir/docker.log" 2>&1 || true
    docker exec "$name" /usr/bin/andromeda doctor --json >"$dir/doctor.json" 2>&1 || true
    # The whole audit log, as NDJSON (`audit export` writes it to stdout).
    docker exec "$name" /usr/bin/andromeda audit export - >"$dir/audit.jsonl" 2>&1 || true
    docker cp "$name:/var/lib/andromeda/logs" "$dir/logs" >/dev/null 2>&1 || true
    if [[ -n "$mock" ]]; then
        docker logs "$mock" >"$dir/mock.log" 2>&1 || true
        andromeda_mock_control "$mock" GET /_mock/requests >"$dir/mock-requests.json" 2>&1 || true
    fi
    if ! andromeda_redact_canaries "$dir"; then
        rm -rf -- "${dir:?}"/* 2>/dev/null || true
        echo "canary redaction failed; nothing collected was kept" >"$dir/REDACTION-FAILED"
    fi
    return 0
}

# andromeda_stop <name>: remove the container and its volumes.
andromeda_stop() {
    local name=$1
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm "${name}-state" "${name}-workspace" >/dev/null 2>&1 || true
}

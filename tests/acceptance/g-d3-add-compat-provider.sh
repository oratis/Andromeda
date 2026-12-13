#!/usr/bin/env bash
# G-D3 (T17 §4.11, M1): adding an OpenAI-compatible provider changes only
# providers.toml. M1 has no change pipeline yet (T17 §10 #5), so the image
# under test is given one more layer, the factory models/providers.toml
# with `acme` added (its own host and its own auth header, as the gateway
# crate's acceptance test uses), and nothing else. Then, through the CLI
# only:
#
#   1. `andromeda keys add acme --stdin` stores the key and probes the
#      provider, and `andromeda keys test acme` probes it again: both
#      succeed;
#   2. the mock upstream, answering as api.acme.test on the internal
#      network, saw the probe: a model list request whose x-acme-key header
#      carried exactly that key (by its hash prefix), with no other
#      credential and no gateway token.
#
# From M2 the provider is added with `andromeda change propose` instead.
# Run it through tests/acceptance/run.sh --gate G-D3 --image <ref>.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/container.sh
. "$here/../lib/container.sh"
# shellcheck source=tests/lib/report.sh
. "$here/../lib/report.sh"

gate=${ANDROMEDA_GATE:-G-D3}
image=${ANDROMEDA_IMAGE:?run it through tests/acceptance/run.sh}

# The factory layer's providers file in the image (T08 §4.2: the harness
# defaults under the install tree).
readonly FACTORY_PROVIDERS=/usr/lib/andromeda/defaults/harness/models/providers.toml
readonly ACME_HOST=api.acme.test
readonly ACME='
[[provider]]
id = "acme"
display_name = "Acme"
family = "openai"
base_url = "https://api.acme.test/v1"
secret = "acme_api_key"
auth = { header = "x-acme-key", value = "{secret}" }
'

run=$$
mock="g-d3-mock-$run" sut="g-d3-$run" tag="andromeda-g-d3-$run"
private=$(mktemp -d)
collect="${ANDROMEDA_REPORT_DIR:-$ANDROMEDA_REPO_ROOT/reports}/g-d3"
passed=0
cleanup() {
    if [[ $passed -eq 0 ]] && docker container inspect "$sut" >/dev/null 2>&1; then
        andromeda_collect "$sut" "$collect" "$mock" || true
    fi
    andromeda_stop "$sut"
    andromeda_mock_stop "$mock"
    docker image rm -f "$tag" "$tag-ca" >/dev/null 2>&1 || true
    andromeda_network_rm "$ANDROMEDA_TEST_NETWORK"
    rm -rf -- "$private"
}
trap cleanup EXIT

fail() {
    report_fail "$gate" "reason=$1"
    exit 1
}

andromeda_network "$ANDROMEDA_TEST_NETWORK" || fail network

# The keys the mock expects: a canary for every catalogue provider, and
# acme's under its own header.
andromeda_mock_keys_file "$private/expected-keys.toml" || fail keys-file
acme_key="${ANDROMEDA_CANARY_PREFIX}$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
printf '"%s" = { header = "x-acme-key", value = "%s" }\n' "$ACME_HOST" "$acme_key" \
    >>"$private/expected-keys.toml"
andromeda_mock_start "$mock" "$private/expected-keys.toml" "$private/mock-ca.crt" || fail mock

# The image under test, its trust in the mock's CA, and the one change.
andromeda_test_image "$image" "$private/mock-ca.crt" "$tag-ca" || fail test-image
context="$private/context"
mkdir -p "$context"
docker run --rm --network none --entrypoint cat "$tag-ca" "$FACTORY_PROVIDERS" \
    >"$context/providers.toml" || fail factory-providers
grep -q '^id = "acme"' "$context/providers.toml" && fail acme-already-shipped
printf '%s' "$ACME" >>"$context/providers.toml"
cat >"$context/Containerfile" <<EOF
ARG BASE
FROM \${BASE}
COPY --chmod=0644 providers.toml $FACTORY_PROVIDERS
EOF
docker build --quiet -f "$context/Containerfile" --build-arg "BASE=$tag-ca" -t "$tag" "$context" \
    >/dev/null || fail acme-image

andromeda_start "$sut" "$tag" || fail start

# 1. Through the CLI only: store the key (probing), then probe again.
printf '%s' "$acme_key" | docker exec -i "$sut" /usr/bin/andromeda keys add acme --stdin \
    || fail "keys-add-exited-$?"
docker exec "$sut" /usr/bin/andromeda keys test acme || fail "keys-test-exited-$?"

# 2. What the mock saw.
andromeda_mock_control "$mock" GET /_mock/requests >"$private/requests.json" || fail mock-requests
# The key's hash prefix, computed from stdin: the key itself is never on a
# command line `ps` shows.
prefix=$(printf '%s' "$acme_key" | sha256sum | cut -c1-8)
if verdict=$(python3 - "$private/requests.json" "$ACME_HOST" "$prefix" <<'PY'
import json, sys

requests, host, prefix = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3]
acme = [r for r in requests if r.get("host") == host]
if not acme:
    print(f"no-request-to-{host} seen={len(requests)}")
    sys.exit(1)
wrong = []
for r in acme:
    auth = r.get("auth") or {}
    if not auth.get("ok") or auth.get("header") != "x-acme-key" or auth.get("key_sha256_prefix") != prefix:
        wrong.append(f"auth:{auth.get('header')}/{auth.get('ok')}")
    if r.get("other_credentials"):
        wrong.append("other-credentials:" + ",".join(r["other_credentials"]))
    if r.get("gateway_token_hits"):
        wrong.append("gateway-token:" + ",".join(r["gateway_token_hits"]))
if not any(r.get("endpoint") == "models" for r in acme):
    wrong.append("no-model-list-probe")
if wrong:
    print(" ".join(sorted(set(wrong))))
    sys.exit(1)
print(f"requests={len(acme)}")
PY
); then
    report_ok "$gate" "$verdict"
    passed=1
else
    fail "$(printf '%s' "$verdict" | tr ' ' ',' | head -c 300)"
fi

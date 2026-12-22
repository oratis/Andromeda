#!/usr/bin/env bash
# G-D1/mock (T17 §4.11, M1): one streamed conversation with one tool call on
# each of the six providers, through LISA and the gateway, with the mock
# upstream as every provider (its hosts, its families, its auth headers, one
# canary key each). Starts the containers; g_d1_providers.py drives and
# judges. G-D1/live is the same with real keys (providers-live.sh).
# Needs the mock upstream binary (ANDROMEDA_MOCK_BIN, as every gate with it).
# Run it through tests/acceptance/run.sh --gate G-D1/mock --image <ref>; by
# hand, `g-d1-providers-mock.sh <provider>…` runs only those (never a pass).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/container.sh
. "$here/../lib/container.sh"
# shellcheck source=tests/lib/report.sh
. "$here/../lib/report.sh"

gate=${ANDROMEDA_GATE:-G-D1/mock}
image=${ANDROMEDA_IMAGE:?run it through tests/acceptance/run.sh}
[[ "$gate" == G-D1/mock ]] || { echo "g-d1: no part $gate here" >&2; exit 2; }

run=$$
mock="g-d1-mock-$run" sut="g-d1-$run" tag="andromeda-g-d1-$run"
private=$(mktemp -d)
collect="${ANDROMEDA_REPORT_DIR:-$ANDROMEDA_REPO_ROOT/reports}/g-d1-mock"
passed=0
cleanup() {
    if [[ $passed -eq 0 ]] && docker container inspect "$sut" >/dev/null 2>&1; then
        andromeda_collect "$sut" "$collect" "$mock" || true
    fi
    andromeda_stop "$sut"
    andromeda_mock_stop "$mock"
    docker image rm -f "$tag" >/dev/null 2>&1 || true
    andromeda_network_rm "$ANDROMEDA_TEST_NETWORK"
    rm -rf -- "$private"
}
trap cleanup EXIT

fail() {
    report_fail "$gate" "reason=$1"
    exit 1
}

andromeda_network "$ANDROMEDA_TEST_NETWORK" || fail network
andromeda_mock_keys_file "$private/expected-keys.toml" || fail keys-file
andromeda_mock_start "$mock" "$private/expected-keys.toml" "$private/mock-ca.crt" \
    --scenarios "$here/scenarios" || fail mock
andromeda_test_image "$image" "$private/mock-ca.crt" "$tag" || fail test-image
andromeda_start "$sut" "$tag" || fail start

only=()
(($# == 0)) || only=(--only "$@")
# Writes the gate's one record itself.
python3 "$here/g_d1_providers.py" --sut "$sut" --mock "$mock" --keys "$private/expected-keys.toml" \
    --report "$ANDROMEDA_REPORT_JSON" ${only[@]+"${only[@]}"}
passed=1

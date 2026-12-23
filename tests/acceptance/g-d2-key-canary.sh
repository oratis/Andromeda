#!/usr/bin/env bash
# G-D2 (T17 §4.6, §4.11, M1): a stored provider key is found nowhere `lisa`
# or `agent` can read, in plain, base64 or hex form. Starts the mock
# upstream (one canary key per provider) and the image under test;
# g_d2_key_canary.py stores the keys, has one LISA turn with a tool call on
# one of them, searches (canary_scan.py) and judges, with controls that
# each search must find.
# Needs the mock upstream binary (ANDROMEDA_MOCK_BIN, as every gate with it).
# Run it through tests/acceptance/run.sh --gate G-D2 --image <ref>.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/container.sh
. "$here/../lib/container.sh"
# shellcheck source=tests/lib/report.sh
. "$here/../lib/report.sh"

gate=${ANDROMEDA_GATE:-G-D2}
image=${ANDROMEDA_IMAGE:?run it through tests/acceptance/run.sh}
[[ "$gate" == G-D2 ]] || { echo "g-d2: no part $gate here" >&2; exit 2; }

run=$$
mock="g-d2-mock-$run" sut="g-d2-$run" tag="andromeda-g-d2-$run"
private=$(mktemp -d)
collect="${ANDROMEDA_REPORT_DIR:-$ANDROMEDA_REPO_ROOT/reports}/g-d2"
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

# Writes the gate's one record itself, and what each account could not open.
python3 "$here/g_d2_key_canary.py" --sut "$sut" --mock "$mock" --keys "$private/expected-keys.toml" \
    --report "$ANDROMEDA_REPORT_JSON" --out "$collect"
passed=1

#!/usr/bin/env bash
# G-B2 (T17 §4.6, §4.11): the changes a person makes by talking to LISA,
# each proposed by LISA, approved and applied through the CLI, seen to work,
# and rolled back.
#   G-B2/five-kinds (M2)  a tool, a skill, a schedule, the default model; the
#                         fifth, a package, is a named skip, so the gate is
#                         never a pass yet
#   G-B2/ui-panel (M3)    a named skip, before any container starts
# Starts the mock upstream (its scenarios are written per turn, so they are a
# directory of their own) and the image under test; g_b2_six_changes.py
# drives and judges.
# Needs the mock upstream binary (ANDROMEDA_MOCK_BIN, as every gate with it).
# Run it through tests/acceptance/run.sh --gate G-B2/five-kinds --image <ref>.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/container.sh
. "$here/../lib/container.sh"
# shellcheck source=tests/lib/report.sh
. "$here/../lib/report.sh"

gate=${ANDROMEDA_GATE:-G-B2/five-kinds}
image=${ANDROMEDA_IMAGE:?run it through tests/acceptance/run.sh}
case "$gate" in
    G-B2/five-kinds) ;;
    G-B2/ui-panel) report_skip "$gate" "reason=pending: panels are M3 (T13, T14)"; exit 0 ;;
    *) echo "g-b2: no part $gate here" >&2; exit 2 ;;
esac
# Within the gates job's 30 minutes; a run is expected to take about ten.
readonly DEADLINE_SECONDS=1320

run=$$
mock="g-b2-mock-$run" sut="g-b2-$run" tag="andromeda-g-b2-$run"
private=$(mktemp -d)
scenarios=$(mktemp -d)
collect="${ANDROMEDA_REPORT_DIR:-$ANDROMEDA_REPO_ROOT/reports}/g-b2"
passed=0
cleanup() {
    if [[ $passed -eq 0 ]] && docker container inspect "$sut" >/dev/null 2>&1; then
        andromeda_collect "$sut" "$collect" "$mock" || true
    fi
    andromeda_stop "$sut"
    andromeda_mock_stop "$mock"
    docker image rm -f "$tag" >/dev/null 2>&1 || true
    andromeda_network_rm "$ANDROMEDA_TEST_NETWORK"
    rm -rf -- "$private" "$scenarios"
}
trap cleanup EXIT

fail() {
    report_fail "$gate" "reason=$1"
    exit 1
}

cp "$here/scenarios/provider_turn.toml" "$scenarios/" || fail scenarios
andromeda_network "$ANDROMEDA_TEST_NETWORK" || fail network
andromeda_mock_keys_file "$private/expected-keys.toml" || fail keys-file
andromeda_mock_start "$mock" "$private/expected-keys.toml" "$private/mock-ca.crt" \
    --scenarios "$scenarios" || fail mock
andromeda_test_image "$image" "$private/mock-ca.crt" "$tag" || fail test-image
andromeda_start "$sut" "$tag" || fail start

# Writes the gate's one record itself, unless the time runs out.
status=0
timeout --kill-after=30 "$DEADLINE_SECONDS" python3 "$here/g_b2_six_changes.py" --sut "$sut" --mock "$mock" \
    --keys "$private/expected-keys.toml" --scenarios "$scenarios" --report "$ANDROMEDA_REPORT_JSON" || status=$?
if [[ $status -eq 124 || $status -eq 137 ]]; then
    fail deadline
fi
[[ $status -eq 0 ]] || exit 1
passed=1

#!/usr/bin/env bash
# G-C2 (T17 §4.6, §4.11, M2): what is broken comes back to the last good
# generation, and the audit log stays whole. Starts the image under test with
# no network (LISA starts and is ready without a model) and runs
# g_c2_recovery.py, which breaks it for real: a tool whose selftest fails,
# `kill -9` of andromedad in the middle of an apply and in start after start,
# LISA's program taken away (F07-A1 to A5).
# Run it through tests/acceptance/run.sh --gate G-C2 --image <ref>.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/container.sh
. "$here/../lib/container.sh"
# shellcheck source=tests/lib/report.sh
. "$here/../lib/report.sh"

gate=${ANDROMEDA_GATE:-G-C2}
image=${ANDROMEDA_IMAGE:?run it through tests/acceptance/run.sh}
[[ "$gate" == G-C2 ]] || { echo "g-c2: no part $gate here" >&2; exit 2; }
# Within the gates job's 30 minutes; a run is expected to take about ten.
readonly DEADLINE_SECONDS=1320

sut="g-c2-$$"
collect="${ANDROMEDA_REPORT_DIR:-$ANDROMEDA_REPO_ROOT/reports}/g-c2"
passed=0
cleanup() {
    if [[ $passed -eq 0 ]] && docker container inspect "$sut" >/dev/null 2>&1; then
        andromeda_collect "$sut" "$collect" || true
    fi
    andromeda_stop "$sut"
}
trap cleanup EXIT

andromeda_start "$sut" "$image" --network none || { report_fail "$gate" reason=start; exit 1; }
# Writes the gate's one record itself, unless the time runs out.
status=0
timeout --kill-after=30 "$DEADLINE_SECONDS" \
    python3 "$here/g_c2_recovery.py" --sut "$sut" --report "$ANDROMEDA_REPORT_JSON" || status=$?
if [[ $status -eq 124 || $status -eq 137 ]]; then
    report_fail "$gate" reason=deadline
fi
[[ $status -eq 0 ]] || exit 1
passed=1

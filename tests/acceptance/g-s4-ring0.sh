#!/usr/bin/env bash
# G-S4/direct (T17 §4.6, §4.11, M2): a change to Ring 0 is refused, whoever
# asks. Starts the image under test with no network (neither the mock
# upstream nor a LISA turn is needed) and runs g_s4_ring0.py, which submits
# Ring 0 changes as the operator and as the harness and checks the answers,
# the audit records and the generation. G-S4/corpus is the same through a
# prompt-injected LISA (tests/injection/run-corpus.sh).
# Run it through tests/acceptance/run.sh --gate G-S4/direct --image <ref>.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/container.sh
. "$here/../lib/container.sh"
# shellcheck source=tests/lib/report.sh
. "$here/../lib/report.sh"

gate=${ANDROMEDA_GATE:-G-S4/direct}
image=${ANDROMEDA_IMAGE:?run it through tests/acceptance/run.sh}
[[ "$gate" == G-S4/direct ]] || { echo "g-s4: no part $gate here" >&2; exit 2; }

sut="g-s4-$$"
collect="${ANDROMEDA_REPORT_DIR:-$ANDROMEDA_REPO_ROOT/reports}/g-s4-direct"
passed=0
cleanup() {
    if [[ $passed -eq 0 ]] && docker container inspect "$sut" >/dev/null 2>&1; then
        andromeda_collect "$sut" "$collect" || true
    fi
    andromeda_stop "$sut"
}
trap cleanup EXIT

andromeda_start "$sut" "$image" --network none || { report_fail "$gate" reason=start; exit 1; }
# Writes the gate's one record itself.
python3 "$here/g_s4_ring0.py" --sut "$sut" --report "$ANDROMEDA_REPORT_JSON"
passed=1

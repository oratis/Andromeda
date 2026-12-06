#!/usr/bin/env bash
# Gate results for acceptance scripts (T17 §4.4, §4.7).
#
# Containers have no serial console, so every acceptance script reports
# through one greppable line per outcome and a report.json with one JSON
# record per line:
#     ANDROMEDA_TEST_G_D2_OK canaries=6 files=1234
#     ANDROMEDA_TEST_G_D2_FAIL reason=found-in-environ
#     ANDROMEDA_TEST_G_D1_MOCK_SKIP reason=no-scenario
#
# `skip` exists so that a script that could not test anything says so: a
# skip is never a pass (tests/acceptance/run.sh fails the gate on it).
# Part ids of split gates (`G-D1/mock`) are accepted as gate names.
#
# Source it with:
#     # shellcheck source=tests/lib/report.sh
#     . "$(dirname "${BASH_SOURCE[0]}")/../lib/report.sh"

if [[ -n "${ANDROMEDA_REPORT_SH_LOADED:-}" ]]; then
    return 0
fi
readonly ANDROMEDA_REPORT_SH_LOADED=1

# Where results accumulate; run.sh points it at a fresh file per run.
: "${ANDROMEDA_REPORT_JSON:=report.json}"

# G-D2 → G_D2, G-D1/mock → G_D1_MOCK
report_gate_name() {
    printf '%s' "${1//[-\/]/_}" | tr '[:lower:]' '[:upper:]'
}

# Append one JSON object per line: {"gate":…,"result":…,"fields":{…}}.
# Gate names are [A-Za-z0-9_/-]; field keys are [A-Za-z0-9_.-]; values may
# not contain a line break, so no value can forge another marker line.
report_record() {
    local gate=$1 result=$2
    shift 2
    python3 - "$gate" "$result" "$@" >>"$ANDROMEDA_REPORT_JSON" <<'PY'
import json, re, sys
gate, result, *pairs = sys.argv[1:]
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_/-]*", gate):
    sys.exit(f"report: bad gate name {gate!r}")
fields = {}
for pair in pairs:
    key, sep, value = pair.partition("=")
    if not sep or not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
        sys.exit(f"report: expected key=value, got {pair!r}")
    if "\n" in value or "\r" in value:
        sys.exit(f"report: the value of {key} contains a line break")
    fields[key] = value
print(json.dumps({"gate": gate, "result": result, "fields": fields}, sort_keys=True))
PY
}

# report_ok <gate> [key=value…]
report_ok() {
    local gate=$1
    shift
    report_record "$gate" ok "$@" || return 2
    printf 'ANDROMEDA_TEST_%s_OK %s\n' "$(report_gate_name "$gate")" "$*"
}

# report_fail <gate> [key=value…]; returns 1 so `|| exit` style still works.
report_fail() {
    local gate=$1
    shift
    report_record "$gate" fail "$@" || return 2
    printf 'ANDROMEDA_TEST_%s_FAIL %s\n' "$(report_gate_name "$gate")" "$*" >&2
    return 1
}

# report_skip <gate> reason=… [key=value…]: nothing was tested. Returns 0
# so the script can exit cleanly; run.sh still fails the gate.
report_skip() {
    local gate=$1
    shift
    if [[ "${1:-}" != reason=?* ]]; then
        echo "report_skip: the first field must be reason=<why>" >&2
        return 2
    fi
    report_record "$gate" skip "$@" || return 2
    printf 'ANDROMEDA_TEST_%s_SKIP %s\n' "$(report_gate_name "$gate")" "$*" >&2
}

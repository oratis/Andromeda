#!/usr/bin/env bash
# Gate results for acceptance scripts (T17 §4.4, §4.7).
#
# Containers have no serial console, so every acceptance script reports
# through one greppable line per outcome and an append-only report.json:
#     ANDROMEDA_TEST_G_D2_OK canaries=6 files=1234
#     ANDROMEDA_TEST_G_D2_FAIL reason=found-in-environ
#
# Source it with:
#     # shellcheck source=tests/lib/report.sh
#     . "$(dirname "${BASH_SOURCE[0]}")/../lib/report.sh"

if [[ -n "${ANDROMEDA_REPORT_SH_LOADED:-}" ]]; then
    return 0
fi
readonly ANDROMEDA_REPORT_SH_LOADED=1

# Where results accumulate; acceptance.yml uploads it whatever happens.
: "${ANDROMEDA_REPORT_JSON:=report.json}"

# G-D2 → G_D2
report_gate_name() {
    printf '%s' "${1//-/_}"
}

# Append one JSON object per line: {"gate":…,"result":…,"fields":{…}}.
report_record() {
    local gate=$1 result=$2
    shift 2
    python3 - "$gate" "$result" "$@" >>"$ANDROMEDA_REPORT_JSON" <<'PY'
import json, sys
gate, result, *pairs = sys.argv[1:]
fields = {}
for pair in pairs:
    key, sep, value = pair.partition("=")
    if not sep or not key:
        sys.exit(f"report: expected key=value, got {pair!r}")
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

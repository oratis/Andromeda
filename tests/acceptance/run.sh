#!/usr/bin/env bash
# Run one acceptance gate, or one part of a split gate (T17 §4.2):
#     tests/acceptance/run.sh --gate G-D2|G-S4/direct --image <ref> \
#         [--arch amd64|arm64] [--report <file>]
#
# The script comes from tests/acceptance/gates.toml. It runs as a child
# process with ANDROMEDA_IMAGE, ANDROMEDA_ARCH, ANDROMEDA_GATE and
# ANDROMEDA_REPORT_JSON set, and reports through tests/lib/report.sh into a
# report file that this run starts empty (default reports/<gate>.json).
#
# The gate passes only when the script exits 0 and the report holds exactly
# one record, {"gate": <the id asked for>, "result": "ok"}. Anything else
# fails it: a non-zero exit, no record (an empty script, an exit-0 bail-out),
# a record for another id, a `fail`, or a second record.
#
# Exit status: 0 passed, 1 failed, 2 usage or registry error, 3 skipped (the
# script called report_skip; a skip is never a pass).
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
usage="usage: $0 --gate G-xx[/part] --image REF [--arch amd64|arm64] [--report FILE]"
gate='' image='' arch=amd64 report=''
while [[ $# -gt 0 ]]; do
    case "$1" in
        --gate) gate=${2:?missing gate}; shift 2 ;;
        --image) image=${2:?missing image}; shift 2 ;;
        --arch) arch=${2:?missing architecture}; shift 2 ;;
        --report) report=${2:?missing report file}; shift 2 ;;
        *) echo "$usage" >&2; exit 2 ;;
    esac
done
[[ -n "$gate" && -n "$image" ]] || { echo "$usage" >&2; exit 2; }
case "$arch" in amd64|arm64) ;; *) echo "expected --arch amd64 or arm64" >&2; exit 2 ;; esac

script=$(python3 - "$root" "$gate" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / "tests/ci"))
from gates import load, parts
gates = load(sys.argv[1])
wanted = sys.argv[2]
matches = [p for p in parts(gates) if p["id"] == wanted]
if not matches:
    split = [p["id"] for p in parts(gates) if p["gate"] == wanted]
    if split:
        sys.exit(f"run.sh: {wanted} is split into parts; name one of {' '.join(split)}")
    sys.exit(f"run.sh: no gate {wanted} in tests/acceptance/gates.toml")
print(matches[0]["script"])
PY
) || exit 2
[[ -f "$root/$script" && -x "$root/$script" ]] || { echo "run.sh: $gate has no executable script ($script)" >&2; exit 2; }

if [[ -z "$report" ]]; then
    mkdir -p "$root/reports"
    report="$root/reports/${gate//\//_}.json"
fi
# A fresh file: records from an earlier run must not count for this one.
rm -f -- "$report"
: >"$report" || { echo "run.sh: cannot create $report" >&2; exit 2; }

export ANDROMEDA_IMAGE=$image ANDROMEDA_ARCH=$arch ANDROMEDA_GATE=$gate
ANDROMEDA_REPORT_JSON=$(cd "$(dirname "$report")" && pwd)/$(basename "$report")
export ANDROMEDA_REPORT_JSON

status=0
"$root/$script" || status=$?

python3 - "$gate" "$status" "$ANDROMEDA_REPORT_JSON" <<'PY'
import json, sys
gate, status, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
problems, records = [], []
for number, line in enumerate(open(path, encoding="utf-8", errors="replace").read().splitlines(), 1):
    try:
        record = json.loads(line)
        if not isinstance(record, dict) or not isinstance(record.get("gate"), str):
            raise ValueError
        records.append(record)
    except ValueError:
        problems.append(f"line {number} of the report is not a record")
if status != 0:
    problems.append(f"the script exited {status}")
for record in records:
    if record["gate"] != gate:
        problems.append(f"a {record.get('result')!r} record for {record['gate']}, not {gate}")
    elif record.get("result") == "fail":
        problems.append(f"fail: {record.get('fields')}")
    elif record.get("result") not in ("ok", "skip"):
        problems.append(f"unknown result {record.get('result')!r}")
oks = [r for r in records if r["gate"] == gate and r.get("result") == "ok"]
skips = [r for r in records if r["gate"] == gate and r.get("result") == "skip"]
if not problems and skips:
    reason = skips[0].get("fields", {}).get("reason", "?")
    print(f"run.sh: {gate} SKIPPED ({reason}); a skip is not a pass", file=sys.stderr)
    sys.exit(3)
if len(oks) != 1 or len(records) != 1:
    problems.append(f"expected exactly one ok record for {gate}, found {len(oks)} ok of {len(records)} records")
if problems:
    print(f"run.sh: {gate} FAILED: " + "; ".join(dict.fromkeys(problems)), file=sys.stderr)
    sys.exit(1)
print(f"run.sh: {gate} passed")
PY

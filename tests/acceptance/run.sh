#!/usr/bin/env bash
# Run one acceptance gate (T17 §4.2):
#     tests/acceptance/run.sh --gate G-D2 --image <ref> [--arch amd64|arm64]
# The script comes from tests/acceptance/gates.toml; it gets the image and
# architecture in ANDROMEDA_IMAGE and ANDROMEDA_ARCH and reports through
# tests/lib/report.sh into ANDROMEDA_REPORT_JSON.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
gate='' image='' arch=amd64
while [[ $# -gt 0 ]]; do
    case "$1" in
        --gate) gate=${2:?missing gate}; shift 2 ;;
        --image) image=${2:?missing image}; shift 2 ;;
        --arch) arch=${2:?missing architecture}; shift 2 ;;
        *) echo "usage: $0 --gate G-xx --image REF [--arch amd64|arm64]" >&2; exit 2 ;;
    esac
done
[[ -n "$gate" && -n "$image" ]] || { echo "usage: $0 --gate G-xx --image REF [--arch amd64|arm64]" >&2; exit 2; }
case "$arch" in amd64|arm64) ;; *) echo "expected --arch amd64 or arm64" >&2; exit 2 ;; esac

script=$(python3 - "$root" "$gate" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / "tests/ci"))
from gates import load
matches = [g for g in load(sys.argv[1]) if g["id"] == sys.argv[2]]
if not matches:
    sys.exit(f"run.sh: no gate {sys.argv[2]} in tests/acceptance/gates.toml")
print(matches[0]["script"])
PY
)
[[ -x "$root/$script" ]] || { echo "run.sh: $gate has no executable script ($script)" >&2; exit 2; }
export ANDROMEDA_IMAGE=$image ANDROMEDA_ARCH=$arch
export ANDROMEDA_REPORT_JSON="${ANDROMEDA_REPORT_JSON:-$root/report.json}"
exec "$root/$script"

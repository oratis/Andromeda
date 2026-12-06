#!/usr/bin/env bash
# Refresh the Linux image pins: Node in lisa.lock.toml, the Debian snapshot and
# the base image digests in the Containerfile (T12 §4.2, T17 §4.8.6). Called by
# .github/workflows/pins.yml; see update_pins.py for the options.
set -euo pipefail
python=${PYTHON:-python3}
"$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || {
    echo "update-pins.sh: needs Python 3.11 or newer (set PYTHON)" >&2
    exit 2
}
exec "$python" "$(dirname "${BASH_SOURCE[0]}")/update_pins.py" "$@"

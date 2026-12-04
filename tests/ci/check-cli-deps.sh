#!/usr/bin/env bash
set -euo pipefail
deps=$(cargo tree --locked -p andromeda-cli -e normal --prefix none)
if grep -E '^(reqwest|hyper-util|ureq|isahc) ' <<< "$deps"; then
    echo "The CLI must use its local control-plane client, without an HTTP client dependency." >&2
    exit 1
fi

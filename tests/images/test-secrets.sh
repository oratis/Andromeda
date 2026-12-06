#!/usr/bin/env bash
# Secret scan (T12 §4.15, §6.2 item 8): the image filesystem holds no key
# material or credentials.
#
#   tests/images/test-secrets.sh <image>
#
# Scans every file of every layer of `docker image save`, so a file one layer
# adds and a later layer deletes is still found (it ships with the image), and
# the image configuration: Env, Labels and the build commands in the history,
# which carry build-arg values (#176 review). A configuration finding cannot be
# allowlisted. What counts as
# a finding is defined in image_checks.py (CONTENT_RULES, PATH_RULES): private
# keys (PEM, OpenSSH, PGP) with key material, provider and forge tokens by their
# published prefixes, the acceptance tests' canary keys, npm registry
# credentials, .git, SSH host keys and private key files, credential stores,
# shell histories and a non-empty machine-id. Exceptions, each with a reason,
# go to tests/images/secrets.allow when that file exists.
#
# A finding prints the rule, the path and a sha256 prefix of the match, never
# the match itself. Prints ANDROMEDA_TEST_SECRET_SCAN_OK or _FAILED.
# Exit 0 passed, 1 failed, 2 usage or unreadable input.
set -euo pipefail

ANDROMEDA_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/assert.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/assert.sh"
# shellcheck source=tests/lib/image.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/image.sh"

if [[ $# -ne 1 || $1 == -* ]]; then
    echo "usage: $0 <image>" >&2
    exit 2
fi
image="$1"
allow=()
if [[ -f "${ANDROMEDA_SCRIPT_DIR}/secrets.allow" ]]; then
    allow=(--allow "${ANDROMEDA_SCRIPT_DIR}/secrets.allow")
fi

image_require "${image}"
"${PYTHON}" "${ANDROMEDA_SCRIPT_DIR}/image_checks.py" secrets --image "${image}" ${allow[@]+"${allow[@]}"}

#!/usr/bin/env bash
# setuid and setgid files (T12 §4.15, §6.2 item 8): every non-directory with
# either bit set must be listed in tests/images/setuid.allow with the same mode,
# owner and group. A new one fails; an allowlisted one that is gone is reported.
# The list is empty by decision Q7 (T12 §9 question 7), so any setuid or setgid
# file fails; tests/ci/test_images.py keeps it empty.
# File capabilities count as well (cap_setuid+ep is as good as setuid): every
# file with a security.capability attribute must be in
# tests/images/capabilities.allow, which is empty (#176 review).
#
#   tests/images/test-setuid.sh <image>
#
# Reads the filesystem through `docker export` of a container that is created
# but never started; owner and group names come from the image's own
# /etc/passwd and /etc/group. Prints ANDROMEDA_TEST_SETUID_OK or _FAILED.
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

image_require "${image}"
container="${ANDROMEDA_TEST_PREFIX}-setuid-$$"
image_create "${image}" "${container}"
docker export "${container}" \
    | "${PYTHON}" "${ANDROMEDA_SCRIPT_DIR}/image_checks.py" setuid \
        --allow "${ANDROMEDA_SCRIPT_DIR}/setuid.allow"

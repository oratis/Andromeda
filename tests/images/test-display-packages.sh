#!/usr/bin/env bash
# G-F1 (T12 §6.2 item 6, T17 §4.11): the image's dpkg database lists no package
# matching tests/images/display-packages.deny.
#
#   tests/images/test-display-packages.sh <image>
#
# Reads /var/lib/dpkg/status from a container that is created but never
# started: nothing runs inside the image, so either architecture can be checked
# on any host. Prints ANDROMEDA_TEST_DISPLAY_PACKAGES_OK, or _FAILED after
# listing every installed package that matches. Exit 0 passed, 1 failed, 2 usage.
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
container="${ANDROMEDA_TEST_PREFIX}-packages-$$"
image_create "${image}" "${container}"
docker cp "${container}:/var/lib/dpkg/status" - \
    | "${PYTHON}" "${ANDROMEDA_SCRIPT_DIR}/image_checks.py" packages \
        --deny "${ANDROMEDA_SCRIPT_DIR}/display-packages.deny"

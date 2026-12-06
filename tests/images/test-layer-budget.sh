#!/usr/bin/env bash
# Image size and layer budget (G-A3; T12 §4.8).
#
#   tests/images/test-layer-budget.sh static
#   tests/images/test-layer-budget.sh image <image> [--profile cli] [--arch amd64|arm64] [--report <file>]
#
# static: the build-time rules, no image needed (apt installs, pinned FROM lines,
#   a reason on every package). They are the T12-2 unit tests in
#   tests/ci/test_linux_image.py, which ci.yml already runs; this mode runs the
#   same tests, so there is one implementation.
# image: `docker image save` of the image, each layer measured as
#   tests/footprint/image_size.py measures it (stored gzip blobs, or gzip -6 of
#   plain layers), against [image.<profile>] in tests/footprint/budgets.toml:
#   compressed and uncompressed size, layer count and the Andromeda layer (the
#   last COPY). The profile defaults to the image's io.andromeda.profile label.
#   Always prints ANDROMEDA_IMAGE_SIZE_OBSERVED and the table; over budget it
#   lists the five largest layers and prints ANDROMEDA_TEST_LAYER_BUDGET_FAILED.
#   A missing image fails; it is never skipped.
#
# Exit 0 passed, 1 over budget, 2 usage or unreadable input.
set -euo pipefail

ANDROMEDA_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/assert.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/assert.sh"
# shellcheck source=tests/lib/image.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/image.sh"
root="$(cd "${ANDROMEDA_SCRIPT_DIR}/../.." && pwd)"

usage() {
    sed -n '4,5p' "$0" | sed 's/^# //' >&2
    exit 2
}

case "${1:-}" in
    static)
        [[ $# -eq 1 ]] || usage
        cd "${root}/tests/ci"
        exec "${PYTHON}" -m unittest test_linux_image.ContainerfileTests test_linux_image.PackageListTests
        ;;
    image)
        [[ $# -ge 2 && $2 != -* ]] || usage
        image="$2"
        shift 2
        image_require "${image}"
        exec "${PYTHON}" "${ANDROMEDA_SCRIPT_DIR}/image_checks.py" layers "${image}" \
            --budgets "${root}/tests/footprint/budgets.toml" "$@"
        ;;
    *) usage ;;
esac

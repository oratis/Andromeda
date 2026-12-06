#!/usr/bin/env bash
# SBOM content and licence notices (T12 §4.13, §6; G-P1 needs an SBOM per release).
#
#   tests/images/test-sbom.sh <image> <sbom.spdx.json>
#
# <sbom.spdx.json> is the image's SPDX JSON SBOM, as syft writes it (images.yml).
# Reads the image filesystem through `docker export` of a container that is
# created but never started, and checks:
#   in the SBOM   every installed dpkg package with its version; Node at the
#                 lisa.lock.toml version; LISA at the lock's version; every npm
#                 package installed under LISA; every Rust crate that cargo
#                 auditable embedded in each Andromeda binary (build-only crates
#                 excluded)
#   in the image  /usr/share/doc/andromeda/LICENSE; third-party/rust.html names
#                 every third-party crate of those binaries; third-party/node/LICENSE
#                 is Node's own LICENSE; third-party/npm.txt lists every LISA npm
#                 package with a licence; every installed dpkg package has its
#                 /usr/share/doc/<package>/copyright (through symbolic links)
# Prints one line per check and ANDROMEDA_TEST_SBOM_OK or _FAILED.
# Exit 0 passed, 1 failed, 2 usage or unreadable input.
set -euo pipefail

ANDROMEDA_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/assert.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/assert.sh"
# shellcheck source=tests/lib/image.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/image.sh"

if [[ $# -ne 2 || $1 == -* ]]; then
    echo "usage: $0 <image> <sbom.spdx.json>" >&2
    exit 2
fi
image="$1"
sbom="$2"

require_file "${sbom}" "the SPDX JSON SBOM of ${image}"
image_require "${image}"
container="${ANDROMEDA_TEST_PREFIX}-sbom-$$"
image_create "${image}" "${container}"
docker export "${container}" \
    | "${PYTHON}" "${ANDROMEDA_SCRIPT_DIR}/image_checks.py" sbom --sbom "${sbom}"

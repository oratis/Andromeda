#!/usr/bin/env bash
# Shared helpers for the image tests in tests/images (T12 §6). Each test takes
# an image reference; the static checks read the image through containers that
# are created but never started, so its entry point and architecture do not matter.
#
# Source it after lib/assert.sh (it uses assert_banner and require):
#     # shellcheck source=tests/lib/image.sh
#     # shellcheck disable=SC1091
#     . "${ANDROMEDA_SCRIPT_DIR}/../lib/image.sh"

# Idempotent: sourcing twice must not clobber anything.
if [[ -n "${ANDROMEDA_IMAGE_SH_LOADED:-}" ]]; then
    return 0
fi
readonly ANDROMEDA_IMAGE_SH_LOADED=1

# Every container and volume a test creates is named <prefix>-<purpose>-<pid>,
# so concurrent runs stay apart and leftovers are easy to attribute.
: "${ANDROMEDA_TEST_PREFIX:=andromeda-test}"
# Python >= 3.11 (tomllib) for tests/images/image_checks.py; the same knob as
# images/linux/build.sh. CI's python3 qualifies.
: "${PYTHON:=python3}"

ANDROMEDA_IMAGE_CONTAINERS=()
ANDROMEDA_IMAGE_VOLUMES=()
ANDROMEDA_IMAGE_IMAGES=()

# image_cleanup
#
# Removes every container and volume registered below. Installed as the EXIT
# trap by the first registration; a script with its own EXIT trap calls it.
image_cleanup() {
    local name
    for name in ${ANDROMEDA_IMAGE_CONTAINERS[@]+"${ANDROMEDA_IMAGE_CONTAINERS[@]}"}; do
        docker rm --force --volumes "${name}" >/dev/null 2>&1 || true
    done
    for name in ${ANDROMEDA_IMAGE_VOLUMES[@]+"${ANDROMEDA_IMAGE_VOLUMES[@]}"}; do
        docker volume rm --force "${name}" >/dev/null 2>&1 || true
    done
    for name in ${ANDROMEDA_IMAGE_IMAGES[@]+"${ANDROMEDA_IMAGE_IMAGES[@]}"}; do
        docker image rm --force "${name}" >/dev/null 2>&1 || true
    done
}

# image_track_container <name> / image_track_volume <name> / image_track_image <tag>
#
# Registers a name for removal on exit, before it is created, so a failure
# half-way through creation leaves nothing behind either.
image_track_container() {
    ANDROMEDA_IMAGE_CONTAINERS+=("$1")
    trap image_cleanup EXIT
}
image_track_volume() {
    ANDROMEDA_IMAGE_VOLUMES+=("$1")
    trap image_cleanup EXIT
}
# image_track_image <tag>: an image a test builds, removed after its containers.
image_track_image() {
    ANDROMEDA_IMAGE_IMAGES+=("$1")
    trap image_cleanup EXIT
}

# image_require <image>
#
# The image must be in the local engine. A missing image fails instead of
# skipping (T12 §4.8, the rule of the old size check).
image_require() {
    if docker image inspect "$1" >/dev/null 2>&1; then
        return 0
    fi
    assert_banner "image $1 is not in the local Docker engine"
    printf '  build it with images/linux/build.sh or pull it, then run the test again.\n\n' >&2
    exit 1
}

# image_create <image> <container name>
#
# Creates a container from <image> without starting it, for `docker cp` and
# `docker export`, and removes it on exit. The image's own platform is passed
# on, so an amd64 image can be inspected on an arm64 host and the other way round.
image_create() {
    local platform
    platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$1")"
    image_track_container "$2"
    require "create (not start) container $2 from $1" \
        docker create --quiet --name "$2" --platform "${platform}" --network none "$1" >/dev/null
}

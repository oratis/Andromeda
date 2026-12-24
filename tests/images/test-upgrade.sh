#!/usr/bin/env bash
# Upgrade test (F07 §3.7): the last published release, then <image> on the same
# two volumes, then the release again. What a user has must come along both
# ways; upgrade.py says what is put there and what is checked.
#
# The other tests start every image on volumes of its own code: item 11 of
# test-container-boot.sh changes the image, but only its BUILD_ID.
#
#   tests/images/test-upgrade.sh <image> [<released image>]
#
# RELEASED is the newest published release, by the digest of its index. Change
# it in the pull request that follows a release (the notes print the digest).
#
# Exit status: 0 passed (the last line is ANDROMEDA_TEST_UPGRADE_OK); 1 failed,
# after the reason and the container's last log lines; 2 usage.
#
# Containers and volumes are named ${ANDROMEDA_TEST_PREFIX}-upgrade-<pid>-* and
# removed on exit. UPGRADE_DEADLINE_SECONDS bounds the whole run, the pull
# included; tests/ci/check_timeout_budget.py reads it.
set -euo pipefail

# v0.2.2, 2026-12-24
readonly RELEASED=ghcr.io/oratis/andromeda@sha256:9c6e8dfff2a4e836280b51cd25e2be5a4f1d571a72db61b0c834976741bd44e2
readonly UPGRADE_DEADLINE_SECONDS=600

if [[ -z "${ANDROMEDA_UPGRADE_DEADLINE_ARMED:-}" ]] && command -v timeout >/dev/null 2>&1; then
    export ANDROMEDA_UPGRADE_DEADLINE_ARMED=1
    exec timeout --kill-after=30 "${UPGRADE_DEADLINE_SECONDS}" "${BASH}" "$0" "$@"
fi

ANDROMEDA_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib/assert.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/assert.sh"
# shellcheck source=tests/lib/image.sh
# shellcheck disable=SC1091
. "${ANDROMEDA_SCRIPT_DIR}/../lib/image.sh"

if [[ $# -lt 1 || $# -gt 2 || $1 == -* ]]; then
    echo "usage: $0 <image> [<released image>]" >&2
    exit 2
fi
image="$1"
released="${2:-${RELEASED}}"
prefix="${ANDROMEDA_TEST_PREFIX}-upgrade-$$"
trap 'echo "test-upgrade: stopped (signal, or past the ${UPGRADE_DEADLINE_SECONDS}s deadline)" >&2; exit 124' TERM INT

image_require "${image}"
if ! docker image inspect "${released}" >/dev/null 2>&1; then
    require "pull ${released}" docker pull --quiet "${released}" >/dev/null
fi
for name in state ws; do
    image_track_volume "${prefix}-${name}"
    require "create volume ${prefix}-${name}" docker volume create "${prefix}-${name}" >/dev/null
done
for name in released upgraded back; do
    image_track_container "${prefix}-${name}"
done
# In the background, so that TERM reaches the trap at once.
"${PYTHON}" "${ANDROMEDA_SCRIPT_DIR}/upgrade.py" --image "${image}" --released "${released}" --prefix "${prefix}" &
wait $!

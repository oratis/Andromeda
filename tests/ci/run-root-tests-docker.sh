#!/usr/bin/env bash
# The second environment of T06 §6 (T06-14): the root-only executor tests in
# a default, unprivileged Docker container, the way most users run the
# image; in the default container also the state volume's root tests. Compared with the runner itself there is no CAP_NET_ADMIN (no
# egress filter), cgroups are read-only (rlimit fallback) and the container
# runtime's own seccomp profile applies. The tests skip or narrow what such
# an environment cannot do and say so.
set -euo pipefail

# The Rust builder image of images/linux/Containerfile, by digest
# (check-toolchain-pins.sh checks the toolchain and that a digest is there).
image="rust:1.100.1-trixie@sha256:b374c4920d0fe1b53f8f6159590c7c9cdfa1ed7e0c1528eee734c82df0e31771"
summary=$(mktemp)
trap 'rm -f "$summary"' EXIT
status=0
# T06-18: with ANDROMEDA_DOCKER_SYS_ADMIN=1 the container gets
# CAP_SYS_ADMIN and no AppArmor profile (Docker's own denies mount), so the
# apt channel's anchors are read-only in a mount namespace; without it,
# the way most users run the image, they stay detection only. With
# ANDROMEDA_DOCKER_SYS_ADMIN=fallback it gets CAP_SYS_ADMIN under Docker's
# default AppArmor profile: the namespace selfcheck fails, the worker drops
# CAP_SYS_ADMIN and the anchors stay detection only (#262 review). The
# tests assert which.
extra=()
anchors=detection
sys_admin=0
# The state volume's root tests (T03-15's offline audit log, T10-17's
# rescue, #319 review, and T10-18's state export/import) need no
# capability: they run in the default
# container, the way most users run the image, and again with
# CAP_SYS_ADMIN, where rescue's bind-mount test can mount (#342 review).
volume=0
case ${ANDROMEDA_DOCKER_SYS_ADMIN:-0} in
  1) extra=(--cap-add SYS_ADMIN --security-opt apparmor=unconfined); anchors=read_only; sys_admin=1; volume=1 ;;
  fallback) extra=(--cap-add SYS_ADMIN); sys_admin=1 ;;
  0) volume=1 ;;
  *) echo "ANDROMEDA_DOCKER_SYS_ADMIN=${ANDROMEDA_DOCKER_SYS_ADMIN}: expected 0, 1 or fallback" >&2; exit 2 ;;
esac
docker run --rm "${extra[@]}" \
  -v "$PWD":/src -w /src \
  -v "$summary":/summary \
  -e CARGO_PROFILE_DEV_DEBUG=0 \
  -e CARGO_TERM_COLOR=always \
  -e ANDROMEDA_TEST_ANCHORS="$anchors" \
  -e ANDROMEDA_TEST_SYS_ADMIN="$sys_admin" \
  -e ANDROMEDA_TEST_VOLUME="$volume" \
  "$image" bash -euo pipefail -c '
    for account in andromeda-test-kernel andromeda-test-harness andromeda-test-tool; do
      useradd --system --no-create-home --shell /usr/sbin/nologin "$account"
    done
    export ANDROMEDA_TEST_ACCOUNTS=andromeda-test-kernel,andromeda-test-harness,andromeda-test-tool
    # What this environment has: Landlock and our seccomp, a runtime seccomp
    # filter before ours, no egress filter (no CAP_NET_ADMIN), read-only
    # cgroups. The tests assert exactly that and fail instead of skipping
    # (#159 review); ANDROMEDA_REQUIRE_LANDLOCK keeps the Landlock tests
    # from skipping too.
    export ANDROMEDA_TEST_EXPECT=docker ANDROMEDA_TEST_SUMMARY=/summary
    export ANDROMEDA_REQUIRE_LANDLOCK=1
    # Debian with apt: the root apt channel tests (T06-17) must run here.
    export ANDROMEDA_REQUIRE_APT=1
    failed=0
    cargo test -p andromeda-executor --locked -- --test-threads=1 || failed=1
    if [[ $ANDROMEDA_TEST_VOLUME == 1 ]]; then
      # As root, with the volume handed to nobody: the lock taken as root,
      # everything on the volume done as that account, and links it could
      # plant reaching nothing root owns.
      cargo test -p andromeda-runtime --locked --test audit_offline || failed=1
      cargo test -p andromeda-cli --locked --test rescue || failed=1
      cargo test -p andromeda-state --locked --test state_root || failed=1
    fi
    exit "$failed"
  ' || status=$?
echo "asserted groups:"
cat "$summary"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  { echo '### executor root tests (docker)'; sed 's/^/- /' "$summary"; } >>"$GITHUB_STEP_SUMMARY"
fi
# A default container has no NET_ADMIN, so no pf; the rest must have been
# asserted, with every generated probe (#159 re-review).
# Release item 36: without the filter, Landlock's connect rule (ABI >= 4, as
# on the hosted runners' kernels) refuses LISA's port and direct connects.
expected='adversarial (docker): asserted dac, seccomp, landlock, landlock_port; 14 generated probes'
if ! grep -qF "$expected" "$summary"; then
  echo "the summary lacks: $expected" >&2
  status=1
fi
exit "$status"

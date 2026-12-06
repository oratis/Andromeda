#!/usr/bin/env bash
# The second environment of T06 §6 (T06-14): the root-only executor tests in
# a default, unprivileged Docker container, the way most users run the
# image. Compared with the runner itself there is no CAP_NET_ADMIN (no
# egress filter), cgroups are read-only (rlimit fallback) and the container
# runtime's own seccomp profile applies. The tests skip or narrow what such
# an environment cannot do and say so.
set -euo pipefail

image="rust:1.100.1-trixie"
docker run --rm \
  -v "$PWD":/src -w /src \
  -e CARGO_PROFILE_DEV_DEBUG=0 \
  -e CARGO_TERM_COLOR=always \
  "$image" bash -euo pipefail -c '
    for account in andromeda-test-kernel andromeda-test-harness andromeda-test-tool; do
      useradd --system --no-create-home --shell /usr/sbin/nologin "$account"
    done
    export ANDROMEDA_TEST_ACCOUNTS=andromeda-test-kernel,andromeda-test-harness,andromeda-test-tool
    # The runtime allows the landlock_* calls: a missing Landlock fails the
    # Landlock tests here too instead of skipping them. Cgroups are
    # read-only in this container, so delegation is not required.
    export ANDROMEDA_REQUIRE_LANDLOCK=1
    cargo test -p andromeda-executor --locked -- --test-threads=1
  '

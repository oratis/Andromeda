#!/bin/sh
# Point apt at the pinned Debian snapshot (image build) or at the rolling
# mirrors (the shipped image). T12 §4.2, §4.12.
#
#   apt-sources.sh snapshot <YYYYMMDDTHHMMSSZ>
#   apt-sources.sh rolling
#
# Both modes write the deb822 file the base image ships, with the same suites
# (trixie, trixie-updates, trixie-security) and keyring, so a snapshot build
# installs the same package set the rolling mirrors would have served on that
# date. The snapshot is plain http: integrity comes from the signed Release
# files, which are past their Valid-Until, so only that check is turned off.
set -eu

sources=/etc/apt/sources.list.d/debian.sources
snapshot_conf=/etc/apt/apt.conf.d/80andromeda-snapshot
keyring=/usr/share/keyrings/debian-archive-keyring.pgp

usage() {
    echo "usage: $0 snapshot <YYYYMMDDTHHMMSSZ> | rolling" >&2
    exit 2
}

case "${1:-}" in
    snapshot)
        [ $# -eq 2 ] || usage
        case "$2" in
            [0-9][0-9][0-9][0-9][01][0-9][0-3][0-9]T[0-2][0-9][0-5][0-9][0-5][0-9]Z) ;;
            *) echo "$0: not a snapshot timestamp: $2" >&2; exit 2 ;;
        esac
        debian="http://snapshot.debian.org/archive/debian/$2"
        security="http://snapshot.debian.org/archive/debian-security/$2"
        # Three attempts, then fail: no silent fallback to the rolling mirrors (T12 §4.14).
        printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "3";\n' > "$snapshot_conf"
        ;;
    rolling)
        [ $# -eq 1 ] || usage
        debian=http://deb.debian.org/debian
        security=http://deb.debian.org/debian-security
        rm -f "$snapshot_conf"
        ;;
    *) usage ;;
esac

[ -r "$keyring" ] || { echo "$0: missing $keyring" >&2; exit 1; }
rm -f /etc/apt/sources.list
cat > "$sources" <<EOF
Types: deb
URIs: $debian
Suites: trixie trixie-updates
Components: main
Signed-By: $keyring

Types: deb
URIs: $security
Suites: trixie-security
Components: main
Signed-By: $keyring
EOF

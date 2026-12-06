#!/bin/sh
# Download the official Node.js build and verify it against the checksum pinned
# in integrations/lisa/lisa.lock.toml (T12 §4.2, §4.14). The online
# SHASUMS256.txt is never consulted: only the lock is trusted.
#
#   fetch-node.sh <version> <amd64|arm64> <sha256-amd64> <sha256-arm64> <dest>
set -eu

usage() {
    echo "usage: $0 <version> <amd64|arm64> <sha256-amd64> <sha256-arm64> <dest>" >&2
    exit 2
}

[ $# -eq 5 ] || usage
version=$1 arch=$2 dest=$5
case "$version" in
    '' | *[!0-9.]*) echo "$0: bad Node version '$version'" >&2; exit 2 ;;
esac
case "$arch" in
    amd64) node_arch=x64 expected=$3 ;;
    arm64) node_arch=arm64 expected=$4 ;;
    *) echo "$0: unsupported architecture '$arch'" >&2; exit 2 ;;
esac
if ! printf '%s\n' "$expected" | grep -Eqx '[0-9a-f]{64}'; then
    echo "$0: bad pinned sha256 for $arch: '$expected'" >&2
    exit 2
fi
[ ! -e "$dest" ] || { echo "$0: $dest already exists" >&2; exit 2; }

name="node-v$version-linux-$node_arch"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
    --output "$work/$name.tar.xz" "https://nodejs.org/dist/v$version/$name.tar.xz"
actual=$(sha256sum "$work/$name.tar.xz" | cut -d' ' -f1)
if [ "$actual" != "$expected" ]; then
    echo "$0: checksum mismatch for $name.tar.xz" >&2
    echo "  expected (lisa.lock.toml): $expected" >&2
    echo "  actual:                    $actual" >&2
    exit 1
fi

mkdir -p "$dest"
# The tarball records its build machine's UID; on the image UID 1000 is `agent`.
tar --extract --xz --file "$work/$name.tar.xz" --directory "$dest" \
    --strip-components=1 --no-same-owner
chmod -R go-w "$dest"
got=$("$dest/bin/node" --version)
if [ "$got" != "v$version" ]; then
    echo "$0: $dest/bin/node reports $got, expected v$version" >&2
    exit 1
fi
echo "fetch-node: $name verified ($actual)"

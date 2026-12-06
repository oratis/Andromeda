#!/usr/bin/env bash
# Install syft, the SBOM generator of the image pipeline (T17 §4.8.2, §4.9), at
# the pinned version, after checking the release tarball against its pinned sha256.
#
#   tests/ci/install-syft.sh <directory>
#
# Writes <directory>/syft (Linux or macOS, amd64 or arm64) and prints its version.
#
# Updating: Renovate's regex manager (.github/renovate.json, T17-4) raises
# SYFT_VERSION on the line after the `# renovate:` comment. The checksums below
# belong to CHECKSUMS_FOR and must be replaced in the same change, from
# syft_<version>_checksums.txt of that release (also shown on the release page).
# Until then this script stops before downloading; it never installs a binary
# it has not verified.
set -euo pipefail

# renovate: datasource=github-releases depName=anchore/syft
readonly SYFT_VERSION=1.57.2
readonly CHECKSUMS_FOR=1.57.2

if [[ $# -ne 1 || $1 == -* ]]; then
    echo "usage: $0 <directory>" >&2
    exit 2
fi
dest="$1"

if [[ "${SYFT_VERSION}" != "${CHECKSUMS_FOR}" ]]; then
    echo "install-syft: the pinned checksums are for syft ${CHECKSUMS_FOR}, not ${SYFT_VERSION};" \
        "copy the new ones from syft_${SYFT_VERSION}_checksums.txt into $0" >&2
    exit 1
fi

case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) echo "install-syft: unsupported system $(uname -s)" >&2; exit 2 ;;
esac
case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) echo "install-syft: unsupported machine $(uname -m)" >&2; exit 2 ;;
esac
case "${os}_${arch}" in
    linux_amd64) expected=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b ;;
    linux_arm64) expected=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6 ;;
    darwin_amd64) expected=73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908 ;;
    darwin_arm64) expected=38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224 ;;
esac

name="syft_${SYFT_VERSION}_${os}_${arch}.tar.gz"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
    --output "${work}/${name}" "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${name}"
if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${work}/${name}" | cut -d' ' -f1)"
else
    actual="$(shasum -a 256 "${work}/${name}" | cut -d' ' -f1)"
fi
if [[ "${actual}" != "${expected}" ]]; then
    echo "install-syft: checksum mismatch for ${name}" >&2
    echo "  expected (pinned): ${expected}" >&2
    echo "  actual:            ${actual}" >&2
    exit 1
fi
tar --extract --gzip --file "${work}/${name}" --directory "${work}" syft
mkdir -p "${dest}"
install -m 0755 "${work}/syft" "${dest}/syft"
echo "install-syft: ${dest}/syft $("${dest}/syft" version | sed -n 's/^Version: *//p') (${name}, sha256 ${actual})"

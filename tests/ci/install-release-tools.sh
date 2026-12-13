#!/usr/bin/env bash
# Install the release job's signing and registry tools (T17 §4.8.5, §4.9) at
# their pinned versions, each checked against its pinned sha256 first:
#   cosign  Sigstore keyless signing of the images and SHA256SUMS (decision Q9)
#   oras    pushes the image archives by digest, the index, and the tags
#
#   tests/ci/install-release-tools.sh <directory>
#
# Writes <directory>/cosign and <directory>/oras (Linux or macOS, amd64 or
# arm64) and prints their versions.
#
# Updating: Renovate's regex manager (.github/renovate.json, T17-4) raises a
# *_VERSION on the line after its `# renovate:` comment. The checksums belong
# to *_CHECKSUMS_FOR and must be replaced in the same change: cosign's from
# cosign_checksums.txt, oras's from oras_<version>_checksums.txt of that
# release (cross-check them with the digests GitHub shows for the assets).
# Until then this script stops before downloading; it never installs a binary
# it has not verified.
set -euo pipefail

# renovate: datasource=github-releases depName=sigstore/cosign
readonly COSIGN_VERSION=3.1.6
readonly COSIGN_CHECKSUMS_FOR=3.1.6
# renovate: datasource=github-releases depName=oras-project/oras
readonly ORAS_VERSION=1.4.0
readonly ORAS_CHECKSUMS_FOR=1.4.0

if [[ $# -ne 1 || $1 == -* ]]; then
    echo "usage: $0 <directory>" >&2
    exit 2
fi
dest="$1"

if [[ "${COSIGN_VERSION}" != "${COSIGN_CHECKSUMS_FOR}" ]]; then
    echo "install-release-tools: the pinned cosign checksums are for ${COSIGN_CHECKSUMS_FOR}, not ${COSIGN_VERSION};" \
        "copy the new ones from cosign_checksums.txt of v${COSIGN_VERSION} into $0" >&2
    exit 1
fi
if [[ "${ORAS_VERSION}" != "${ORAS_CHECKSUMS_FOR}" ]]; then
    echo "install-release-tools: the pinned oras checksums are for ${ORAS_CHECKSUMS_FOR}, not ${ORAS_VERSION};" \
        "copy the new ones from oras_${ORAS_VERSION}_checksums.txt into $0" >&2
    exit 1
fi

case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) echo "install-release-tools: unsupported system $(uname -s)" >&2; exit 2 ;;
esac
case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) echo "install-release-tools: unsupported machine $(uname -m)" >&2; exit 2 ;;
esac
case "${os}_${arch}" in
    linux_amd64)
        cosign_sha256=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
        oras_sha256=d8e1dce2fd8ce996f1d901845b688eb0cf505a6082897606f053825bb47935d1 ;;
    linux_arm64)
        cosign_sha256=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
        oras_sha256=0791fc200831563e498638d30e8ee8aac20ad1da2610760120fe3f770e12a8a4 ;;
    darwin_amd64)
        cosign_sha256=a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549
        oras_sha256=17d5c1b435023fe86c3a36bfbf048ac352c61484350c5250ce31131f104a2802 ;;
    darwin_arm64)
        cosign_sha256=0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba
        oras_sha256=0a7f499bb28793a97bd0939de8654607e753ff6082fd72697a700868b9cdab53 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# fetch <url> <file> <expected sha256>: download, then refuse anything but the pinned bytes.
fetch() {
    curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 --output "$2" "$1"
    local actual
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$2" | cut -d' ' -f1)"
    else
        actual="$(shasum -a 256 "$2" | cut -d' ' -f1)"
    fi
    if [[ "${actual}" != "$3" ]]; then
        echo "install-release-tools: checksum mismatch for $(basename "$2")" >&2
        echo "  expected (pinned): $3" >&2
        echo "  actual:            ${actual}" >&2
        exit 1
    fi
}

cosign_name="cosign-${os}-${arch}"
oras_name="oras_${ORAS_VERSION}_${os}_${arch}.tar.gz"
fetch "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/${cosign_name}" \
    "${work}/${cosign_name}" "${cosign_sha256}"
fetch "https://github.com/oras-project/oras/releases/download/v${ORAS_VERSION}/${oras_name}" \
    "${work}/${oras_name}" "${oras_sha256}"
tar --extract --gzip --file "${work}/${oras_name}" --directory "${work}" oras

mkdir -p "${dest}"
install -m 0755 "${work}/${cosign_name}" "${dest}/cosign"
install -m 0755 "${work}/oras" "${dest}/oras"
echo "install-release-tools: ${dest}/cosign ${COSIGN_VERSION} (${cosign_name}, sha256 ${cosign_sha256})"
echo "install-release-tools: ${dest}/oras ${ORAS_VERSION} (${oras_name}, sha256 ${oras_sha256})"
"${dest}/cosign" version
"${dest}/oras" version

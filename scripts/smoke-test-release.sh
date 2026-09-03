#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
VERSION="${VERSION#v}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"

if [[ ! -d "${DIST_DIR}" ]]; then
    echo "ERROR: ${DIST_DIR} not found. Run scripts/build-release.sh first." >&2
    exit 1
fi

echo "==> Verifying release checksums..."
(
    cd "${DIST_DIR}"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c checksums.txt
    else
        shasum -a 256 -c checksums.txt
    fi
)

echo "==> Verifying release archive contents..."
ARCHS=("amd64" "arm64")
for ARCH in "${ARCHS[@]}"; do
    TARBALL="${DIST_DIR}/pgsafe_${VERSION}_linux_${ARCH}.tar.gz"
    if [[ ! -f "${TARBALL}" ]]; then
        echo "ERROR: Missing release tarball: ${TARBALL}" >&2
        exit 1
    fi
    tar -tzf "${TARBALL}" | grep -q "^pgsafe$" || { echo "Missing pgsafe binary in ${TARBALL}" >&2; exit 1; }
    tar -tzf "${TARBALL}" | grep -q "^README.md$" || { echo "Missing README.md in ${TARBALL}" >&2; exit 1; }
    tar -tzf "${TARBALL}" | grep -q "^LICENSE$" || { echo "Missing LICENSE in ${TARBALL}" >&2; exit 1; }
done
echo "✓ All archives contain pgsafe, README.md, and LICENSE."

# Mandatory Docker validation: no false-positive PASS path permitted
if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: Docker is required for multi-arch artifact execution smoke tests." >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker daemon is not running. Docker is required for multi-arch artifact execution smoke tests." >&2
    exit 1
fi

echo "==> Smoke-testing extracted tarball binaries via Docker..."
EXPECTED_HUMAN="pgsafe version ${VERSION}"
EXPECTED_JSON="{\"version\":\"${VERSION}\"}"

for ARCH in "${ARCHS[@]}"; do
    echo "--> Testing packaged linux/${ARCH} artifact..."
    TARBALL="${DIST_DIR}/pgsafe_${VERSION}_linux_${ARCH}.tar.gz"
    STAGE_DIR=$(mktemp -d "${DIST_DIR}/.smoke_test_XXXXXX")

    tar -xzf "${TARBALL}" -C "${STAGE_DIR}"

    BIN="${STAGE_DIR}/pgsafe"
    if [[ ! -x "${BIN}" ]]; then
        echo "ERROR: Extracted binary ${BIN} is not executable." >&2
        rm -rf "${STAGE_DIR}"
        exit 1
    fi

    # Verify architecture and static linkage on the extracted binary
    file "${BIN}" | grep -q "ELF 64-bit LSB" || { echo "linux/${ARCH} binary is not ELF 64-bit" >&2; exit 1; }
    file "${BIN}" | grep -q "statically linked" || { echo "linux/${ARCH} binary is not statically linked" >&2; exit 1; }
    if [[ "${ARCH}" == "amd64" ]]; then
        file "${BIN}" | grep -q "x86-64" || { echo "linux/amd64 binary architecture is not x86-64" >&2; exit 1; }
    elif [[ "${ARCH}" == "arm64" ]]; then
        file "${BIN}" | grep -q "ARM aarch64" || { echo "linux/arm64 binary architecture is not ARM aarch64" >&2; exit 1; }
    fi

    # Test exact version strings via Docker
    ACTUAL_HUMAN=$(docker run --rm --platform "linux/${ARCH}" -v "${BIN}:/usr/local/bin/pgsafe:ro" alpine /usr/local/bin/pgsafe --version)
    if [[ "${ACTUAL_HUMAN}" != "${EXPECTED_HUMAN}" ]]; then
        echo "ERROR: linux/${ARCH} version mismatch: expected '${EXPECTED_HUMAN}', got '${ACTUAL_HUMAN}'" >&2
        rm -rf "${STAGE_DIR}"
        exit 1
    fi

    ACTUAL_JSON=$(docker run --rm --platform "linux/${ARCH}" -v "${BIN}:/usr/local/bin/pgsafe:ro" alpine /usr/local/bin/pgsafe version --json)
    if [[ "${ACTUAL_JSON}" != "${EXPECTED_JSON}" ]]; then
        echo "ERROR: linux/${ARCH} JSON version mismatch: expected '${EXPECTED_JSON}', got '${ACTUAL_JSON}'" >&2
        rm -rf "${STAGE_DIR}"
        exit 1
    fi

    docker run --rm --platform "linux/${ARCH}" -v "${BIN}:/usr/local/bin/pgsafe:ro" alpine /usr/local/bin/pgsafe --help >/dev/null

    rm -rf "${STAGE_DIR}"
    echo "✓ linux/${ARCH} packaged artifact verified: exact version '${VERSION}' & static ELF execution OK."
done

echo "==> All release smoke tests PASSED."

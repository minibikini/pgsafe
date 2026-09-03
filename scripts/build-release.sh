#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
# Strip leading 'v' if present for consistency
VERSION="${VERSION#v}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"

echo "==> Building pgsafe v${VERSION} release artifacts..."
rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

ARCHS=("amd64" "arm64")

for ARCH in "${ARCHS[@]}"; do
    echo "--> Compiling linux/${ARCH}..."
    BIN_NAME="pgsafe-linux-${ARCH}"
    BIN_PATH="${DIST_DIR}/${BIN_NAME}"

    CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build \
        -trimpath \
        -ldflags="-s -w -X github.com/minibikini/pgsafe/cmd.version=${VERSION}" \
        -o "${BIN_PATH}" \
        "${REPO_ROOT}"

    chmod +x "${BIN_PATH}"

    # Create release tarball with binary, README, and LICENSE
    TARBALL_NAME="pgsafe_${VERSION}_linux_${ARCH}.tar.gz"
    STAGE_DIR=$(mktemp -d)
    cp "${BIN_PATH}" "${STAGE_DIR}/pgsafe"
    cp "${REPO_ROOT}/README.md" "${STAGE_DIR}/README.md"
    cp "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/LICENSE"

    tar -czf "${DIST_DIR}/${TARBALL_NAME}" -C "${STAGE_DIR}" pgsafe README.md LICENSE
    rm -rf "${STAGE_DIR}"
done

echo "--> Generating checksums.txt..."
(
    cd "${DIST_DIR}"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum pgsafe_*.tar.gz > checksums.txt
    else
        shasum -a 256 pgsafe_*.tar.gz > checksums.txt
    fi
)

echo "==> Release artifacts ready in ${DIST_DIR}:"
ls -la "${DIST_DIR}"

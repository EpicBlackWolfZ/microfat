#!/usr/bin/env bash
# Build host or cross-architecture products with explicit metadata and baseline stubs.
set -euo pipefail
IFS=$'\n\t'

GO="${GO:-go}"
BIN_DIR="${BIN_DIR:-bin}"
HOST_ARCH="${HOST_ARCH:-$("${GO}" env GOARCH)}"
ARCH="${1:?expected host, amd64 or arm64}"
SUFFIX=""
if [ "${ARCH}" = host ]; then
    ARCH="${HOST_ARCH}"
else
    SUFFIX="-${ARCH}"
    export GOOS=linux GOARCH="${ARCH}"
fi
case "${ARCH}" in
    amd64|arm64) ;;
    *) echo "Unsupported build architecture: ${ARCH}" >&2; exit 1 ;;
esac
LDFLAGS="${LDFLAGS:--s -w -X github.com/EpicBlackWolfZ/microfat/internal/version.Version=${VERSION:-dev} -X github.com/EpicBlackWolfZ/microfat/internal/version.Commit=${COMMIT:-none} -X github.com/EpicBlackWolfZ/microfat/internal/version.Date=${DATE:-unknown} -X github.com/EpicBlackWolfZ/microfat/internal/version.BuiltBy=task -X github.com/EpicBlackWolfZ/microfat/internal/version.Vendor=EpicBlackWolfZ}"
mkdir -p "${BIN_DIR}"
"${GO}" build -ldflags="${LDFLAGS}" -o "${BIN_DIR}/microfat${SUFFIX}" ./cmd/microfat

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
COMMIT_META="${COMMIT:-}"
if [ -z "${COMMIT_META}" ] || [ "${COMMIT_META}" = "none" ]; then
    COMMIT_META="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
fi
bash "${SCRIPT_DIR}/build-rust-stubs.sh" \
    "${ARCH}" "${BIN_DIR}/microfat-stub${SUFFIX}" "${BIN_DIR}/microfat-stub-minimal${SUFFIX}" "${COMMIT_META}"
CGO_ENABLED=0 "${GO}" build -ldflags="${LDFLAGS}" -o "${BIN_DIR}/microfat-install${SUFFIX}" ./cmd/microfat-install
printf 'Built %s CLI, Rust full/minimal launchers and native installer helper in %s\n' "${ARCH}" "${BIN_DIR}"

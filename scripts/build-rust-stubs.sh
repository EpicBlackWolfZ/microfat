#!/usr/bin/env bash
# Build static musl Rust launcher stubs for amd64 or arm64 and place them at target paths.
set -euo pipefail
IFS=$'\n\t'

ARCH="${1:?usage: build-rust-stubs.sh <amd64|arm64> <full_out_path> <minimal_out_path> [commit]}"
FULL_OUT="${2:?usage: build-rust-stubs.sh <amd64|arm64> <full_out_path> <minimal_out_path> [commit]}"
MINIMAL_OUT="${3:?usage: build-rust-stubs.sh <amd64|arm64> <full_out_path> <minimal_out_path> [commit]}"
COMMIT_ARG="${4:-${COMMIT:-}}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"

RUST_VERSION=""
# shellcheck source=../.config/tool-versions.env
source "${REPO_ROOT}/.config/tool-versions.env"
: "${RUST_VERSION:?missing shared RUST_VERSION}"

case "${ARCH}" in
    amd64) RUST_TARGET="x86_64-unknown-linux-musl" ;;
    arm64) RUST_TARGET="aarch64-unknown-linux-musl" ;;
    *)
        printf 'Unsupported Rust stub target architecture: %s\n' "${ARCH}" >&2
        exit 1
        ;;
esac

if [ -z "${COMMIT_ARG}" ]; then
    COMMIT_ARG="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
fi

export RUSTUP_TOOLCHAIN="${RUST_VERSION}"
export MICROFAT_BUILD_COMMIT="${COMMIT_ARG}"

(
    cd -- "${REPO_ROOT}/rust"
    cargo build --release --locked --target "${RUST_TARGET}" -p microfat-stub-minimal -p microfat-stub-full
)

RELEASE_DIR="${REPO_ROOT}/rust/target/${RUST_TARGET}/release"
mkdir -p -- "$(dirname -- "${FULL_OUT}")" "$(dirname -- "${MINIMAL_OUT}")"
cp -- "${RELEASE_DIR}/microfat-stub-full" "${FULL_OUT}"
cp -- "${RELEASE_DIR}/microfat-stub-minimal" "${MINIMAL_OUT}"
chmod 0755 -- "${FULL_OUT}" "${MINIMAL_OUT}"

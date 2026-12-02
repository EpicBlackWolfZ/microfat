#!/usr/bin/env bash
# Build reproducible static musl Rust launcher stubs for amd64 or arm64 and place them at target paths.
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

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git -C "${REPO_ROOT}" log -1 --format=%ct 2>/dev/null || echo 0)"
fi

export RUSTUP_TOOLCHAIN="${RUST_VERSION}"
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH
export MICROFAT_BUILD_COMMIT="${COMMIT_ARG}"

ACTUAL_RUSTC="$(rustc --version)"
case "${ACTUAL_RUSTC}" in
    "rustc ${RUST_VERSION} "*|"rustc ${RUST_VERSION}-"*) ;;
    *)
        printf 'Pinned Rust toolchain rustc %s required, got: %s\n' "${RUST_VERSION}" "${ACTUAL_RUSTC}" >&2
        exit 1
        ;;
esac

CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
RUST_SYSROOT="$(rustc --print sysroot)"

# Setting CARGO_ENCODED_RUSTFLAGS overrides rust/.cargo/config.toml target rustflags,
# so preserve every static musl flag explicitly alongside reproducible path remapping.
rustflags=(
    "-C" "linker-flavor=ld.lld"
    "-C" "target-feature=+crt-static"
    "-C" "force-unwind-tables=no"
    "-C" "link-arg=--gc-sections"
    "-C" "link-arg=--icf=safe"
    "--remap-path-prefix=${REPO_ROOT}=/microfat"
    "--remap-path-prefix=${CARGO_HOME_DIR}=/cargo"
    "--remap-path-prefix=${RUST_SYSROOT}=/rustc/${RUST_VERSION}"
)
if [ "${ARCH}" = "amd64" ]; then
    rustflags=("-C" "relocation-model=static" "${rustflags[@]}")
fi

CARGO_ENCODED_RUSTFLAGS=""
for flag in "${rustflags[@]}"; do
    if [ -n "${CARGO_ENCODED_RUSTFLAGS}" ]; then
        CARGO_ENCODED_RUSTFLAGS+=$'\x1f'
    fi
    CARGO_ENCODED_RUSTFLAGS+="${flag}"
done
export CARGO_ENCODED_RUSTFLAGS

(
    cd -- "${REPO_ROOT}/rust"
    cargo build --release --locked --target "${RUST_TARGET}" -p microfat-stub-minimal -p microfat-stub-full
)

RELEASE_DIR="${REPO_ROOT}/rust/target/${RUST_TARGET}/release"
mkdir -p -- "$(dirname -- "${FULL_OUT}")" "$(dirname -- "${MINIMAL_OUT}")"
cp -- "${RELEASE_DIR}/microfat-stub-full" "${FULL_OUT}"
cp -- "${RELEASE_DIR}/microfat-stub-minimal" "${MINIMAL_OUT}"
chmod 0755 -- "${FULL_OUT}" "${MINIMAL_OUT}"
touch -d "@${SOURCE_DATE_EPOCH}" -- "${FULL_OUT}" "${MINIMAL_OUT}"

#!/usr/bin/env bash
# Verify bit-for-bit reproducible release snapshot builds (Concurrent vs Serialized) across Go and Rust musl stubs.
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
cd -- "${REPO_ROOT}"

skip_steps='publish,sign,announce,validate'
if ! command -v cdx-convert >/dev/null 2>&1; then
    if [ "${MICROFAT_SBOM_TESTS:-}" = "required" ]; then
        printf 'Install pinned cdx-convert with scripts/install-cdxgen.sh; MICROFAT_SBOM_TESTS=required forbids skipping SBOMs\n' >&2
        exit 1
    fi
    skip_steps="${skip_steps},sbom"
fi

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git -C "${REPO_ROOT}" log -1 --format=%ct)"
fi
export SOURCE_DATE_EPOCH

mkdir -p "${REPO_ROOT}/.work/repro"
rm -f "${REPO_ROOT}/.work/repro/concurrent-checksums.txt" "${REPO_ROOT}/.work/repro/serialized-checksums.txt"

goreleaser release --snapshot --clean --skip="${skip_steps}"
cp "${REPO_ROOT}/dist/checksums.txt" "${REPO_ROOT}/.work/repro/concurrent-checksums.txt"

# Wipe Rust build outputs so the second pass recompiles both Go binaries and static musl Rust stubs from scratch.
rm -rf "${REPO_ROOT}/rust/target"
goreleaser release --snapshot --clean --parallelism=1 --skip="${skip_steps}"
cp "${REPO_ROOT}/dist/checksums.txt" "${REPO_ROOT}/.work/repro/serialized-checksums.txt"

test -s "${REPO_ROOT}/.work/repro/concurrent-checksums.txt"
test -s "${REPO_ROOT}/.work/repro/serialized-checksums.txt"
diff -u "${REPO_ROOT}/.work/repro/concurrent-checksums.txt" "${REPO_ROOT}/.work/repro/serialized-checksums.txt"
printf '[OK] Reproducible build determinism verified across all snapshot artifacts.\n'

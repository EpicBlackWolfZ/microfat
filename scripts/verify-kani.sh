#!/usr/bin/env bash
# Run Kani bounded model-checking proofs against the verified Rust core.
set -euo pipefail
IFS=$'\n\t'

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
unset RUSTUP_TOOLCHAIN

kani_bin=""
if command -v kani-driver >/dev/null; then
    kani_bin="kani-driver"
elif command -v kani >/dev/null; then
    kani_bin="kani"
else
    echo 'Install pinned Kani before running verify-kani; Kani verification cannot be skipped' >&2
    exit 1
fi

kani_jobs="${KANI_JOBS:-4}"
kani_out="$("${kani_bin}" rust/crates/microfat-stub-core/src/lib.rs --jobs "${kani_jobs}" --output-format=terse)"
printf '%s\n' "${kani_out}"
if ! grep -Fq 'Complete - 38 successfully verified harnesses, 0 failures, 38 total.' <<< "${kani_out}"; then
    echo 'Kani verification did not report all 38 harnesses verified with 0 failures' >&2
    exit 1
fi

# Mutant check: misclassifying MICROFAT_EXEC_MODE as an internal stripped key must fail Kani.
tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "${tmp_dir}"' EXIT
cp -R rust/crates/microfat-stub-core/src "${tmp_dir}/src"
sed -i 's/b"MICROFAT_DISPATCH_MODE"/b"MICROFAT_EXEC_MODE"/' "${tmp_dir}/src/policy.rs"
if mutant_out="$("${kani_bin}" "${tmp_dir}/src/lib.rs" --harness policy::kani_proofs::verify_internal_env_scrubber_preserves_exec_mode --output-format=terse 2>&1)"; then
    printf '%s\n' "${mutant_out}" >&2
    echo 'Kani mutant regression check unexpectedly passed!' >&2
    exit 1
fi
printf 'Kani verified 38/38 harnesses and rejected mutant.\n'

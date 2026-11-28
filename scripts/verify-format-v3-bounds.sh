#!/usr/bin/env bash
# Check Format v3 bounds laws and mutant sensitivity against the Go verification source.
set -euo pipefail
IFS=$'\n\t'

script_dir="$(dirname -- "${BASH_SOURCE[0]}")"
bash "${script_dir}/verify-gobra.sh" 'format v3 bounds' internal/format/v3_bounds.go
bash "${script_dir}/verify-gobra-mutant.sh" 'format v3 block bounds' internal/format/v3_bounds.go 's/return offset + compressedSize, nil/return offset + compressedSize - 1, nil/'
bash "${script_dir}/verify-gobra-mutant.sh" 'format v3 extent step' internal/format/v3_bounds.go 's/return variantOffset + length, nil/return expectedOffset, nil/'

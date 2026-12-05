#!/usr/bin/env bash
# Install pinned Z3 theorem prover for CI and local formal SMT verification.
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=../.config/tool-versions.env
source "$(dirname -- "${BASH_SOURCE[0]}")/../.config/tool-versions.env"
: "${Z3_LINUX_AMD64:?missing shared Z3 pin}" "${Z3_LINUX_AMD64_GLIBC:?missing shared Z3 glibc suffix}"

z3_dest="${1:?usage: install-z3.sh DESTINATION_DIRECTORY}"
host_platform="$(uname -sm)"
if [[ "${host_platform}" != 'Linux x86_64' ]]; then
    echo 'This pinned Z3 installer requires Linux x86-64' >&2
    exit 1
fi

if [[ ! "${Z3_LINUX_AMD64_GLIBC}" =~ ^[0-9]+\.[0-9]+$ ]]; then
    printf 'Invalid Z3_LINUX_AMD64_GLIBC=%q (expected MAJOR.MINOR, e.g. 2.43)\n' "${Z3_LINUX_AMD64_GLIBC}" >&2
    exit 1
fi

z3_tag="${Z3_LINUX_AMD64%@*}"
z3_ver="${z3_tag#z3-}"
z3_ver="${z3_ver#v}"
z3_sha="${Z3_LINUX_AMD64#*@}"

if [[ ! "${z3_ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf 'Invalid Z3_LINUX_AMD64 version %q in pin %q\n' "${z3_ver}" "${Z3_LINUX_AMD64}" >&2
    exit 1
fi

if [[ ! "${z3_sha}" =~ ^[a-f0-9]{64}$ ]]; then
    printf 'Invalid Z3_LINUX_AMD64 SHA-256 digest %q in pin %q\n' "${z3_sha}" "${Z3_LINUX_AMD64}" >&2
    exit 1
fi

z3_stem="z3-${z3_ver}-x64-glibc-${Z3_LINUX_AMD64_GLIBC}"
z3_url="https://github.com/Z3Prover/z3/releases/download/z3-${z3_ver}/${z3_stem}.zip"
z3_bin_rel="${z3_stem}/bin/z3"

tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "${tmp_dir}"' EXIT
z3_archive="${tmp_dir}/z3.zip"

if ! curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.3 --max-time 180 \
    "${z3_url}" -o "${z3_archive}"; then
    printf 'Failed to download Z3 (%s, Z3_LINUX_AMD64_GLIBC=%s) from %s\n' \
        "${Z3_LINUX_AMD64}" "${Z3_LINUX_AMD64_GLIBC}" "${z3_url}" >&2
    exit 1
fi

if ! printf '%s  %s\n' "${z3_sha}" "${z3_archive}" | sha256sum --check --status; then
    printf 'SHA-256 mismatch for Z3 (%s): expected %s for archive %s\n' \
        "${Z3_LINUX_AMD64}" "${z3_sha}" "${z3_archive}" >&2
    exit 1
fi

unzip -q "${z3_archive}" -d "${tmp_dir}"
if [[ ! -f "${tmp_dir}/${z3_bin_rel}" ]]; then
    printf 'Expected Z3 binary %s missing inside unpacked archive %s\n' "${z3_bin_rel}" "${z3_archive}" >&2
    exit 1
fi

mkdir -p -- "${z3_dest}"
install -m 0755 "${tmp_dir}/${z3_bin_rel}" "${z3_dest}/z3"

if ! "${z3_dest}/z3" --version; then
    printf 'Installed Z3 binary (%s, Z3_LINUX_AMD64_GLIBC=%s) failed to execute on this host; check host glibc compatibility.\n' \
        "${Z3_LINUX_AMD64}" "${Z3_LINUX_AMD64_GLIBC}" >&2
    exit 1
fi

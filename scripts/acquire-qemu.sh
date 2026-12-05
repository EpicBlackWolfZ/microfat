#!/usr/bin/env bash
# Extract authenticated Ubuntu package bytes without installing binfmt handlers.
set -euo pipefail
IFS=$'\n\t'

output=${1:?usage: acquire-qemu.sh output-directory}
mkdir -p -- "${output}"
output=$(cd -- "${output}" && pwd)
sudo -n apt-get -o Acquire::AllowInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false update
pkg_name="qemu-user-static"
version=$(apt-cache policy "${pkg_name}" | awk '$1 == "Candidate:" {print $2}')
if [[ -z "${version}" || "${version}" == '(none)' ]]; then
    pkg_name="qemu-user"
    version=$(apt-cache policy "${pkg_name}" | awk '$1 == "Candidate:" {print $2}')
fi
if [[ -z "${version}" || "${version}" == '(none)' ]]; then
    printf 'No authenticated qemu-user-static or qemu-user candidate.\n' >&2
    exit 1
fi
apt-cache show "${pkg_name}=${version}" > "${output}/package-metadata.txt"
digest=$(awk '$1 == "SHA256:" {print $2; exit}' "${output}/package-metadata.txt")
if [[ ! "${digest}" =~ ^[a-f0-9]{64}$ ]]; then
    printf 'Missing package SHA-256 in authenticated APT metadata.\n' >&2
    exit 1
fi
download=$(mktemp -d "${output}/download-XXXXXX")
(
    cd -- "${download}"
    apt-get -o APT::Get::AllowUnauthenticated=false download "${pkg_name}=${version}"
    packages=(*.deb)
    if [[ ${#packages[@]} != 1 ]]; then
        printf 'Expected exactly one emulator package.\n' >&2
        exit 1
    fi
    printf '%s  %s\n' "${digest}" "${packages[0]}" | sha256sum --check --strict
    dpkg-deb --extract "${packages[0]}" extracted
    if [[ -f extracted/usr/bin/qemu-aarch64-static ]]; then
        cp -- extracted/usr/bin/qemu-aarch64-static "${output}/qemu-aarch64-static"
    elif [[ -f extracted/usr/bin/qemu-aarch64 ]]; then
        cp -- extracted/usr/bin/qemu-aarch64 "${output}/qemu-aarch64-static"
    else
        printf 'Missing qemu-aarch64 emulator binary in %s=%s.\n' "${pkg_name}" "${version}" >&2
        exit 1
    fi
)
{
    printf 'APT authenticated package %s=%s\nPackage SHA-256: %s\n' "${pkg_name}" "${version}" "${digest}"
    sha256sum "${output}/qemu-aarch64-static"
    "${output}/qemu-aarch64-static" --version
} > "${output}/provenance.txt"

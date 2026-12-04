#!/usr/bin/env bash
# Exercise a trusted, already-built or authenticated helper on a native host.
# Optional VERSION RELEASE_DIR adds a signed draft; no release assets are changed.
set -euo pipefail
IFS=$'\n\t'
# Capture optional read-only GitHub token only for authenticated candidate
# updater metadata checks; keep download, helper, pack, and payload runs clean.
update_gh_token=${GH_TOKEN:-${GITHUB_TOKEN:-}}
unset GH_TOKEN GITHUB_TOKEN
# shellcheck source=../.config/tool-versions.env
source "$(dirname -- "${BASH_SOURCE[0]}")/../.config/tool-versions.env"
: "${COSIGN_LINUX_AMD64:?missing shared Cosign pin}" "${COSIGN_LINUX_ARM64:?missing shared Cosign pin}"

helper=${1:?absolute trusted helper path required}
output=${2:?absolute evidence directory required}
candidate=${3:-}
release_dir=${4:-}
[[ ${helper} == /* && -f ${helper} && -x ${helper} && ${output} == /* && ${output} != / ]]
[[ -z ${candidate} && -z ${release_dir} || -n ${candidate} && ${release_dir} == /* ]]
(( EUID != 0 )) || { printf 'Run qualification as an ordinary user.\n' >&2; exit 1; }
mkdir -p "${output}"
private=$(mktemp -d "${output}/fixture.XXXXXXXXXX")
trap 'rm -rf -- "${private}"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
host=$(uname -m)
case "${host}" in
    x86_64) arch=amd64; cosign_pin=${COSIGN_LINUX_AMD64} ;;
    aarch64|arm64) arch=arm64; cosign_pin=${COSIGN_LINUX_ARM64} ;;
    *) printf 'Native Linux amd64 or arm64 required.\n' >&2; exit 1 ;;
esac
cosign_version=${cosign_pin%@*}
pin=${cosign_pin#*@}
cosign="${private}/cosign"
curl --fail --silent --show-error --location --max-redirs 5 --proto '=https' --proto-redir '=https' --tlsv1.3 \
    --connect-timeout 15 --max-time 180 --max-filesize 268435456 \
    --output "${cosign}" "https://github.com/sigstore/cosign/releases/download/${cosign_version}/cosign-linux-${arch}"
actual=$(sha256sum < "${cosign}")
[[ ${actual%% *} == "${pin}" ]]
chmod 700 "${cosign}"
fixture_home="${private}/home space"
mkdir "${fixture_home}"
bin="${fixture_home}/.local/bin"
common=(--cosign "${cosign}" --cosign-sha256 "${pin}" --staging-dir "${private}")

record_installed_version() {
    local expected=$1 mode=$2 evidence=$3 observed
    PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
        "${bin}/microfat" --version > "${evidence}"
    read -r observed < "${evidence}"
    [[ ${observed} == "Version: ${expected} (Commit: "* ]] || {
        printf 'Expected installed microfat %s, got %s.\n' "${expected}" "${observed}" >&2
        return 1
    }
}

run_updater() {
    local mode=$1
    shift
    if [[ -n ${update_gh_token} ]]; then
        PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" \
            MICROFAT_EXEC_MODE="${mode}" GH_TOKEN="${update_gh_token}" \
            "${bin}/microfat" update "$@"
    else
        PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" \
            MICROFAT_EXEC_MODE="${mode}" \
            "${bin}/microfat" update "$@"
    fi
}

versions=(0.2.3 0.2.4 0.2.5 0.3.0 0.3.1 0.4.0 0.4.1)
if [[ -n ${candidate} ]]; then versions+=("${candidate}"); fi
for version in "${versions[@]}"; do
    args=(--version "${version}")
    if [[ -n ${candidate} && ${version} == "${candidate}" ]]; then args+=(--release-dir "${release_dir}"); fi
    # No Go, jq, Python, archive program or PATH Cosign is available to the
    # native helper. It may execute only its explicitly authenticated verifier.
    PATH=/nonexistent HOME="${fixture_home}" XDG_DATA_HOME='' XDG_CACHE_HOME="${private}/cache" \
        "${helper}" "${common[@]}" "${args[@]}"
    PATH=/nonexistent HOME="${fixture_home}" XDG_DATA_HOME='' XDG_CACHE_HOME="${private}/cache" \
        "${helper}" "${common[@]}" "${args[@]}"
    for mode in memfd cache; do
        record_installed_version "${version}" "${mode}" "${output}/${version}-${mode}-version.txt"
        PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
            "${bin}/microfat" detect --json > "${output}/${version}-${mode}.json"
        for profile in full minimal; do
            # A trusted fixture helper is also a valid baseline Go ELF payload.
            tier=v1
            if [[ ${arch} == arm64 ]]; then tier=v8.0; fi
            if [[ -n ${candidate} && ${version} == "${candidate}" ]]; then
                for fmt in 2 3; do
                    packed_fmt="${private}/packed-${mode}-${profile}-v${fmt}"
                    PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
                        "${bin}/microfat" pack --format-version "${fmt}" --arch "${arch}" --name installer-qualification \
                        --stub-profile "${profile}" -v "${tier}=${helper}" -o "${packed_fmt}"
                    PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
                        "${bin}/microfat" verify --json "${packed_fmt}" > "${output}/${version}-${mode}-${profile}-v${fmt}-verify.json"
                    PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
                        "${packed_fmt}" --helper-version
                done
            else
                stub_args=(--stub "${bin}/microfat-stub")
                if [[ ${profile} == minimal ]]; then stub_args=(--stub "${bin}/microfat-stub-minimal"); fi
                PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
                    "${bin}/microfat" pack --arch "${arch}" --name installer-qualification "${stub_args[@]}" \
                    -v "${tier}=${helper}" -o "${private}/packed-${mode}-${profile}"
                PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
                    "${private}/packed-${mode}-${profile}" --helper-version
            fi
        done
        if [[ -n ${candidate} && ${version} == "${candidate}" ]]; then
            tier=v1
            if [[ ${arch} == arm64 ]]; then tier=v8.0; fi
            packed_default="${private}/packed-${mode}-default-v3"
            PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
                "${bin}/microfat" pack --format-version 3 --arch "${arch}" --name installer-qualification \
                -v "${tier}=${helper}" -o "${packed_default}"
            PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
                "${bin}/microfat" inspect --buildinfo --json "${packed_default}" > "${output}/${version}-${mode}-default-v3-buildinfo.json"
            PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" MICROFAT_EXEC_MODE="${mode}" \
                "${packed_default}" --helper-version
            help_status=0
            help_output=$(PATH=/nonexistent HOME="${fixture_home}" XDG_CACHE_HOME="${private}/cache" \
                MICROFAT_EXEC_MODE="${mode}" "${packed_default}" --microfat:help 2>&1) || help_status=$?
            (( help_status != 0 )) || { printf 'Expected default minimal stub to reject --microfat:help.\n' >&2; exit 1; }
            [[ ${help_output} == *'disabled in minimal launcher stub profile'* ]] || {
                printf 'Unexpected minimal stub help refusal: %s\n' "${help_output}" >&2
                exit 1
            }
        fi
    done
    if [[ -n ${candidate} && ${version} == "${candidate}" ]]; then
        # Execute the updater inside externally authenticated candidate bytes.
        # Retain the older archive contract and the immediately prior release.
        # Restore the candidate with the trusted helper after each downgrade.
        for mode in memfd cache; do
            for previous in 0.2.5 0.4.1; do
                run_updater "${mode}" --check --version "${previous}" --json \
                    > "${output}/updater-${mode}-${previous}-check.json"
                run_updater "${mode}" --version "${previous}" --allow-downgrade \
                    --cosign "${cosign}" --cosign-sha256 "${pin}" --staging-dir "${private}" --json \
                    > "${output}/updater-${mode}-${previous}-signed-downgrade.json"
                record_installed_version "${previous}" "${mode}" "${output}/updater-${mode}-${previous}-installed.txt"
                PATH=/nonexistent HOME="${fixture_home}" XDG_DATA_HOME='' "${helper}" "${common[@]}" "${args[@]}"
                record_installed_version "${candidate}" "${mode}" "${output}/updater-${mode}-${previous}-restored.txt"
            done
        done
    fi
done
PATH=/nonexistent HOME="${fixture_home}" XDG_DATA_HOME='' "${helper}" --uninstall
[[ ! -e "${fixture_home}/.local/bin/microfat" && ! -L "${fixture_home}/.local/bin/microfat" ]]
[[ -f "${fixture_home}/.local/share/microfat/installations/default/current/microfat" ]]
printf 'PASS native %s: authenticated install/reinstall, full/minimal packing, memfd/cache and conservative uninstall\n' "${arch}"

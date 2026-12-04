#!/usr/bin/env bash
# This bootstrap pins a reviewed helper release, independently of the
# product --version. It becomes usable once those signed assets are published.
# Effects require both the complete function definition and invocation group.
microfat_bootstrap() (
    set -euo pipefail
    IFS=$'\n\t'

    readonly helper_version='0.4.1'
    # renovate: datasource=github-release-attachments depName=sigstore/cosign
    readonly cosign_amd64='v3.1.6@318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6'
    # renovate: datasource=github-release-attachments depName=sigstore/cosign
    readonly cosign_arm64='v3.1.6@bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334'
    readonly repository='https://github.com/nodewright/microfat'
    readonly issuer='https://token.actions.githubusercontent.com'
    readonly metadata_limit=1048576
    readonly executable_limit=268435456
    local arch cosign='' pin='' cosign_pin='' cosign_version staging_parent='' stage='' arg checksum_line expected='' actual
    local asset verifier_info owner mode links parent signer_repository
    local -a forwarded=()

    fail() { printf 'microfat bootstrap: %s\n' "$*" >&2; exit 1; }
    download() {
        curl --fail --silent --show-error --location --max-redirs 5 \
            --proto '=https' --proto-redir '=https' --tlsv1.3 --connect-timeout 15 --max-time 180 \
            --max-filesize "$3" --output "$2" "$1"
    }
    digest() {
        local value
        value=$(sha256sum < "$1")
        printf '%s' "${value%% *}"
    }
    safe_staging_parent() {
        local parent=$1 info owner mode
        [[ ${parent} == /* ]] || fail 'staging parent must be absolute'
        if [[ ${parent} != / && ${parent} == */ ]]; then
            fail 'staging parent must be a clean absolute directory'
        fi
        case "${parent}" in
            */../*|*/..|*/./*|*/.|*//*) fail 'staging parent must be a clean absolute directory' ;;
        esac
        while :; do
            [[ -d ${parent} && ! -L ${parent} ]] || fail "unsafe staging ancestor: ${parent}"
            info=$(stat -c '%u %a' -- "${parent}")
            IFS=' ' read -r owner mode <<< "${info}"
            [[ ${owner} == "${EUID}" || ${owner} == 0 ]] || fail "untrusted staging ancestor owner: ${parent}"
            if (( (8#${mode} & 0022) != 0 )); then
                if [[ ${owner} != 0 ]] || (( (8#${mode} & 01000) == 0 )); then
                    fail "writable staging ancestor: ${parent}"
                fi
            fi
            [[ ${parent} != / ]] || break
            parent=${parent%/*}
            if [[ -z ${parent} ]]; then parent=/; fi
        done
    }

    while (( $# > 0 )); do
        arg=$1
        shift
        case "${arg}" in
            --help|-h)
                printf '%s\n' 'Verified microfat installer (Linux amd64/arm64)' \
                    '  --version VERSION       Exact stable product release (default: latest)' \
                    '  --bin-dir PATH          Entrypoints (default: ~/.local/bin)' \
                    '  --store-dir PATH        Generation store (default: XDG user data)' \
                    '  --staging-dir PATH      Absolute executable temporary directory parent' \
                    '  --cosign PATH --cosign-sha256 HEX   Independently pinned verifier override' \
                    '  --system                Root only; requires explicit bin/store directories' \
                    '  --allow-downgrade       Requires explicit --version' \
                    '  --repair                Repair an owned corrupt installation' \
                    '  --uninstall             Remove owned links, retain generations and user data'
                exit 0
                ;;
            --cosign|--cosign-sha256|--staging-dir)
                (( $# > 0 )) || fail "missing value for ${arg}"
                case "${arg}" in
                    --cosign) cosign=$1 ;;
                    --cosign-sha256) pin=$1 ;;
                    --staging-dir) staging_parent=$1 ;;
                esac
                shift
                ;;
            --cosign=*) cosign=${arg#*=} ;;
            --cosign-sha256=*) pin=${arg#*=} ;;
            --staging-dir=*) staging_parent=${arg#*=} ;;
            *) forwarded+=("${arg}") ;;
        esac
    done

    for arg in uname curl mktemp sha256sum chmod rm stat; do
        command -v "${arg}" >/dev/null 2>&1 || fail "required tool not found: ${arg}"
    done
    arg=$(uname -s)
    [[ ${arg} == Linux ]] || fail 'supported systems are Linux amd64 and arm64'
    arg=$(uname -m)
    case "${arg}" in
        x86_64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) fail 'supported systems are Linux amd64 and arm64' ;;
    esac
    if [[ -n ${cosign} || -n ${pin} ]]; then
        [[ ${cosign} == /* && -f ${cosign} && ! -L ${cosign} && ${pin} =~ ^[0-9a-f]{64}$ ]] ||
            fail 'verifier override requires an absolute regular file and independent lowercase SHA-256 pin'
    elif [[ ${arch} == amd64 ]]; then
        cosign_pin=${cosign_amd64}
        pin=${cosign_pin#*@}
    else
        cosign_pin=${cosign_arm64}
        pin=${cosign_pin#*@}
    fi
    cosign_version=${cosign_pin%@*}
    # Release attachment hashes are pinned alongside their exact version.
    if [[ -n ${staging_parent} ]]; then
        safe_staging_parent "${staging_parent}"
        stage=$(mktemp -d "${staging_parent}/microfat-bootstrap.XXXXXXXXXX")
        forwarded+=(--staging-dir "${staging_parent}")
    else
        safe_staging_parent "${TMPDIR:-/tmp}"
        stage=$(mktemp -d)
    fi
    trap 'rm -rf -- "${stage}"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    chmod 700 "${stage}"
    if [[ -z ${cosign} ]]; then
        cosign="${stage}/cosign"
        download "https://github.com/sigstore/cosign/releases/download/${cosign_version}/cosign-linux-${arch}" \
            "${cosign}" "${executable_limit}"
        actual=$(set -e; digest "${cosign}")
        [[ ${actual} == "${pin}" ]] || fail 'Cosign checksum mismatch; verifier was not executed'
        chmod 700 "${cosign}"
    else
        parent=${cosign%/*}
        safe_staging_parent "${parent:-/}"
        verifier_info=$(stat -c '%u %a %h' -- "${cosign}")
        IFS=' ' read -r owner mode links <<< "${verifier_info}"
        [[ ${owner} == "${EUID}" || ${owner} == 0 ]] || fail 'untrusted verifier owner'
        (( (8#${mode} & 06022) == 0 && links == 1 )) || fail 'unsafe verifier permissions or hardlinks'
        actual=$(set -e; digest "${cosign}")
        [[ ${actual} == "${pin}" ]] || fail 'Cosign checksum mismatch; verifier was not executed'
        [[ -x ${cosign} ]] || fail 'independently supplied verifier is not executable'
    fi
    asset="microfat-install_${helper_version}_linux_${arch}"
    download "${repository}/releases/download/v${helper_version}/checksums.txt" "${stage}/checksums.txt" "${metadata_limit}"
    download "${repository}/releases/download/v${helper_version}/checksums.txt.sig" "${stage}/checksums.txt.sig" "${metadata_limit}"
    # Ambient verifier options must not change the fixed publisher policy.
    # Helper releases prior to 0.5.0 were signed under EpicBlackWolfZ/microfat.
    signer_repository=${repository}
    if [[ ${helper_version} == '0.4.1' ]]; then
        signer_repository='https://github.com/EpicBlackWolfZ/microfat'
    fi
    for arg in ${!COSIGN_@} ${!SIGSTORE_@}; do unset "${arg}"; done
    "${cosign}" verify-blob --certificate-identity "${signer_repository}/.github/workflows/release.yml@refs/tags/v${helper_version}" \
        --certificate-oidc-issuer "${issuer}" --bundle "${stage}/checksums.txt.sig" "${stage}/checksums.txt" ||
        fail 'helper signature verification failed (staging must permit execution; use --staging-dir if necessary)'
    local checksum_pattern='^([[:xdigit:]]{64}) [ *](.+)$'
    while IFS= read -r checksum_line || [[ -n ${checksum_line} ]]; do
        [[ ${checksum_line} =~ ${checksum_pattern} ]] || fail 'invalid signed checksum record'
        if [[ ${BASH_REMATCH[2]} == "${asset}" ]]; then
            [[ -z ${expected} ]] || fail 'duplicate installer helper checksum'
            expected=${BASH_REMATCH[1],,}
        fi
    done < "${stage}/checksums.txt"
    [[ -n ${expected} ]] || fail 'installer helper is missing from signed checksums'
    download "${repository}/releases/download/v${helper_version}/${asset}" "${stage}/helper" "${executable_limit}"
    actual=$(set -e; digest "${stage}/helper")
    [[ ${actual} == "${expected}" ]] || fail 'installer helper checksum mismatch; helper was not executed'
    chmod 700 "${stage}/helper"
    local status=0
    "${stage}/helper" --cosign "${cosign}" --cosign-sha256 "${pin}" "${forwarded[@]}" || status=$?
    if (( status == 126 )); then
        fail 'cannot execute authenticated helper; staging must permit execution (use --staging-dir)'
    fi
    exit "${status}"
)

{
    microfat_bootstrap "$@"
}

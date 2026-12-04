#!/usr/bin/env bash
# Install pinned Hugo Extended, Hextra theme, and client-side vendor JS into .work/.
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# shellcheck source=../.config/tool-versions.env
source "${REPO_ROOT}/.config/tool-versions.env"

: "${HUGO_LINUX_AMD64:?missing shared Hugo amd64 pin}" \
    "${HUGO_LINUX_ARM64:?missing shared Hugo arm64 pin}" \
    "${HEXTRA_SOURCE:?missing shared Hextra source pin}" \
    "${HEXTRA_TARBALL_SHA256:?missing shared Hextra tarball SHA-256}" \
    "${MERMAID_JS:?missing shared Mermaid JS pin}" \
    "${CHARTJS_JS:?missing shared Chart.js pin}"

HUGO_DEST="${HUGO_DEST:-${REPO_ROOT}/.work/hugo}"
THEMES_DEST="${THEMES_DEST:-${REPO_ROOT}/.work/hugo-themes}"
VENDOR_DEST="${VENDOR_DEST:-${REPO_ROOT}/.work/site-vendor}"

case "$(uname -sm)" in
    'Linux x86_64')
        HUGO_ARCH="amd64"
        HUGO_PIN="${HUGO_LINUX_AMD64}"
        ;;
    'Linux aarch64')
        HUGO_ARCH="arm64"
        HUGO_PIN="${HUGO_LINUX_ARM64}"
        ;;
    *)
        echo 'Documentation portal tooling supports Linux x86_64 and Linux aarch64.' >&2
        exit 1
        ;;
esac

HUGO_VERSION="${HUGO_PIN%@*}"
HUGO_SHA256="${HUGO_PIN#*@}"
HEXTRA_VERSION="${HEXTRA_SOURCE%@*}"
HEXTRA_COMMIT="${HEXTRA_SOURCE#*@}"
MERMAID_VERSION="${MERMAID_JS%@*}"
MERMAID_SHA256="${MERMAID_JS#*@}"
CHARTJS_VERSION="${CHARTJS_JS%@*}"
CHARTJS_SHA256="${CHARTJS_JS#*@}"

TMP_DIR=""
cleanup() {
    if [ -n "${TMP_DIR}" ]; then
        rm -rf -- "${TMP_DIR}"
    fi
}
trap cleanup EXIT

ensure_tmp_dir() {
    if [ -z "${TMP_DIR}" ]; then
        TMP_DIR="$(mktemp -d)"
    fi
}

download_https() {
    local url="${1}"
    local output="${2}"
    curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --tlsv1.3 \
        --connect-timeout 15 --max-time 180 \
        "${url}" --output "${output}"
}

verify_sha256() {
    local expected="${1}"
    local file="${2}"
    printf '%s  %s\n' "${expected}" "${file}" | sha256sum --check --status
}

install_hugo() {
    local stamp_file="${HUGO_DEST}/.hugo.stamp"
    local expected_stamp="${HUGO_ARCH}:${HUGO_PIN}"
    if [ -x "${HUGO_DEST}/hugo" ] && [ -f "${stamp_file}" ] && grep -Fxq "${expected_stamp}" "${stamp_file}"; then
        return 0
    fi

    ensure_tmp_dir
    local archive="${TMP_DIR}/hugo.tar.gz"
    local extract_dir="${TMP_DIR}/hugo-extract"
    local url="https://github.com/gohugoio/hugo/releases/download/${HUGO_VERSION}/hugo_extended_${HUGO_VERSION#v}_linux-${HUGO_ARCH}.tar.gz"

    download_https "${url}" "${archive}"
    verify_sha256 "${HUGO_SHA256}" "${archive}"

    mkdir -p -- "${extract_dir}" "${HUGO_DEST}"
    tar -xzf "${archive}" -C "${extract_dir}" hugo
    install -m 0755 "${extract_dir}/hugo" "${HUGO_DEST}/hugo"
    printf '%s\n' "${expected_stamp}" > "${stamp_file}"
    printf 'Installed Hugo Extended %s (%s) with pinned SHA-256.\n' "${HUGO_VERSION}" "${HUGO_ARCH}"
}

install_hextra() {
    local theme_dir="${THEMES_DEST}/hextra"
    local stamp_file="${THEMES_DEST}/.hextra.stamp"
    local expected_stamp="${HEXTRA_SOURCE}:${HEXTRA_TARBALL_SHA256}"
    if [ -d "${theme_dir}/layouts" ] && [ -f "${stamp_file}" ] && grep -Fxq "${expected_stamp}" "${stamp_file}"; then
        return 0
    fi

    ensure_tmp_dir
    local archive="${TMP_DIR}/hextra.tar.gz"
    local extract_dir="${TMP_DIR}/hextra-extract"
    local url="https://github.com/imfing/hextra/archive/${HEXTRA_COMMIT}.tar.gz"

    download_https "${url}" "${archive}"
    verify_sha256 "${HEXTRA_TARBALL_SHA256}" "${archive}"

    mkdir -p -- "${extract_dir}" "${THEMES_DEST}"
    tar -xzf "${archive}" -C "${extract_dir}"
    local unpacked_dir="${extract_dir}/hextra-${HEXTRA_COMMIT}"
    if [ ! -d "${unpacked_dir}/layouts" ]; then
        echo "Unexpected Hextra archive layout for commit ${HEXTRA_COMMIT}." >&2
        exit 1
    fi

    rm -rf -- "${theme_dir}" "${stamp_file}"
    mv -- "${unpacked_dir}" "${theme_dir}"
    printf '%s\n' "${expected_stamp}" > "${stamp_file}"
    printf 'Installed Hextra %s (%s) with pinned SHA-256.\n' "${HEXTRA_VERSION}" "${HEXTRA_COMMIT}"
}

install_vendor_js() {
    local filename="${1}"
    local version="${2}"
    local sha256="${3}"
    local url="${4}"
    local stamp_name="${5}"
    local dest_file="${VENDOR_DEST}/${filename}"
    local stamp_file="${VENDOR_DEST}/${stamp_name}"
    local expected_stamp="${version}@${sha256}"

    if [ -f "${dest_file}" ] && [ -f "${stamp_file}" ] \
        && grep -Fxq "${expected_stamp}" "${stamp_file}" \
        && printf '%s  %s\n' "${sha256}" "${dest_file}" | sha256sum --check --status 2>/dev/null; then
        return 0
    fi

    ensure_tmp_dir
    local tmp_file="${TMP_DIR}/${filename}"
    download_https "${url}" "${tmp_file}"
    verify_sha256 "${sha256}" "${tmp_file}"

    mkdir -p -- "${VENDOR_DEST}"
    install -m 0644 "${tmp_file}" "${dest_file}"
    printf '%s\n' "${expected_stamp}" > "${stamp_file}"
    printf 'Installed %s %s with pinned SHA-256.\n' "${filename}" "${version}"
}

install_hugo
install_hextra
install_vendor_js \
    "mermaid.min.js" \
    "${MERMAID_VERSION}" \
    "${MERMAID_SHA256}" \
    "https://cdn.jsdelivr.net/npm/mermaid@${MERMAID_VERSION}/dist/mermaid.min.js" \
    ".mermaid.stamp"
install_vendor_js \
    "chart.umd.min.js" \
    "${CHARTJS_VERSION}" \
    "${CHARTJS_SHA256}" \
    "https://cdn.jsdelivr.net/npm/chart.js@${CHARTJS_VERSION}/dist/chart.umd.min.js" \
    ".chartjs.stamp"

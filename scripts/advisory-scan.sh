#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

report=${ADVISORY_REPORT:-.work/advisory-scan}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
repository=EpicBlackWolfZ/microfat
status=0

# Freeze current upstream Go and RustSec advisory snapshots so all scans use the same data.
fetch_database() {
    local metadata digest rustsec_commit
    curl --fail --silent --show-error --proto '=https' --proto-redir '=https' --tlsv1.3 --retry 3 --max-time 60 \
        https://vuln.go.dev/vulndb.zip -o "${report}/vulndb.zip"
    sha256sum "${report}/vulndb.zip" > "${report}/vulndb.sha256"
    unzip -q "${report}/vulndb.zip" -d "${report}/vulndb"
    metadata=$(jq -er .modified "${report}/vulndb/index/db.json")
    read -r digest _ < "${report}/vulndb.sha256"
    printf '### Go vulnerability database\n\nUpstream modified: %s  \nSnapshot SHA-256: %s\n' "${metadata}" "${digest}" >> "${summary}"

    if ! command -v cargo-audit >/dev/null; then
        printf '::error::cargo-audit is required for RustSec advisory scanning.\n' >&2
        return 1
    fi
    cargo-audit audit update-db --db "${report}/rustsec-db"
    rustsec_commit=$(git -C "${report}/rustsec-db" rev-parse HEAD)
    printf '%s\n' "${rustsec_commit}" > "${report}/rustsec-db.sha"
    printf '\n### RustSec advisory database\n\nAdvisory DB commit: %s\n' "${rustsec_commit}" >> "${summary}"
}

# Keep running after findings so a single advisory never hides other results.
# Text mode preserves govulncheck's exit status and distinguishes analysis errors.
scan() {
    local name=$1 mode=$2 toolchain=$3
    shift 3
    local result=0 log="${report}/${name}.log"
    govulncheck -db="file://${report}/vulndb" -format=text -show=version,verbose,traces -mode="${mode}" "$@" > "${log}" 2>&1 || result=$?

    {
        printf '\n#### %s (%s)\n\n' "${name}" "${toolchain}"
        case "${result}" in
            0) printf 'Scan completed without a failing finding.\n' ;;
            3) printf 'Govulncheck reported findings (exit 3).\n' ;;
            *) printf 'Scan error (exit %s).\n' "${result}" ;;
        esac
        printf '\n'
        if (( result == 0 || result == 3 )); then
            # Include the result level so package/module observations remain distinct from symbol findings.
            sed -n -E '/^(=== .* Results ===|Vulnerability #[0-9]+: GO-|[[:space:]]+Fixed in:)/s/^/    /p' "${log}"
        else
            tail -n 20 "${log}" | sed 's/^/    /'
        fi
    } >> "${summary}"

    sed 's/^/  /' "${log}"
    if (( result != 0 )); then
        printf '::error::Govulncheck %s (%s mode) exited %s. See the job summary and scan log.\n' "${name}" "${mode}" "${result}"
        status=1
    fi
}

scan_rust() {
    local name=$1 lockfile=$2
    local result=0 log="${report}/${name}.log"
    if ! command -v cargo-audit >/dev/null; then
        printf '::error::cargo-audit is required for RustSec advisory scanning (%s).\n' "${name}" >&2
        status=1
        return
    fi
    cargo-audit audit --db "${report}/rustsec-db" --no-fetch --color never \
        --file "${lockfile}" --deny warnings > "${log}" 2>&1 || result=$?
    {
        printf '\n#### %s (cargo-audit)\n\n' "${name}"
        case "${result}" in
            0) printf 'Scan completed without RustSec findings or warnings.\n' ;;
            *) printf 'Cargo-audit reported findings or error (exit %s).\n' "${result}" ;;
        esac
        printf '\n'
        tail -n 30 "${log}" | sed 's/^/    /'
    } >> "${summary}"

    sed 's/^/  /' "${log}"
    if (( result != 0 )); then
        printf '::error::Cargo-audit %s (%s) exited %s. See the job summary and scan log.\n' "${name}" "${lockfile}" "${result}"
        status=1
    fi
}

scan_source() {
    local toolchain module source
    toolchain=$(go env GOVERSION)
    source=$(git rev-parse HEAD)
    {
        printf '### Source scans\n\nCommit: %s  \nGo toolchain: %s  \n' "${source}" "${toolchain}"
        printf 'Source-mode symbol findings include call traces in the logs. Package and module observations are listed separately.\n'
    } >> "${summary}"
    scan root source "${toolchain}" ./...
    for module in prometheus opentelemetry; do
        scan "${module}" source "${toolchain}" -C "examples/runtimeinfo/${module}" ./...
    done
    scan_rust rust-source rust/Cargo.lock
}

prepare_release() {
    local tag version source
    gh api "repos/${repository}/releases/latest" --jq \
        '{tagName: .tag_name, isDraft: .draft, isImmutable: .immutable, isPrerelease: .prerelease, publishedAt: .published_at}' \
        > "${report}/release.json" || return
    tag=$(jq -er 'select(.isPrerelease == false).tagName | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))' "${report}/release.json") || return
    printf 'Release: %s  \n' "${tag}" >> "${summary}" || return
    gh api "repos/${repository}/commits/${tag}" --jq .sha > "${report}/source.txt" || return
    go run ./internal/cmd/release-audit metadata "${tag}" "${report}/release.json" "${report}/source.txt" || return
    version=${tag#v}
    source=$(<"${report}/source.txt") || return
    printf 'Release source: %s  \n' "${source}" >> "${summary}" || return
    gh release download "${tag}" --repo "${repository}" --dir "${report}/dist" \
        --pattern "microfat_${version}_linux_*" --pattern "microfat-install_${version}_linux_*" --pattern 'checksums.txt*' || return
    env -u GH_TOKEN go run ./internal/cmd/release-audit prepare-advisory --dist "${report}/dist" --output "${report}/prepared" \
        --version "${version}" --source "${source}"
}

scan_release() {
    local arch bin_name rel_path binary name toolchain profile crate_count manifest rust_lock go_rows rust_rows
    printf '\n### Published release binary scans\n\n' >> "${summary}"
    # prepare_release checks each command explicitly so we can retain its error.
    # shellcheck disable=SC2310
    if ! prepare_release > "${report}/verification.log" 2>&1; then
        {
            printf '\nPublished release acquisition or signed-asset verification failed.\n\n'
            tail -n 30 "${report}/verification.log" | sed 's/^/    /'
            if [[ -s "${report}/prepared/commands.jsonl" ]]; then
                jq -r '(.stderr // ""), (.error // "")' "${report}/prepared/commands.jsonl" | tail -n 20 | sed 's/^/    /'
            fi
        } >> "${summary}"
        printf '::error::Published release acquisition or signed-asset verification failed.\n'
        sed 's/^/  /' "${report}/verification.log"
        return 1
    fi
    unset GH_TOKEN
    manifest="${report}/prepared/advisory-manifest.json"
    printf 'Signed assets verified. Binary-mode findings describe symbol observations without source call traces.\n' >> "${summary}"
    printf 'Without usable symbol information, govulncheck can report at module-level precision.\n' >> "${summary}"
    go_rows=$(jq -r '.go_binaries[] | [.arch, .name, .path] | @tsv' "${manifest}")
    while IFS=$'\t' read -r arch bin_name rel_path; do
        [[ -n "${arch}" ]] || continue
        binary="${report}/prepared/${rel_path}"
        name="${arch}-${bin_name}"
        toolchain=$(go version -m -json "${binary}" | jq -er .GoVersion)
        scan "${name}" binary "${toolchain}" "${binary}"
    done <<< "${go_rows}"

    if jq -e '(.rust_binaries | length) > 0' "${manifest}" >/dev/null; then
        printf '\n#### Published Rust stub provenance\n\n' >> "${summary}"
        rust_rows=$(jq -r '.rust_binaries[] | [.arch, .name, .toolchain, .profile, (.crates // {} | length | tostring)] | @tsv' "${manifest}")
        while IFS=$'\t' read -r arch bin_name toolchain profile crate_count; do
            [[ -n "${arch}" ]] || continue
            printf '    %s/%s (%s, profile=%s, crates=%s)\n' \
                "${arch}" "${bin_name}" "${toolchain}" "${profile}" "${crate_count}" >> "${summary}"
        done <<< "${rust_rows}"
    fi

    rust_lock=$(jq -er '.rust_lockfile // ""' "${manifest}")
    if [[ -n "${rust_lock}" ]]; then
        scan_rust published-rust-stubs "${report}/prepared/${rust_lock}"
    else
        printf '\n#### published-rust-stubs (skipped — historical Go stub release)\n\n' >> "${summary}"
    fi
    if [[ ${ADVISORY_FAILURE_PROBE:-false} == true ]]; then
        printf 'Controlled non-Go scan input\n' > "${report}/failure-probe.txt"
        scan failure-probe binary 'controlled scan error' "${report}/failure-probe.txt"
    fi
}

mkdir -p "${report}"
report=$(realpath -e "${report}")
case ${1:-} in
    database) fetch_database ;;
    source) scan_source ;;
    release) scan_release ;;
    *) printf 'Usage: advisory-scan.sh database|source|release\n' >&2; exit 2 ;;
esac
exit "${status}"

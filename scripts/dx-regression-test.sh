#!/usr/bin/env bash
# Regression tests for Taskfile.yml developer workflows, port safety, formatting, and TTY behavior.
set -euo pipefail
IFS=$'\n\t'
shopt -s inherit_errexit

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

FIXTURE_FILE=""
DUMMY_PID=""
DUMMY_PID_2=""
DX_TEMP="$(mktemp -d)"

cleanup() {
    if [ -n "${DUMMY_PID:-}" ]; then
        kill -TERM "${DUMMY_PID}" 2>/dev/null || true
        wait "${DUMMY_PID}" 2>/dev/null || true
    fi

    if [ -n "${DUMMY_PID_2:-}" ]; then
        kill -TERM "${DUMMY_PID_2}" 2>/dev/null || true
        wait "${DUMMY_PID_2}" 2>/dev/null || true
    fi

    rm -rf "${DX_TEMP}"

    if [ -n "${FIXTURE_FILE:-}" ]; then
        rm -f "${FIXTURE_FILE}"
    fi
}
trap cleanup EXIT INT TERM HUP

"${GO:-go}" build -o "${DX_TEMP}/dx-net" ./internal/cmd/dx-net

wait_for_port() {
    local pid="${1}" ready="${2}"
    for _ in {1..50}; do
        if [ -s "${ready}" ]; then
            cat "${ready}"
            return 0
        fi
        if ! kill -0 "${pid}" 2>/dev/null; then
            echo "FAIL: temporary server exited before readiness" >&2
            return 1
        fi
        sleep 0.1
    done
    echo "FAIL: temporary server did not become ready" >&2
    return 1
}

echo "==> Running DX regression test suite..."
bash scripts/format-go-test.sh
bash scripts/task-test.sh

# -----------------------------------------------------------------------------
# 1. TTY and ANSI Escape Behavior
# -----------------------------------------------------------------------------
echo "--> Test 1: Piped output disables ANSI escape codes"
PIPED_HELP="$(task help | cat)"
if printf "%s\n" "${PIPED_HELP}" | grep -F $'\033' >/dev/null; then
    echo "FAIL: task help | cat contained ANSI escape codes"
    exit 1
fi
echo "    PASS: Piped task help output contains no ANSI escape codes"

echo "--> Test 2: NO_COLOR and COLOR=0 disable ANSI escape codes"
NO_COLOR_HELP="$(NO_COLOR=1 task help)"
if printf "%s\n" "${NO_COLOR_HELP}" | grep -F $'\033' >/dev/null; then
    echo "FAIL: NO_COLOR=1 task help contained ANSI escape codes"
    exit 1
fi
COLOR_ZERO_HELP="$(COLOR=0 task help)"
if printf "%s\n" "${COLOR_ZERO_HELP}" | grep -F $'\033' >/dev/null; then
    echo "FAIL: COLOR=0 task help contained ANSI escape codes"
    exit 1
fi
echo "    PASS: NO_COLOR=1 and COLOR=0 strip all ANSI escape codes"

# -----------------------------------------------------------------------------
# 2. Formatting & Verification Enforcement
# -----------------------------------------------------------------------------
echo "--> Test 3: fmt-check and all fail on misformatted code without mutating it"
FIXTURE_FILE="cmd/microfat/dx_regression_fixture.go"
cat << 'EOF' > "${FIXTURE_FILE}"
package main

func badFormatFixture()   {
    return
}
EOF

# Ensure fmt-check fails
FMT_FAIL=0
task fmt-check COLOR=0 >/dev/null 2>&1 || FMT_FAIL=1
if [ "${FMT_FAIL}" -ne 1 ]; then
    echo "FAIL: task fmt-check did not fail on misformatted code"
    rm -f "${FIXTURE_FILE}"
    FIXTURE_FILE=""
    exit 1
fi

# Ensure task all fails and does not silently mutate
ALL_FAIL=0
task all COLOR=0 >/dev/null 2>&1 || ALL_FAIL=1
if [ "${ALL_FAIL}" -ne 1 ]; then
    echo "FAIL: task all did not fail on misformatted code"
    rm -f "${FIXTURE_FILE}"
    FIXTURE_FILE=""
    exit 1
fi

if ! grep -q "func badFormatFixture()   {" "${FIXTURE_FILE}"; then
    echo "FAIL: task all silently mutated the misformatted file!"
    rm -f "${FIXTURE_FILE}"
    FIXTURE_FILE=""
    exit 1
fi

# Ensure task fmt fixes it
task fmt COLOR=0 >/dev/null 2>&1
if grep -q "func badFormatFixture()   {" "${FIXTURE_FILE}"; then
    echo "FAIL: task fmt failed to format the fixture file"
    rm -f "${FIXTURE_FILE}"
    FIXTURE_FILE=""
    exit 1
fi

rm -f "${FIXTURE_FILE}"
FIXTURE_FILE=""
task fmt-check COLOR=0 >/dev/null 2>&1
echo "    PASS: Formatting verification pipeline is strictly non-mutating"

# -----------------------------------------------------------------------------
# 3. Port Safety & Non-Destructive Occupant Preservation
# -----------------------------------------------------------------------------
echo "--> Test 4: Occupied pprof port fails cleanly without killing occupant"
"${DX_TEMP}/dx-net" serve > "${DX_TEMP}/port" &
DUMMY_PID=$!
DUMMY_PORT="$(wait_for_port "${DUMMY_PID}" "${DX_TEMP}/port")"

if ! kill -0 "${DUMMY_PID}" 2>/dev/null; then
    echo "FAIL: Test setup failed - dummy server could not start on port ${DUMMY_PORT}"
    exit 1
fi

CHECK_FAIL=0
task check-leaks PORT="${DUMMY_PORT}" COLOR=0 >/dev/null 2>&1 || CHECK_FAIL=1

if [ "${CHECK_FAIL}" -ne 1 ]; then
    echo "FAIL: task check-leaks succeeded despite occupied port ${DUMMY_PORT}"
    exit 1
fi

if ! kill -0 "${DUMMY_PID}" 2>/dev/null; then
    echo "FAIL: task check-leaks killed unrelated dummy process on port ${DUMMY_PORT}!"
    exit 1
fi

kill -TERM "${DUMMY_PID}" 2>/dev/null || true
wait "${DUMMY_PID}" 2>/dev/null || true
DUMMY_PID=""
echo "    PASS: Port collision on check-leaks preserved occupant process"

echo "--> Test 5: Occupied HTTP_PORT on pprof fails cleanly without killing occupant"
"${DX_TEMP}/dx-net" serve > "${DX_TEMP}/http-port" &
DUMMY_PID_2=$!
DUMMY_HTTP_PORT="$(wait_for_port "${DUMMY_PID_2}" "${DX_TEMP}/http-port")"

if ! kill -0 "${DUMMY_PID_2}" 2>/dev/null; then
    echo "FAIL: Test setup failed - dummy server could not start on port ${DUMMY_HTTP_PORT}"
    exit 1
fi

PPROF_FAIL=0
task pprof HTTP_PORT="${DUMMY_HTTP_PORT}" COLOR=0 >/dev/null 2>&1 || PPROF_FAIL=1

if [ "${PPROF_FAIL}" -ne 1 ]; then
    echo "FAIL: task pprof succeeded despite occupied HTTP_PORT ${DUMMY_HTTP_PORT}"
    exit 1
fi

if ! kill -0 "${DUMMY_PID_2}" 2>/dev/null; then
    echo "FAIL: task pprof killed unrelated dummy process on port ${DUMMY_HTTP_PORT}!"
    exit 1
fi

kill -TERM "${DUMMY_PID_2}" 2>/dev/null || true
wait "${DUMMY_PID_2}" 2>/dev/null || true
DUMMY_PID_2=""
echo "    PASS: Port collision on pprof preserved occupant process"

# -----------------------------------------------------------------------------
# 4. Profile Validation & Exit Status Propagation
# -----------------------------------------------------------------------------
echo "--> Test 6: Unsupported PROFILE name fails immediately with non-zero exit code"
INVALID_PROFILE_FAIL=0
task pprof PROFILE="nonexistent_profile_xyz" COLOR=0 >/dev/null 2>&1 || INVALID_PROFILE_FAIL=1
if [ "${INVALID_PROFILE_FAIL}" -ne 1 ]; then
    echo "FAIL: task pprof succeeded with invalid profile name"
    exit 1
fi
echo "    PASS: Unsupported profile name rejected cleanly"

# -----------------------------------------------------------------------------
# 5. Non-Mutating Module Tidy Verification
# -----------------------------------------------------------------------------
echo "--> Test 7: tidy-check verifies dependencies without modifying go.mod or go.sum"
BEFORE_MOD="$(sha256sum go.mod)"
BEFORE_SUM="$(sha256sum go.sum)"

TIDY_FAIL=0
task tidy-check COLOR=0 >/dev/null 2>&1 || TIDY_FAIL=1
if [ "${TIDY_FAIL}" -ne 0 ]; then
    echo "FAIL: task tidy-check failed on clean repository"
    exit 1
fi

AFTER_MOD="$(sha256sum go.mod)"
AFTER_SUM="$(sha256sum go.sum)"

if [ "${BEFORE_MOD}" != "${AFTER_MOD}" ]; then
    echo "FAIL: task tidy-check modified go.mod!"
    exit 1
fi

if [ "${BEFORE_SUM}" != "${AFTER_SUM}" ]; then
    echo "FAIL: task tidy-check modified go.sum!"
    exit 1
fi
echo "    PASS: task tidy-check is non-mutating and verified dependencies"

echo "--> Test 8: Missing mandatory port helper fails closed"
if GO=/nonexistent/microfat-go BIN_DIR=/nonexistent bash scripts/check-leaks.sh > "${DX_TEMP}/missing-go.log" 2>&1; then
    echo "FAIL: missing Go port helper did not stop profiling"
    exit 1
fi
if ! grep -q "Unable to determine port availability" "${DX_TEMP}/missing-go.log"; then
    echo "FAIL: missing helper did not explain the failed probe"
    exit 1
fi
echo "    PASS: Missing mandatory probe cannot report a free port"

echo "==> All DX regression tests passed successfully!"

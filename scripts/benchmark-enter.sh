#!/usr/bin/env bash
# Enter a private manager leaf before dropping privileges. Child migrations then share a delegated ancestor.
set -euo pipefail
IFS=$'\n\t'

if [[ "${EUID}" != 0 ]]; then
  env_args=()
  for name in \
    PATH HOME USER LOGNAME SHELL TERM LANG LC_ALL TMPDIR \
    XDG_CACHE_HOME XDG_CONFIG_HOME XDG_DATA_HOME XDG_RUNTIME_DIR \
    NO_COLOR COLOR CI \
    GOTOOLCHAIN GOROOT GOPATH GOBIN GOCACHE GOMODCACHE GOENV GOFLAGS CGO_ENABLED \
    CARGO_HOME RUSTUP_HOME RUSTUP_TOOLCHAIN \
    "${!MICROFAT_@}" "${!GITHUB_@}"; do
    if [[ -n "${!name+x}" ]]; then
      env_args+=("${name}=${!name}")
    fi
  done
  exec sudo env "${env_args[@]}" bash "$0" "$@"
fi
root="${1:?delegated root required}"
shift
[[ "${root}" == /sys/fs/cgroup/microfat-ci-* && "${root}" != *..* ]]
cgroup_fstype="$(stat -fc %T "${root}")"
test "${cgroup_fstype}" = cgroup2fs
printf '%s\n' "$$" > "${root}/manager/cgroup.procs"
exec setpriv --reuid="${SUDO_UID:?original uid required}" --regid="${SUDO_GID:?original gid required}" --init-groups "$@"

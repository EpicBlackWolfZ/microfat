# Tutorial: Build and Verify Your First Fat Binary

This hands-on tutorial walks through installing `microfat`, inspecting host CPU and kernel capabilities, compiling three Go microarchitecture variants (`GOAMD64` or `GOARM64`), packaging them into a single self-dispatching Linux executable, and testing runtime dispatch and diagnostics.

> [!NOTE]
> **Published Release vs. `main` (`v0.5.0` Pre-Publication):** Published release installers and Homebrew target `v0.4.1` (Format v2 with Go launcher stubs). If you want `v0.5.0` features (`#![no_std]` Rust stubs and opt-in `--format-version 3`), build from a `main` checkout with `task build` as shown below.

---

## 1. Install `microfat`

Choose either the latest immutable `v0.4.1` release or a local source build from `main`:

### Option A: Published `v0.4.1` Release (Homebrew or Verified Installer)

```bash
# Homebrew on Linux (amd64 / arm64)
brew install --cask nodewright/tap/microfat

# Or verified standalone installer (no Go or preinstalled Cosign required)
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/nodewright/microfat/v0.4.1/scripts/install.sh | bash -s --
```

See [Linux Installation](../installation.md) if you are upgrading from an older `EpicBlackWolfZ/tap` Homebrew installation.

### Option B: Build from a `main` Source Checkout (`v0.5.0` Pre-Publication)

```bash
task build
export PATH="${PWD}/bin:${PATH}"
```

`task build` places `microfat`, `microfat-stub-minimal`, and `microfat-stub` side-by-side in `bin/` so companion stub discovery works automatically.

---

## 2. Inspect Host CPU & Execution Prerequisites

Verify your host microarchitecture tier and confirm that `memfd_create`, sealing, and cache directories are ready:

```bash
microfat detect
microfat doctor --json
```

`microfat detect` reports the highest compatible microarchitecture tier (`v1`–`v4` on `amd64`, or `v8.0`–`v9.5` on `arm64`). `microfat doctor --json` checks CPU features, `memfd_create` + `F_ADD_SEALS`, `$XDG_CACHE_HOME/microfat`, and container cgroup v1/v2 visibility.

---

## 3. Compile Three ISA Variants

Create a small Go workspace (or use your own service) and compile three architecture tiers:

```bash
mkdir -p /tmp/hello-fat && cd /tmp/hello-fat
cat <<'EOF' > main.go
package main

import (
	"fmt"
	"runtime"
)

func main() {
	fmt.Printf("hello from %s/%s\n", runtime.GOOS, runtime.GOARCH)
}
EOF
go mod init example.com/hello-fat
```

Build `amd64` tiers (`v1`, `v3`, `v4`) or `arm64` tiers (`v8.0`, `v8.2`, `v9.0`):

```bash
# On Linux amd64:
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -ldflags='-s -w' -o bin/hello_v1 .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v3 go build -trimpath -ldflags='-s -w' -o bin/hello_v3 .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v4 go build -trimpath -ldflags='-s -w' -o bin/hello_v4 .

# Or on Linux arm64:
# CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOARM64=v8.0 go build -trimpath -ldflags='-s -w' -o bin/hello_v8.0 .
# CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOARM64=v8.2 go build -trimpath -ldflags='-s -w' -o bin/hello_v8.2 .
# CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOARM64=v9.0 go build -trimpath -ldflags='-s -w' -o bin/hello_v9.0 .
```

---

## 4. Package the Fat Binary

### Universal Default (Format v2 + `minimal` Stub)

```bash
microfat pack --name hello-fat \
  --os linux --arch amd64 \
  -v v1=bin/hello_v1 \
  -v v3=bin/hello_v3 \
  -v v4=bin/hello_v4 \
  -o bin/hello-fat
```

For ARM64, pass `--arch arm64` with `-v v8.0=... -v v8.2=... -v v9.0=...`. On `v0.5.0` `main`, `--stub-profile=minimal` is the default (`microfat-stub-minimal`) and Format v2 is the default container format.

### Opt-In `full` Stub & Format v3 Block Deduplication (`main` / Pre-Publication)

To enable `--microfat:*` meta-commands (`--microfat:info`, `--microfat:trim`, `--microfat:prewarm`) and Format v3 block deduplication:

```bash
microfat pack --name hello-fat \
  --stub-profile=full \
  --format-version 3 \
  --dict \
  --os linux --arch amd64 \
  -v v1=bin/hello_v1 \
  -v v3=bin/hello_v3 \
  -v v4=bin/hello_v4 \
  -o bin/hello-fat-v3
```

---

## 5. Inspect, Verify & Test Runtime Dispatch

Inspect the embedded manifest and verify every SHA-256 digest before executing:

```bash
microfat inspect bin/hello-fat
microfat verify bin/hello-fat
```

Now run the packaged binary with detailed launcher diagnostics (`MICROFAT_DEBUG=1`) and test overriding the selected ISA tier (`MICROFAT_FORCE_LEVEL=v1`):

```bash
# Auto-select the best compatible tier and print debug dispatch trace
MICROFAT_DEBUG=1 ./bin/hello-fat

# Force baseline v1 execution (or v8.0 on arm64)
MICROFAT_DEBUG=1 MICROFAT_FORCE_LEVEL=v1 ./bin/hello-fat
```

Look for the selected variant, realized dispatch mode (`memfd` or `cache`), and applied cgroup/Go tuning in stderr.

---

## Next Steps

- Deploy a minimal trimmed image in [Container Deployment & Prewarming](container-deployment.md).
- Explore live CPU, memory, and concurrent workloads in the [Demo & Benchmark Suite](../../examples/demo/README.md).
- Review every flag, subcommand, and environment variable in the [CLI & Stub Reference](../cli-reference.md).

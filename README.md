# Microfat

[![Go Reference](https://pkg.go.dev/badge/github.com/nodewright/microfat.svg)](https://pkg.go.dev/github.com/nodewright/microfat)
[![GitHub Release](https://img.shields.io/github/v/release/nodewright/microfat?logo=github)](https://github.com/nodewright/microfat/releases)
[![CI Status](https://img.shields.io/github/actions/workflow/status/nodewright/microfat/ci.yml?branch=main&logo=github&label=CI)](https://github.com/nodewright/microfat/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/nodewright/microfat/codeql.yml?branch=main&logo=github&label=CodeQL)](https://github.com/nodewright/microfat/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/nodewright/microfat/badge)](https://scorecard.dev/viewer/?uri=github.com/nodewright/microfat)
[![CodeFactor](https://www.codefactor.io/repository/github/nodewright/microfat/badge)](https://www.codefactor.io/repository/github/nodewright/microfat)
[![codecov](https://codecov.io/gh/nodewright/microfat/branch/main/graph/badge.svg)](https://codecov.io/gh/nodewright/microfat/branch/main/graph/badge.svg)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Package multiple CPU microarchitecture Go ELF tiers (`GOAMD64=v1..v4` or `GOARM64=v8.0..v9.5`) into a single self-dispatching Linux executable with zero persistent launcher processes.
Automatic cgroup v1/v2 `GOMEMLIMIT` and `GOMAXPROCS` tuning, SHA-256 integrity checks, and sealed `memfd` or verified cache execution ship inside one portable binary.

**Documentation Portal:** [https://nodewright.github.io/microfat/](https://nodewright.github.io/microfat/) · [CLI Reference](docs/cli-reference.md) · [Architecture](docs/architecture.md) · [Security](SECURITY.md)

---

## How Microfat Works

```mermaid
flowchart LR
    T["Multi-Tier Go ELFs<br/>GOAMD64 v1..v4 / GOARM64 v8.0..v9.5"] --> P["microfat pack<br/>--format-version 2 default or 3 opt-in<br/>--stub-profile=minimal or full"]
    P --> B["Self-Dispatching Linux Executable<br/>[Rust Stub] + [Optional Zstd Dict] + [Payloads / Block Pool] + [Index] + [56B Trailer]"]
```

```mermaid
sequenceDiagram
    participant K as "Linux Kernel"
    participant S as "Rust Stub (PID 100)"
    participant C as "Verified Cache"
    participant M as "Sealed memfd"
    K->>S: execve("./myapp")
    S->>S: Verify 56B trailer & index SHA-256
    S->>S: Probe CPUID / AT_HWCAP & cgroup limits
    S->>C: Read-only lookup (O_NOFOLLOW | O_NONBLOCK, size/uid/mode/SHA-256)
    alt Warm Cache Hit
        C-->>S: Verified regular fd N
        S->>K: execve("/proc/self/fd/N") (same PID 100)
    else Cache Miss or Corrupt Safe Entry
        S->>M: memfd_create, decode, verify SHA-256 & 4-seal (WRITE|SHRINK|GROW|SEAL)
        S->>K: execve("/proc/self/fd/3") (fallback cache materialize if memfd denied)
    end
```

---

## 30-Second Quick Start

### Install (`v0.4.1` Latest Published)

```bash
# Homebrew on Linux (amd64 / arm64)
brew install --cask nodewright/tap/microfat

# Verified standalone installer (no Go or preinstalled Cosign required)
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/nodewright/microfat/v0.4.1/scripts/install.sh | bash -s --

# Source build via Go toolchain (companion Rust stubs require `task build` from a checkout)
go install github.com/nodewright/microfat/cmd/microfat@latest
```

> **Namespace migration (`v0.4.1` -> `v0.5.0`)**: The repository moved from `EpicBlackWolfZ/microfat` to `nodewright/microfat`. Existing `<= v0.4.1` users should switch taps (`brew uninstall --cask microfat && brew untap EpicBlackWolfZ/tap && brew install --cask nodewright/tap/microfat`) or re-run the latest `scripts/install.sh` once when upgrading to `v0.5.0+`; see [Installation & Recovery](docs/installation.md).

### Detect, Doctor & Package

```bash
microfat detect                      # Detect host microarchitecture level (v1..v4 / v8.0..v9.5)
microfat doctor --json               # Audit CPU, memfd_create, cache dir, and cgroup v1/v2 limits

# Default universal pack: Format v2 + minimal Rust stub (~215-223 KiB on v0.5.0 main)
microfat pack --name myapp -v v1=bin/app_v1 -v v3=bin/app_v3 -v v4=bin/app_v4 -o bin/myapp

# Opt-in full stub (--microfat:info/trim/optimize/prewarm) & Format v3 parallel block deduplication
microfat pack --stub-profile=full --format-version 3 --dict --name myapp -v v1=bin/app_v1 -v v3=bin/app_v3 -o bin/myapp
```

Use declarative [`microfat pgo-pack`](docs/advanced-optimizations.md) for YAML/JSON PGO matrix builds, or import [`runtimeinit/autoload`](docs/runtime-tuning.md) for standalone container auto-tuning without the launcher wrapper.

---

## `v0.5.0` Performance & Size Highlights (`main` / Pre-Publication)

Paired native qualification (`run_id=47335809560` on `ubuntu-24.04` & `ubuntu-24.04-arm`, 3-variant `detect --json` payloads) compares `v0.5.0` (`#![no_std]` static-musl Rust stubs, Format v2 default and Format v3 opt-in) against `v0.4.1` Go stubs:

| Metric | `amd64` Result | `arm64` Result | Source |
| :--- | :--- | :--- | :--- |
| **Minimal Stub Size** (`v0.4.1` -> `v0.5.0`) | `2,900,128 B` -> `228,000 B` (`-92.1%`) | `2,752,672 B` -> `220,368 B` (`-92.0%`) | [Paired Results](docs/benchmarks/v050-paired-results.md) |
| **3-Variant `zstd` Bundle** (`v0.4.1` / `v0.5.0-f2` / `v0.5.0-f3`) | `18.41` / `15.86` / `14.65 MiB` (`-20.4%`) | `16.66` / `14.24` / `9.25 MiB` (`-44.5%`, `0.76x` native) | [Paired Results](docs/benchmarks/v050-paired-results.md) |
| **Cold `zstd` Peak RSS** (`v0.5.0` Format v3 vs v2) | `18.94 MiB` vs `32.21 MiB` (`-41.2%`) | `17.39 MiB` vs `29.34 MiB` (`-40.7%`) | [Paired Results](docs/benchmarks/v050-paired-results.md) |
| **Memory Envelopes & Matrix** (`128`/`256`/`512` MiB) | `196/196` pass, `0` OOM (`24` `v0.4.1` `zstd` fails) | `196/196` pass, `0` OOM (`24` `v0.4.1` `zstd` fails); `32/32` matrix | [Paired Results](docs/benchmarks/v050-paired-results.md) |

```mermaid
xychart-beta
    title "3-Variant Fat Bundle Size by Codec (MiB, minimal stub, lower is smaller)"
    x-axis ["amd64 none", "amd64 lz4", "amd64 zstd", "arm64 none", "arm64 lz4", "arm64 zstd"]
    y-axis "Bundle Size (MiB)" 0 --> 45
    bar [42.59, 24.42, 18.41, 39.19, 22.15, 16.66]
    bar [40.04, 21.87, 15.86, 36.77, 19.73, 14.24]
    bar [36.54, 19.65, 14.65, 23.41, 12.47, 9.25]
```

*Series key (left-to-right bars per category):* **1.** `v0.4.1` Format v2 Go stub (`42.59 / 24.42 / 18.41 / 39.19 / 22.15 / 16.66 MiB`) · **2.** `v0.5.0` Format v2 Rust minimal (`40.04 / 21.87 / 15.86 / 36.77 / 19.73 / 14.24 MiB`) · **3.** `v0.5.0` Format v3 Rust minimal (`36.54 / 19.65 / 14.65 / 23.41 / 12.47 / 9.25 MiB`). Native 1-variant baselines: `13.27 MiB` (`amd64`), `12.19 MiB` (`arm64`).

---

## Security & Formal Assurance

- **Fail-Closed Runtime Boundary**: Privilege refusal gate (`uid == euid`, `gid == egid`, `AT_SECURE == 0`, no `security.capability`), SHA-256 trailer/index/block/payload verification, 4-seal `memfd` (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`), and descriptor-bound `O_NOFOLLOW | O_NONBLOCK` cache validation.
- **Supply Chain & Provenance (`v0.5.0+`)**: Cosign OIDC release signatures, SLSA v1.0 Build L2 provenance (`slsa-provenance.sigstore.json`), CycloneDX 1.7 / SPDX 3.0.1 SBOMs (BSI TR-03183-2), OpenVEX v0.2.0, and reproducible GoReleaser snapshot builds.
- **Formal Proofs & Safe Rust Core**: `#![forbid(unsafe_code)]` `microfat-stub-core` and production Go bounds/cgroup/lifecycle logic backed by CI/release-enforced **Gobra**, **Z3**, **Lean 4** (cross-language conformance vectors), **Kani**, **Verus**, and **Miri**; see the [Formal Verification Ledger](docs/verification/README.md).

> [!NOTE]
> **Payload Integrity vs Producer Authenticity**: Embedded SHA-256 digests provide payload integrity verification; they do not authenticate the producer of the fat binary. To establish provenance and origin authenticity in production pipelines, sign fat executables with external tools such as Sigstore Cosign or GPG. See [SECURITY.md](SECURITY.md#6-payload-integrity-vs-producer-authenticity-hashing-vs-signing) for security architecture details.

---

## Documentation Guide

| Area | Guides |
| :--- | :--- |
| **Getting Started** | [First Fat Binary Tutorial](docs/tutorials/first-fat-binary.md) · [Container Deployment Tutorial](docs/tutorials/container-deployment.md) · [Linux Installation](docs/installation.md) · [Homebrew Maintenance](docs/homebrew.md) · [Binary Lifecycle Modes](docs/lifecycle-modes.md) |
| **Architecture & Reference** | [Architecture & Format](docs/architecture.md) · [CLI & Stub Reference](docs/cli-reference.md) · [Runtime Auto-Tuning](docs/runtime-tuning.md) · [`runtimeinfo` Accessor](docs/runtimeinfo.md) · [Advanced Optimizations](docs/advanced-optimizations.md) · [Troubleshooting](docs/troubleshooting.md) |
| **Security & Compliance** | [Security Policy](SECURITY.md) · [Release Verification](docs/release-verification.md) · [Standards Compliance](docs/security-standards-compliance.md) · [NIST SSDF Attestation](docs/nist-ssdf-self-attestation.md) · [Vulnerability Playbook](docs/vulnerability-response-playbook.md) · [Release Artifacts](docs/release-artifacts.md) · [Accessibility](ACCESSIBILITY.md) |
| **Benchmarks & Releases** | [v0.5.0 Paired Results](docs/benchmarks/v050-paired-results.md) · [Server Benchmarks](docs/benchmarks/README.md) · [Demo Suite](examples/demo/README.md) · [v0.5.0 Notes (main)](docs/releases/v0.5.0.md) · [v0.4.1 Notes (published)](docs/releases/v0.4.1.md) · [Roadmap](docs/roadmap.md) |
| **Governance & Verification** | [ADRs](docs/adr/README.md) · [Normative SPECs](docs/specs/README.md) · [Formal Verification Ledger](docs/verification/README.md) · [Historical Research](docs/research/README.md) · [Runtime Qualification](docs/runtime-qualification.md) · [Contributing](CONTRIBUTING.md) |

---

## CLI Integration & Development

### Programmatic CLI Integration

External Go applications integrate through the supported CLI. Packages under `internal/` are
private to this repository; a public Go packaging API is not provided.

Run this program with four arguments: the CLI path, the matching launcher stub path, a native
baseline payload path, and the output path. The example targets Linux AMD64; use the matching
architecture and variant level for other targets.

```go
package main

import (
    "log"
    "os"
    "os/exec"
)

func main() {
    if len(os.Args) != 5 {
        log.Fatal("usage: pack-example CLI STUB PAYLOAD OUTPUT")
    }
    cmd := exec.Command(os.Args[1], "pack", "--stub", os.Args[2],
        "--os", "linux", "--arch", "amd64",
        "-v", "v1="+os.Args[3], "-o", os.Args[4])
    cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
    if err := cmd.Run(); err != nil {
        log.Fatalf("packaging failed: %v", err)
    }
}
```

Use absolute input paths when invoking this example from another working directory. The E2E suite
compiles and executes this exact snippet outside the module, then inspects, verifies and launches
its output. Measure process startup separately from sustained throughput; compare ISA specialization
with identical runtime settings, and evaluate tuning on/off as a separate experiment.

### Development & License

All development gates run via pinned [Task](https://taskfile.dev/) targets in [`Taskfile.yml`](Taskfile.yml) (`task help`, `task all`, `task lint-docs`, `task verify-formal`). See [Contributor Setup](CONTRIBUTING.md) for prerequisites and CI policies. Licensed under [Apache 2.0](LICENSE).

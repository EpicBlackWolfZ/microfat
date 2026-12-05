---
title: "Microfat"
type: "docs"
layout: "hextra-home"
---

{{< hextra/hero-headline style="margin-block: 1rem 0.75rem;" >}}
Self-Dispatching Multi-ISA Linux Go Executables
{{< /hextra/hero-headline >}}

{{< hextra/hero-subtitle style="margin-block-end: 1.75rem;" >}}
Package microarchitecture-specialized ELF variants (`amd64` v1–v4, `arm64` v8.0–v9.5) into one verified Linux executable with `#![no_std]` static-musl Rust launcher stubs (`main` / pre-publication `v0.5.0`), sealed `memfd_create` / verified cache dispatch, and automatic cgroup v1/v2 resource tuning.
{{< /hextra/hero-subtitle >}}

{{< hextra/hero-button text="Start Tutorial" link="tutorials/first-fat-binary/" style="margin-inline-end: 0.75rem; margin-block-end: 0.75rem;" >}}

{{< hextra/hero-button text="Benchmark Explorer" link="explorer/" style="background-color: transparent; color: inherit; border: 1px solid currentColor; margin-block-end: 2rem;" >}}

## 30-Second Quick Start

### 1. Install `microfat` (`v0.4.1` Latest Published)

```bash
# Homebrew on Linux (amd64 / arm64)
brew install --cask nodewright/tap/microfat

# Or verified standalone installer (no Go or preinstalled Cosign required)
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/nodewright/microfat/v0.4.1/scripts/install.sh | bash -s --
```

### 2. Inspect Host CPU & Kernel Readiness

```bash
microfat detect
microfat doctor --json
```

### 3. Package & Run a Universal Multi-ISA Executable

```bash
microfat pack --name myapp \
  --os linux --arch amd64 \
  -v v1=bin/app_v1 -v v3=bin/app_v3 -v v4=bin/app_v4 \
  -o bin/myapp

MICROFAT_LOG=debug ./bin/myapp
```

## Explore by Diátaxis Role

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Start Here & Tutorials"
    subtitle="Build and verify your first multi-ISA fat binary, deploy trimmed container images, and run the interactive demo suite."
    icon="book-open"
    link="tutorials/"
  >}}
  {{< hextra/feature-card
    title="How-To Guides"
    subtitle="Install v0.4.1 via Homebrew or standalone script, tune cgroup GC profiles, verify releases, and troubleshoot dispatch."
    icon="terminal"
    link="guides/"
  >}}
  {{< hextra/feature-card
    title="Architecture & Concepts"
    subtitle="56-byte EOF trailer, Format v2 index and opt-in Format v3 block pool, descriptor-bound dispatch, and lifecycle modes."
    icon="chip"
    link="concepts/"
  >}}
  {{< hextra/feature-card
    title="Technical Reference"
    subtitle="Complete CLI flags, environment policies, runtimeinfo Go API, release artifact schemas, and security/accessibility contracts."
    icon="document-text"
    link="reference/"
  >}}
  {{< hextra/feature-card
    title="Benchmarks & Explorer"
    subtitle="Paired native amd64 & arm64 v0.5.0 (main / pre-publication) vs v0.4.1 results, methodology, and interactive Chart.js Explorer."
    icon="chart-bar"
    link="benchmarks/"
  >}}
  {{< hextra/feature-card
    title="Assurance & Research"
    subtitle="Gobra, Z3, Lean 4, Kani, and Verus formal verification ledger, ADRs, RFC-2119 SPECs, compliance, and historical studies."
    icon="shield-check"
    link="assurance/"
  >}}
{{< /hextra/feature-grid >}}

## How It Works

```mermaid
sequenceDiagram
    participant K as "Linux Kernel"
    participant S as "Launcher Stub (Same PID)"
    participant C as "Verified Cache"
    participant M as "Sealed memfd"
    K->>S: execve("./myapp")
    S->>S: Verify 56B EOF trailer & index SHA-256
    S->>S: Probe CPUID / AT_HWCAP & cgroup v1/v2 limits
    S->>C: Read-only lookup (O_NOFOLLOW | O_NONBLOCK, uid/mode/size/SHA-256)
    alt Warm Verified Cache Hit
        C-->>S: Regular file descriptor N
        S->>K: execve("/proc/self/fd/N")
    else Cache Miss or Safe Corrupt Entry
        S->>M: memfd_create, decompress, verify SHA-256 & 4-seal (WRITE|SHRINK|GROW|SEAL)
        S->>K: execve("/proc/self/fd/3")
    end
```

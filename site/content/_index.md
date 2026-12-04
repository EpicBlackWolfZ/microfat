---
title: "Microfat"
layout: "hextra-home"
---

{{< hextra/hero-headline style="margin-block: 1rem 0.75rem;" >}}
Self-Dispatching Multi-ISA Linux Go Executables
{{< /hextra/hero-headline >}}

{{< hextra/hero-subtitle style="margin-block-end: 1.75rem;" >}}
Package microarchitecture-specialized ELF variants (`amd64` v1–v4, `arm64` v8.0–v9.5) into one verified Linux executable with `#![no_std]` static-musl Rust launcher stubs, sealed `memfd_create` / verified cache dispatch, and automatic cgroup v1/v2 resource tuning.
{{< /hextra/hero-subtitle >}}

{{< hextra/hero-button text="Get Started" link="overview/" style="margin-inline-end: 0.75rem; margin-block-end: 0.75rem;" >}}

{{< hextra/hero-button text="v0.5.0 Benchmark Explorer" link="explorer/" style="background-color: transparent; color: inherit; border: 1px solid currentColor; margin-block-end: 2rem;" >}}

## Explore Documentation & Evidence

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Overview & Quick Start"
    subtitle="Install via Homebrew or verified release archives, inspect host capabilities with microfat doctor, and pack universal fat binaries."
    icon="book-open"
    link="overview/"
  >}}
  {{< hextra/feature-card
    title="Architecture & Binary Format"
    subtitle="56-byte EOF trailer, Format v2 compact binary index, opt-in Format v3 block deduplication, and descriptor-bound dispatch."
    icon="chip"
    link="docs/architecture/"
  >}}
  {{< hextra/feature-card
    title="v0.5.0 Benchmark Explorer"
    subtitle="Interactive Chart.js and tabular explorer over canonical hosted amd64 and arm64 v0.5.0 vs v0.4.1 paired qualification TSVs."
    icon="chart-bar"
    link="explorer/"
  >}}
  {{< hextra/feature-card
    title="CLI & Stub Reference"
    subtitle="Complete reference for microfat commands, Rust launcher stub profiles (minimal & full), flags, exit codes, and env policies."
    icon="terminal"
    link="docs/cli-reference/"
  >}}
  {{< hextra/feature-card
    title="Security & Supply Chain"
    subtitle="Privilege refusal, sealed memfd invariants, SHA-256 verification boundaries, NIST SSDF attestation, and Cosign trust."
    icon="lock-closed"
    link="security/"
  >}}
  {{< hextra/feature-card
    title="ADRs, SPECs & Formal Proofs"
    subtitle="Architecture Decision Records (ADR-0001–ADR-0015), RFC-2119 specifications, and Gobra, Z3, Lean 4, Kani, and Verus ledger."
    icon="shield-check"
    link="docs/verification/"
  >}}
{{< /hextra/feature-grid >}}

---
title: "How-To Guides"
linkTitle: "Guides"
weight: 20
sidebar:
  open: true
---

Task-oriented operational guides for installing, tuning, optimizing, verifying, and troubleshooting `microfat`.

- [Linux Installation](installation/) — Install `v0.4.1` via Homebrew (`nodewright/tap/microfat`) or the verified standalone installer, plus `EpicBlackWolfZ` -> `nodewright` upgrade steps.
- [Container Runtime Tuning](runtime-tuning/) — Configure `GOMEMLIMIT`, `GOMAXPROCS`, `MICROFAT_GC_PROFILE`, and standalone `runtimeinit/autoload`.
- [Advanced Optimizations](advanced-optimizations/) — Profile-guided optimization (`microfat pgo-pack`), shared Zstd dictionaries, and codec policy selection.
- [Release Verification](release-verification/) — Verify Cosign OIDC signatures, SLSA Build L2 provenance, CycloneDX/SPDX SBOMs, and OpenVEX attestations.
- [Homebrew Maintenance](homebrew/) — Automated cask generation, release authentication, and disposable prefix qualification.
- [Troubleshooting](troubleshooting/) — Diagnose cache misses, `memfd_create` seccomp denials, privilege refusal, and launcher logs.
- [Dependency Updates](dependency-updates/) — Track Renovate pins, paired SHA-256 verification, and toolchain updates.
- [Contributing](contributing/) — Development workflow, Task targets, coding standards, and documentation-only PR rules.

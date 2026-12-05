---
title: "Technical Reference"
linkTitle: "Reference"
weight: 40
sidebar:
  open: true
---

Information-oriented technical specifications for CLI commands, public Go packages, artifact schemas, security boundaries, and accessibility.

- [CLI & Stub Reference](cli-reference/) — Complete reference for `microfat` subcommands, flags, `--microfat:*` full-stub meta-commands, exit codes, and environment variables.
- [`runtimeinfo` Package](runtimeinfo/) — Stdlib-only Go API (`runtimeinfo.Read`, `ResolveVerifiedExecutable`) and Prometheus/OpenTelemetry export examples.
- [Release Artifacts](release-artifacts/) — Tarball naming, checksums, Cosign bundles, SBOMs, OpenVEX, and GoReleaser output inventory.
- [Installation Discovery Contract](installation-discovery-contract/) — Deterministic companion stub discovery, trust checks, and error semantics.
- [Security Policy](security/) — Threat model, privilege refusal (`uid == euid`, `AT_SECURE == 0`, capabilities), hashing vs signing, and disclosure process.
- [Accessibility](accessibility/) — WCAG 2.1 AA commitments, CLI output accessibility (`NO_COLOR`), and documentation portal accessibility conformance.

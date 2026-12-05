---
title: "Architecture & Concepts"
linkTitle: "Concepts"
weight: 30
sidebar:
  open: true
---

Understanding-oriented explanations of `microfat`'s binary container format, dispatch security model, lifecycle modes, and roadmap.

- [Architecture & Format](architecture/) — 56-byte EOF trailer, Format v2 compact binary index, opt-in Format v3 block deduplication, `#![no_std]` Rust launcher stubs, and descriptor-bound dispatch.
- [Binary Lifecycle Modes](lifecycle-modes/) — Universal Fat vs Trimmed Fat (`trim`) vs Raw Native ELF (`optimize`) and metadata preservation policies.
- [Mount Layouts](mount-layouts/) — Behavior across read-only rootfs, `noexec` / `nosuid` mounts, `/proc/self/fd`, and overlay filesystems.
- [Roadmap](roadmap/) — Milestone progression, Format v3 evolution, and release readiness plans.

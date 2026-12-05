---
title: "Start Here & Tutorials"
linkTitle: "Start Here"
weight: 10
sidebar:
  open: true
---

Learning-oriented hands-on tutorials for getting started with `microfat` from installation to hardened container deployment.

- [Project Overview](overview/) — High-level introduction, Quick Start (`v0.4.1` published defaults), architecture diagram, and programmatic CLI integration.
- [Tutorial: Build and Verify Your First Fat Binary](first-fat-binary/) — Compile three ISA tiers, package with Format v2 / `minimal` or opt-in Format v3 / `full`, inspect, verify, and trace dispatch.
- [Tutorial: Container Deployment, Trimming & Read-Only Rootfs Prewarming](container-deployment/) — Multi-stage `Containerfile` with `microfat trim`, cgroup v2 tuning, `initContainer` prewarming, and `runtimeinfo`.
- [Demo & Benchmark Suite](demo/) — Self-contained SIMD, memory/Zstd, and concurrent Go workload suite demonstrating ISA specialization and lifecycle modes.

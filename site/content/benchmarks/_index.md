---
title: "Benchmarks & Evidence"
linkTitle: "Benchmarks"
weight: 50
sidebar:
  open: true
---

Empirical performance, footprint, and memory-envelope evidence across native `amd64` and `arm64` hardware.

> [!TIP]
> Launch the **[Interactive Benchmark Explorer](/explorer/)** to filter, compare, and inspect verified `v0.5.0` (`main` / pre-publication) paired TSV datasets across `amd64` and `arm64` in real time.

- [Interactive Benchmark Explorer](/explorer/) — Interactive Chart.js and tabular explorer over canonical `v0.5.0` vs `v0.4.1` paired qualification TSVs (`run_id=47335809560`).
- [Server Benchmark Suite](suite/) — Reproducible Fortio HTTP server benchmark harness, calibration, and kernel-enforced cgroup controls.
- [`v0.5.0` Paired Results (`main` / Pre-Publication)](v050-paired-results/) — Full native `amd64` and `arm64` comparison of Format v2/v3 and `#![no_std]` Rust stubs against `v0.4.1` Go stubs and native baselines.
- [Methodology & Metrics](methodology/) — Paired execution protocols, Hodges-Lehmann estimators, bootstrap confidence intervals, and measurement isolation.
- [Parallel Pack Protocol](parallel-pack/) — Experimental protocol for concurrent multi-variant compression and dictionary training.
- [Parallel Pack Results](parallel-pack-results/) — Qualification results for deterministic concurrent vs serialized `microfat pack` execution.
- [Codec C2 Pack Evaluation](codec-42/c2-pack/) — Isolated codec-policy pack latency and artifact-size characterization.

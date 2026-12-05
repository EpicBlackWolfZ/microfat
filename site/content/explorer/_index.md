---
title: "v0.5.0 Benchmark Explorer"
description: "Interactive explorer for canonical native amd64 and arm64 v0.5.0 paired qualification benchmarks (Format v2/v3, Rust stubs, cgroup envelopes, and Hodges-Lehmann comparisons)."
layout: "list"
type: "explorer"
toc: false
sidebar:
  exclude: true
---

Explore the canonical hosted native `amd64` (`ubuntu-24.04`) and `arm64` (`ubuntu-24.04-arm`) paired benchmark dataset from run [`47335809560`](https://github.com/nodewright/microfat/actions/runs/47335809560/attempts/1) comparing `v0.5.0` (Format v2/v3, `#![no_std]` static-musl Rust `minimal` and `full` stubs) against `v0.4.1` Go-stub controls and native ELF baselines. See the full [narrative qualification report](/benchmarks/v050-paired-results/) for methodology and `ADR-0014` (`opt-in`) analysis.

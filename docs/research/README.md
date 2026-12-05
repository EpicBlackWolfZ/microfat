# Historical Research Protocols & Study Cohorts

This directory archives the 18 historical investigation protocols, confirmatory cohorts, and negative/retention evaluations conducted during `microfat` development. These studies remain preserved verbatim with their frozen commits, protocol constraints, and retained evidence archives; canonical architectural decisions are promoted in [ADRs](../adr/README.md), normative rules in [SPECs](../specs/README.md), and active server/CLI qualification suites in [Benchmarks](../benchmarks/README.md) and [`ADR-0001`](../design/adr-0001-formal-verification-and-v3-lab.md).

## Index by Study

### Cache-First Startup & Verified Handoff (`#44`, `#392`)

- [Cache-first auto startup measurements](cache-first-startup.md) — Paired local startup characterization across Format v1/v2, full/minimal stubs, codecs, and warm/absent cache states.
- [Verified cache handoff confirmation protocol](verified-cache-handoff-confirmation.md) — Prospective native confirmation protocol (`#392`) for descriptor-bound cold cache materialization and unchanged warm-cache/memfd controls.

### `#41` Disabled Launcher Telemetry Overhead

- [Disabled telemetry protocol (C1)](disabled-telemetry.md) — Prospective C1 protocol testing conditional clock removal when launcher diagnostics are disabled.
- [Disabled telemetry evaluation (C1)](disabled-telemetry-results.md) — C1 evaluation and rejection disposition (unmet practical startup-benefit rule and CPU-resource interval failures).
- [Disabled telemetry snapshot protocol (C2)](disabled-telemetry-snapshot.md) — Prospective C2 single-snapshot protocol addressing duplicate enabled-path environment checks.
- [Disabled telemetry snapshot evaluation (C2)](disabled-telemetry-snapshot-results.md) — C2 evaluation and retention of baseline production timing/logging after native control equivalence remained unresolved.

### `#42` & `#409` Complete-Cost Codec Policy & Zstd Dictionary Profitability

- [Codec policy protocol (C1 original)](codec-policy.md) — Prospective complete-cost codec evaluation protocol across the pinned four-family Go corpus (`Fortio`, `Task`, `actionlint`, `govulncheck`) and synthetic `512 KiB` boundary ELFs.
- [Codec policy isolated protocol (C2)](codec-policy-isolated.md) — Private telemetry-off diagnostic protocol (`XDG_CONFIG_HOME` isolated) resolving `govulncheck` memfd telemetry self-reexecution failures.
- [Codec policy evaluation & disposition](codec-policy-results.md) — Complete-cost evaluation retaining existing `latency`, `balanced`, and `size` policies alongside unresolved `wait4` RSS attribution scope.
- [Zstd frame/window tuning & opt-in dictionary profitability (`#409`)](zstd-frame-and-dict-profitability.md) — Evaluation retaining default `<= 8 MiB` Zstd windows and delivering opt-in `--dict-profitable` complete-byte gating.

### `#153` Requirements-Exact Microarchitecture Selection

- [Requirements-exact selection protocol (local)](requirements-exact-selection.md) — Prospective local protocol comparing flattened bitmask candidates against requirements-exact ARM64/AMD64 selection.
- [Requirements-exact selection evaluation (local)](requirements-exact-selection-results.md) — Initial local evaluation retaining requirements-exact selection while fixing alias handling.
- [Requirements-exact selection rerun protocol](requirements-exact-selection-rerun.md) — Amended local reassessment protocol after isolating collection artifacts.
- [Requirements-exact selection rerun evaluation](requirements-exact-selection-rerun-results.md) — Local reassessment confirming retention of production requirements-exact selection.
- [Requirements-exact selection hosted protocol](requirements-exact-selection-hosted.md) — Prospective native `amd64`/`arm64` hosted characterization protocol.
- [Requirements-exact selection hosted evaluation](requirements-exact-selection-hosted-results.md) — Hosted characterization retaining production requirements-exact selection across both native architectures.

### `#230` Controlled Historical Service-p99 Investigation

- [Hosted service-p99 investigation protocol](hosted-p99-investigation.md) — Prospective four-cohort protocol investigating historical hosted `v0.2.4` service-p99 regression signals.
- [Hosted service-p99 investigation results](hosted-p99-investigation-results.md) — Bounded inconclusive disposition and retained checksummed evidence cohorts (`benchmarks/testdata/p99-230/`).

## Related References

- [Formal Verification & Format v3 Research Lab (`ADR-0001`)](../design/adr-0001-formal-verification-and-v3-lab.md)
- [Reproducible Server Benchmarks](../benchmarks/README.md)
- [Advanced Optimizations](../advanced-optimizations.md)
- [Roadmap](../roadmap.md)

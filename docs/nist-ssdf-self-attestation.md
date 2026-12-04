# NIST SSDF (SP 800-218 v1.1) Technical Self-Attestation

This document records `microfat`'s technical self-attestation mapping against the **NIST Secure Software Development Framework (SSDF, SP 800-218 v1.1)** for the `v0.5.0` release baseline.

> [!IMPORTANT]
> **Evidentiary Scope**: This is a first-party **technical self-attestation** backed directly by verifiable open-source repository code, CI workflows, cryptographic release evidence, and formal verification artifacts. It is **not** a third-party CPA/C3PAO assessment or statutory federal procurement filing. `microfat` is currently a pre-`1.0.0` single-maintainer project shipping fixes forward from `main` on a best-effort basis while keeping the automated technical controls below; dedicated stable release branches and cherry-picked backports are planned upon reaching `v1.0.0` with user adoption.

---

## 1. Prepare the Organization (`PO`)

| Practice | Requirement Summary | Repository Controls & Verifiable Evidence | Status |
| --- | --- | --- | --- |
| `PO.1` | Define security requirements for development & third-party components | [`SECURITY.md`](../SECURITY.md#8-threat-model-and-enforcement-map), [`docs/specs/README.md`](specs/README.md) (`REQ-*` / `LAW-*`), permissive license allowlist (`Apache-2.0`, `MIT`, `BSD-3-Clause`, `BSD-2-Clause`, `ISC`) enforced by [`internal/licensecheck`](../internal/licensecheck/check.go) and [`rust/deny.toml`](../rust/deny.toml), pinned tools in [`.config/tool-versions.env`](../.config/tool-versions.env) | **Conformant** |
| `PO.2` | Implement roles, responsibilities & security training baseline | Contributor security baseline & review triggers in [`AGENTS.md`](../AGENTS.md), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`SECURITY.md`](../SECURITY.md), and [`docs/security-standards-compliance.md`](security-standards-compliance.md#6-maintenance--review-triggers) | **Conformant** |
| `PO.3` | Implement supporting toolchains & automated enforcement | [`Taskfile.yml`](../Taskfile.yml) reproducible local/CI gates (`task all`), `golangci-lint`, `ShellCheck`, `actionlint`, `doc-gate`, `cargo clippy -- -D warnings`, Renovate + Dependabot ([`dependency-updates.md`](dependency-updates.md)) | **Conformant** |
| `PO.4` | Define & check criteria for release readiness | Draft-first release publication (`finalize.go`), [`internal/releaseworkflow`](../internal/releaseworkflow/finalize.go), [`internal/releaseaudit`](../internal/releaseaudit/audit.go), runtime qualification across amd64/arm64 native runners | **Conformant** |
| `PO.5` | Secure, least-privilege build & development environments | Ephemeral GitHub-hosted runners ([`release.yml`](../.github/workflows/release.yml)), job-scoped minimum `permissions`, SHA-pinned third-party Actions, `persist-credentials: false`, `gitleaks` secret scanning | **Conformant** |

---

## 2. Protect the Software (`PS`)

| Practice | Requirement Summary | Repository Controls & Verifiable Evidence | Status |
| --- | --- | --- | --- |
| `PS.1` | Protect source code from unauthorized changes | Protected `main` branch (`scorecard.yml` monitored), PR review + required CI gates (`CI Complete`), Commit-pinned Actions | **Conformant** |
| `PS.2` | Verify software release provenance & integrity | Keyless Cosign OIDC signatures (`checksums.txt.sig`), immutable GitHub releases, signed SLSA v1.0 Build L2 provenance (`slsa-provenance.sigstore.json` verified via [`release-audit verify-slsa`](../internal/releaseaudit/slsa.go)) | **Conformant** |
| `PS.3` | Archive & protect releases alongside provenance/SBOMs | Draft-locked immutable releases with SHA-256 checksums, BSI TR-03183-2 CycloneDX 1.7 & SPDX 3.0.1 SBOMs ([`internal/releasesbom`](../internal/releasesbom/generate.go)), SLSA bundle, runtime audit tarball, and `microfat_<version>.openvex.json` | **Conformant** |

---

## 3. Produce Well-Secured Software (`PW`)

| Practice | Requirement Summary | Repository Controls & Verifiable Evidence | Status |
| --- | --- | --- | --- |
| `PW.1` | Design software to meet security requirements & analyze risks | Format v2/v3 cryptographic verification, fail-closed descriptor-bound cache checks, 4-seal `memfd`, TLS 1.3 (`MinVersion: tls.VersionTLS13` in [`internal/tlsclient`](../internal/tlsclient/transport.go)), [`docs/architecture.md`](architecture.md) | **Conformant** |
| `PW.2` | Review software design against requirements | Spec-to-code traceability (`SPEC-0008`, `docs/adr/`), CI enforcement via `task lint-docs` ([`internal/docgate`](../internal/docgate/governance.go)) | **Conformant** |
| `PW.4` | Reuse existing vetted components; audit provenance & licenses | Verified Go `go.sum` & locked `rust/Cargo.lock`, `govulncheck`, `cargo-audit`, `cargo-deny`, `microfat sbom` embedded buildinfo/Rust provenance verification | **Conformant** |
| `PW.5` | Build reproducibly & eliminate build-introduced weaknesses | Concurrent-vs-Serialized GoReleaser snapshot reproducibility verification (`task verify-reproducible`, [`ci.yml`](../.github/workflows/ci.yml)), `--trimpath`, static musl Rust `--locked`, `SOURCE_DATE_EPOCH` determinism | **Conformant** |
| `PW.6` | Configure compiler/linker security defaults safely | Static musl Rust `#![no_std]` stub, strict Go/Rust warning-free compilation (`-D warnings`), hardened download scripts (`--proto '=https' --tlsv1.3`) | **Conformant** |
| `PW.7` | Review & verify critical security properties | Mandatory formal verification suite (`task verify-formal`, `task test-rust-miri`): Gobra, Lean 4, Z3, Kani, Verus, and Miri tracked in [`docs/verification/README.md`](verification/README.md); CodeQL across Go/Rust/Actions ([`codeql.yml`](../.github/workflows/codeql.yml)) | **Conformant** |
| `PW.8` | Test executable code to identify vulnerabilities & verify behavior | `-race` Go tests & `>= 95%` Go + Rust line coverage gates (`task coverage`, `task coverage-rust`), black-box E2E parity suite (`test-rust-stub-e2e`), PR parser fuzz smoke checks *(extended multi-hour continuous fuzzing tracked in [#547](https://github.com/nodewright/microfat/issues/547))* | **Conformant** *(Extended fuzzing tracked in `#547`)* |
| `PW.9` | Secure default configuration | Secure-by-default `--stub-profile=minimal`, descriptor-bound verification, non-networked launcher stub, opt-in diagnostic `pprof` bound only to loopback | **Conformant** |

---

## 4. Respond to Vulnerabilities (`RV`)

| Practice | Requirement Summary | Repository Controls & Verifiable Evidence | Status |
| --- | --- | --- | --- |
| `RV.1` | Identify & confirm vulnerabilities continuously | Daily scheduled [`advisory-scan.yml`](../.github/workflows/advisory-scan.yml) (`govulncheck` + `cargo-audit` on source & published stubs), [`scorecard.yml`](../.github/workflows/scorecard.yml), [`SECURITY.md`](../SECURITY.md#2-reporting-a-vulnerability) Private Vulnerability Reporting | **Conformant** |
| `RV.2` | Assess, prioritize & emit machine-readable exploitability advisories | [`docs/vulnerability-response-playbook.md`](vulnerability-response-playbook.md) (best-effort 24h/72h/14d triage targets), validated **OpenVEX v0.2.0** baseline ([`.config/vex-baseline.json`](../.config/vex-baseline.json)) and per-release `microfat_<version>.openvex.json` emitted by [`internal/cmd/advisory-vex`](../internal/cmd/advisory-vex/main.go) | **Conformant** |
| `RV.3` | Remediate vulnerabilities & conduct post-incident root-cause analysis (`RV.3.3`) | Signed forward release workflow (stable backport branches planned for `v1.0.0+`), regression test + formal invariant hardening, post-incident RCA template at [`docs/templates/security-rca-template.md`](templates/security-rca-template.md) (`RV.3.3`) | **Conformant** |

---

## 5. Attestation Maintenance

This self-attestation is reviewed on every minor/major release (`v0.5.0`, `v0.6.0`, ...) or whenever items in [`docs/security-standards-compliance.md`](security-standards-compliance.md#6-maintenance--review-triggers) change.

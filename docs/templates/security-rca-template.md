# Post-Incident Security Root-Cause Analysis (RCA) Template

Use this template for post-incident reviews aligned with **NIST SSDF (SP 800-218 v1.1) RV.3.3** and the [`Vulnerability Response Playbook`](../vulnerability-response-playbook.md) after any confirmed high-severity vulnerability, actively exploited flaw, or release integrity incident.

---

## 1. Incident Metadata

- **Incident / Advisory ID**: `<GHSA-xxxx-xxxx-xxxx / CVE-YYYY-NNNNN>`
- **Severity & Active Exploitation**: `<CVSS v3.1/v4 score | Critical / High / Moderate | Exploited in the wild: Yes/No>`
- **Affected Release Streams & Artifacts**: `<e.g., microfat v0.5.0 linux/amd64, microfat-stub-minimal, microfat-install>`
- **Fixed Release Tag**: `<vX.Y.Z>`
- **OpenVEX Document Updated**: `<microfat_X.Y.Z.openvex.json / .config/vex-baseline.json commit SHA>`
- **Lead Responder**: `<GitHub handle / role>`
- **RCA Completion Date**: `<YYYY-MM-DD>`

---

## 2. Detection & Response Timeline (UTC)

| Milestone | Timestamp (UTC) | Delta from T0 | Notes |
| --- | --- | --- | --- |
| **T0 — Discovery / Report Received** | `<YYYY-MM-DDTHH:MM:SSZ>` | `0h` | `<Source: PVR / advisory-scan / researcher>` |
| **Initial Triage & Reachability Confirmed** | `<YYYY-MM-DDTHH:MM:SSZ>` | `<+Xh>` | `<Affected components & PURLs identified>` |
| **24h Early Warning / Initial VEX Drafted** | `<YYYY-MM-DDTHH:MM:SSZ>` | `<+Xh>` | `<OpenVEX status emitted>` |
| **72h Technical Update Published** | `<YYYY-MM-DDTHH:MM:SSZ>` | `<+Xh>` | `<Mitigations & impact statement shared>` |
| **Patch Merged & Signed Release Cut** | `<YYYY-MM-DDTHH:MM:SSZ>` | `<+Xh>` | `<Tag + SLSA + Cosign + SBOM + OpenVEX verified>` |
| **Public Disclosure & RCA Closed** | `<YYYY-MM-DDTHH:MM:SSZ>` | `<+Xd>` | `<Follow-up tracking issues filed>` |

---

## 3. Technical Root Cause Analysis (SSDF RV.3.3)

### What happened?
Summarize the precise defect or vulnerable dependency behavior (commit, package/crate version, code path).

### Why was it not caught earlier?
Identify gaps in existing controls across:
- **Static analysis & linting** (`golangci-lint`, `clippy`, `codeql`, `shellcheck`)
- **Automated testing & coverage** (Go unit/race tests, Rust E2E parity, `doc-gate`)
- **Formal verification** (Gobra, Lean 4, Z3, Kani, Verus assumptions or model scope limits)
- **Supply-chain scanning** (`govulncheck`, `cargo-audit`, Dependabot/Renovate cadence)

### Impact & Exploitability Boundaries
Document realistic attacker preconditions, affected execution modes (`memfd`, cache, CLI, installer), and why non-affected components remained isolated.

---

## 4. Verification & Permanent Remediation Actions

| Action Item | Owner / Issue | Target Date | Verification Gate |
| --- | --- | --- | --- |
| `<Red-to-green regression test covering exact failure>` | `<#issue>` | `<YYYY-MM-DD>` | `<go test -race / cargo test>` |
| `<Formal model / verifier contract strengthening>` | `<#issue>` | `<YYYY-MM-DD>` | `<task verify-formal>` |
| `<Scanner / CI policy / baseline VEX update>` | `<#issue>` | `<YYYY-MM-DD>` | `<task all / advisory-scan>` |
| `<Documentation / SECURITY.md / playbook update>` | `<#issue>` | `<YYYY-MM-DD>` | `<task lint-docs>` |

---

## 5. References

- [`SECURITY.md`](../../SECURITY.md)
- [`Vulnerability Response Playbook`](../vulnerability-response-playbook.md)
- [`NIST SSDF Technical Self-Attestation`](../nist-ssdf-self-attestation.md)

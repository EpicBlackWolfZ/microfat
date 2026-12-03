# Accessibility Statement for `microfat`

`microfat` is committed to making its command-line tools, developer workflows, and documentation usable by the widest possible audience, including people who rely on keyboard-only navigation, screen readers, high-contrast or monochrome terminal themes, and scriptable machine-readable output.

---

## 1. Accessibility Goals & Standards

- **CLI & Terminal Output**: Support plain-text, non-color, and deterministic machine-readable output (`--json`, `NO_COLOR=1`, `COLOR=0`, automatic TTY detection) without color-only status signaling or interactive TUI traps.
- **Web & Markdown Documentation**: Align written documentation (`README.md`, [`docs/`](docs/), and issue forms) toward **WCAG 2.2 Level AA** practices as an aspirational target: semantic heading hierarchy, descriptive link text, structured tables, and plain-text / ASCII architecture diagrams instead of unlabelled images.

---

## 2. Implemented Accessibility Features

- **Standard Color & Contrast Opt-Out (`NO_COLOR`)**:
  - Follows [no-color.org](https://no-color.org/): setting `NO_COLOR=1` (any non-empty value) or `COLOR=0` / `COLOR=false` across `Taskfile.yml` and CLI workflows strips ANSI escape codes.
  - Non-interactive, piped, or redirected stdout (`[ -t 1 ]`) automatically disables color escapes.
- **Non-Color Status Markers**:
  - Task and diagnostic output avoid relying on color alone and switch Unicode symbols (`✔`/`✖`) to plain ASCII (`[OK]`/`[FAIL]`) when color is disabled or output is redirected.
- **Structured Machine-Readable JSON (`--json`)**:
  - Core commands (`microfat detect --json`, `inspect --json`, `verify --json`, `doctor --json`, `sbom --json`, `prewarm --json`, `benchmark --json`) emit deterministic JSON so screen readers, scripts, and CI gates do not need to scrape visual layouts.
- **Zero Interactive Prompts or TUI Traps**:
  - CLI commands and launcher meta-commands (`--microfat:info`) run linearly from arguments and flags to stdout/stderr without alternate-screen takeover, cursor-repositioning animations, or timed interactive prompts.

---

## 3. Known Limitations

- **Upstream `go tool pprof` Web UI (`task pprof`)**:
  - `task pprof` launches Go's upstream `go tool pprof -http` interactive browser UI, whose SVG callgraphs and third-party flamegraph views can have incomplete keyboard or screen-reader accessibility.
  - **Workaround**: Inspect profiles via standard CLI text reports (`go tool pprof -top`, `-traces`, `-text`) directly in the terminal instead of `-http`.

---

## 4. Testing & Verification

We test and validate accessibility-relevant surfaces through:

- **Automated CLI & Workflow Checks**: `task test-dx` verifies `NO_COLOR=1`, `COLOR=0`, piped/non-TTY plain output fallback, and ASCII `[OK]`/`[FAIL]` symbol switching.
- **Automated Documentation Structure & Link Gate**: `task lint-docs` validates heading/anchor targets, internal links, and table/schema structure across all Markdown documentation on every pull request.
- **Manual Testing Environments**: Linux terminal emulators under monochrome / `NO_COLOR=1` themes, keyboard-only navigation, and screen-reader rendering (`Orca` on Linux, plus `NVDA` / `VoiceOver` on GitHub-rendered Markdown documentation).

---

## 5. Reporting Accessibility Barriers

If you encounter an accessibility barrier in `microfat`'s CLI output, launcher messages, Task developer commands, or documentation:

1. Open an [**Accessibility Report**](https://github.com/nodewright/microfat/issues/new?template=accessibility.yml) using the `accessibility` issue form (or apply the `accessibility` label).
2. Include:
   - Affected surface (`microfat` CLI / launcher stub, Task workflow, or documentation page)
   - Terminal emulator, OS/screen reader, and relevant settings (`NO_COLOR=1`, `TERM`, font scaling)
   - Steps to reproduce, actual behavior, and expected accessible behavior
3. For security vulnerabilities or privacy-sensitive issues, use private reporting via [GitHub Security Advisories](https://github.com/nodewright/microfat/security/advisories/new) instead (see [`SECURITY.md`](SECURITY.md)).

---

## 6. Response Targets & Severity Levels

Because `microfat` is a volunteer single-maintainer pre-`1.0.0` project, timings below are **best-effort targets** rather than binding SLAs:

| Severity | Definition | Target Acknowledgment | Target Resolution |
| :--- | :--- | :--- | :--- |
| **Critical** | Blocks all use of core CLI commands, install script, or security notices for assistive technology users with no workaround | 7 days | 30 days |
| **High** | Major barrier in a primary workflow or essential documentation with only a difficult workaround | 7 days | 60 days |
| **Medium** | Friction or confusing output/structure in secondary commands or docs with an available workaround | 7 days | 90 days |
| **Low** | Minor formatting, phrasing, or non-blocking ergonomic improvements | 7 days | Backlog (tracked in GitHub Projects) |

---

## 7. Accessibility Ownership

Accessibility triage and prioritization are maintained by **@nodewright** ([`CONTRIBUTING.md`](CONTRIBUTING.md)).

---

*Last updated: 2026-12-03. Adapted from the [Open Source Accessibility Toolkit](https://github.com/open-source-accessibility/accessibility-toolkit).*

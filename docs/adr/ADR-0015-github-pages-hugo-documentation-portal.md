# ADR-0015: GitHub Pages Documentation Portal (Hugo + Hextra)

- **Status**: Accepted
- **Date**: 2026-12-04
- **Deciders**: Project Maintainer (@nodewright)
- **Related Issues**: [#523](https://github.com/nodewright/microfat/issues/523), [#524](https://github.com/nodewright/microfat/issues/524), [#540](https://github.com/nodewright/microfat/issues/540)
- **Related Specs**: [Governance ADR](ADR-0012-engineering-governance-and-docs-as-code.md), [Zero-Python ADR](ADR-0010-go-task-tooling-consolidation-and-zero-python-policy.md)
- **Supersedes**: None
- **Superseded By**: None

## Context

`microfat` maintains extensive architectural, specification, verification, and benchmark documentation in `README.md`, root governance files, and `docs/**/*.md` (including [v0.5.0 paired native qualification results](../benchmarks/v050-paired-results.md) backed by `docs/benchmarks/v050-paired-47335809560/`). Reading this corpus solely as raw GitHub Markdown files creates several friction points:

- Cross-document navigation across `README.md`, `docs/architecture.md`, `docs/cli-reference.md`, `docs/adr/`, `docs/specs/`, and `docs/verification/` lacks unified sidebar navigation, section indexes, and client-side full-text search.
- Paired native qualification datasets (`sizes.tsv`, `startup.tsv`, `pack.tsv`, `envelopes.tsv`, `comparisons.tsv`, and `shards.tsv` under `docs/benchmarks/v050-paired-47335809560/`) are recorded in static Markdown tables and TSV files with no interactive filtering by architecture (`amd64` / `arm64`), format (`v2` / `v3`), stub profile (`minimal` / `full`), codec, or dispatch mode.
- Any documentation portal solution must respect strict repository invariants:
  - **Pure GFM in `docs/` & `README.md`**: `.goreleaser.yaml` packages `README.md`, `LICENSE`, `SECURITY.md`, and `docs/*` verbatim into release archives, and `internal/docgate` validates Markdown links, anchors, and code-to-doc parity (`ADR-0012`). No Hugo shortcodes, JSX/MDX, or HTML wrappers may be introduced into `docs/` or `README.md`.
  - **Zero-Owned-Python (`ADR-0010`)**: Documentation build tooling and link validation must use Go, Task, or Bash — never Python.
  - **Root Go Module Zip Budget & Offline License Isolation**: `internal/cigate/module_zip_test.go` enforces `maxRootModuleZipBytes = 3 MiB` on the root Go module archive, and `internal/licensecheck` requires isolated boundary modules (`IsolatedModuleRoots`) to carry zero external Go dependencies while keeping `task lint-licenses` deterministic and offline.

## Decision

`microfat` publishes a static GitHub Pages documentation portal at `https://nodewright.github.io/microfat/` using **Hugo Extended** (Go single binary) with the **Hextra** theme (`MIT`), built from `site/` with zero content duplication:

1. **Pinned Tooling & Offline-Capable Vendor Assets (`.config/tool-versions.env`, `scripts/install-hugo.sh`, `renovate.json5`)**:
   - `HUGO_LINUX_AMD64` and `HUGO_LINUX_ARM64` pin Hugo Extended (`version@sha256`), `HEXTRA_SOURCE` + `HEXTRA_TARBALL_SHA256` pin the Hextra MIT theme archive at an exact tag and commit SHA-256, and `MERMAID_JS` + `CHARTJS_JS` pin client-side diagramming and charting bundles (`MIT`).
   - `scripts/install-hugo.sh` verifies all downloads via HTTPS (`--tlsv1.3`) and `sha256sum --check --status`, installing into gitignored `.work/hugo/`, `.work/hugo-themes/hextra/`, and `.work/site-vendor/` with stamp markers for idempotent, offline-capable repeated builds and zero large JS blobs or `gitleaks` noise in Git.
2. **Single-Source Mounts & Boundary Isolation (`site/hugo.toml`, `site/go.mod`)**:
   - `site/go.mod` defines an isolated boundary module (`github.com/nodewright/microfat/site`) with zero `require` directives, registered in both `nestedModDirs` (`internal/cigate/module_zip_test.go`) and `IsolatedModuleRoots` (`internal/licensecheck/check.go`), keeping all `site/` assets out of the root Go module zip without introducing external Go module dependencies.
   - `site/hugo.toml` mounts `../docs`, section `README.md` indexes (`_index.md`), root guides (`../README.md`, `../SECURITY.md`, `../ACCESSIBILITY.md`, `../CONTRIBUTING.md`, `../examples/demo/README.md`), verified TSVs (`../docs/benchmarks/v050-paired-47335809560`), and `../.work/site-vendor` (`static/vendor`) directly, keeping `docs/` and `README.md` 100% pure GFM.
3. **GFM Render Hooks & Zero-CDN Rendering (`site/layouts/_markup/`, `site/layouts/_partials/`)**:
   - Render hooks under `site/layouts/_markup/` translate pure GFM `` ```mermaid `` fences, GitHub-style alerts (`[!NOTE]`, `[!IMPORTANT]`, `[!WARNING]`, `[!TIP]`, `[!CAUTION]`), and repository-relative `.md` / TSV / source links into valid portal URLs or canonical GitHub blob URLs while preserving `#fragment` anchors.
   - `site/layouts/_partials/scripts/mermaid.html` overrides Hextra's remote CDN loader to serve the pinned local `vendor/mermaid.min.js`.
4. **Interactive Benchmark Explorer (`site/content/explorer/`, `site/layouts/explorer/list.html`)**:
   - Dynamically fetches the verified `docs/benchmarks/v050-paired-47335809560/{shards.tsv,{amd64,arm64}/*.tsv}` datasets via relative URLs and renders interactive Chart.js views (bundle sizes, startup latency, pack wall time, cgroup memory envelopes, paired Hodges-Lehmann comparisons, and provenance) using pinned local `vendor/chart.umd.min.js` with accessible controls and tabular fallbacks.
5. **Pure-Stdlib HTML Gate & Least-Privilege CI Workflow (`internal/sitecheck`, `.github/workflows/docs-pages.yml`)**:
   - `task docs-build` builds `site/` and runs pure-Go `internal/cmd/site-check` (`internal/sitecheck`) to assert zero broken internal links, missing `#fragment` targets, unresolved `.md` links, `javascript:` URIs, or missing required pages/assets. `task docs-serve` performs port-availability probing via `internal/cmd/dx-net` before binding `127.0.0.1:DOCS_PORT`.
   - `.github/workflows/docs-pages.yml` uses `build_type: workflow` with top-level `permissions: {contents: read}`; PRs run `task docs-build` verification without deploy credentials, while `main` pushes and `workflow_dispatch` upload the Pages artifact and deploy via `actions/deploy-pages` (`permissions: {pages: write, id-token: write}`).

### Alternatives Rejected

- **Python static generators (MkDocs / Sphinx):** Rejected as a direct violation of [ADR-0010](ADR-0010-go-task-tooling-consolidation-and-zero-python-policy.md)'s zero-owned-Python policy and reproducible Go/Rust/Bash toolchain standard.
- **Node / React frameworks (Docusaurus / VitePress):** Rejected because they introduce deep transitive npm dependency trees, `node_modules` supply-chain surface, and MDX coupling incompatible with pure GFM release docs.
- **Copying `docs/` into `site/content/`:** Rejected because duplicating documentation across two directories causes editorial drift and diverges from the raw Markdown files packaged by `.goreleaser.yaml`.
- **Importing Hextra as a Hugo Go Module in `site/go.mod`:** Rejected because `IsolatedModuleRoots` enforces zero external Go dependencies in isolated modules so `task lint-licenses` remains completely offline and deterministic.

## Consequences & Tradeoffs

- **Zero Markup Pollution in `docs/` & `README.md`:** Release archives, GitHub repository browsing, and `task lint-docs` continue to operate on untouched GFM files.
- **Deterministic Offline Builds & Verification:** Pinned SHA-256 archives in `.work/` and Go-native HTML/link verification (`internal/sitecheck`) run identically in CI and local developer environments (`task docs-build`, `task docs-serve`).
- **Additional CI & Gate Maintenance:** Renaming or moving mounted documentation paths requires keeping `site/hugo.toml` mounts, `render-link.html` rewrites, and `internal/sitecheck` critical asset assertions aligned, enforced on PRs by `.github/workflows/docs-pages.yml` and `internal/cigate/workflow_test.go`.

## Rollback

Disable GitHub Pages workflow deployment in repository settings (or via `gh api -X DELETE repos/nodewright/microfat/pages`), and remove `.github/workflows/docs-pages.yml`, `site/`, `internal/sitecheck/`, `internal/cmd/site-check/`, `scripts/install-hugo.sh`, and the Hugo/Hextra/vendor pins from `.config/tool-versions.env`, `renovate.json5`, `Taskfile.yml`, `internal/licensecheck/check.go`, and `internal/cigate/`. Because `docs/` and `README.md` remain 100% standalone GFM with zero portal markup, all repository documentation and release packaging continue functioning immediately with zero edits.

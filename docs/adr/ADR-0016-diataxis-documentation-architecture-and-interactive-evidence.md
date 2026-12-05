# ADR-0016: Diátaxis Documentation Architecture and Interactive Evidence Portal

- **Status**: Accepted
- **Date**: 2026-12-04
- **Deciders**: Project Maintainer (@nodewright)
- **Related Issues**: [#523](https://github.com/nodewright/microfat/issues/523), [#540](https://github.com/nodewright/microfat/issues/540)
- **Related Specs**: [SPEC-0011](../specs/SPEC-0011-documentation-portal-and-benchmark-explorer.md), [ADR-0015](ADR-0015-github-pages-hugo-documentation-portal.md), [ADR-0012](ADR-0012-engineering-governance-and-docs-as-code.md)
- **Supersedes**: None
- **Superseded By**: None

## Context

[ADR-0015](ADR-0015-github-pages-hugo-documentation-portal.md) established the Hugo Extended + Hextra documentation portal (`site/`) with single-source mounts over `docs/` and `README.md`, preserving 100% pure GitHub Flavored Markdown (GFM) in `docs/` and zero runtime CDN requests. While that initial portal unified rendering and search, three usability and structure gaps remained:

1. **Flat Documentation Layout**: Operational guides, architectural concepts, CLI references, release notes, and 18 historical investigation/study reports (`codec-policy*`, `disabled-telemetry*`, `hosted-p99-investigation*`, `requirements-exact-selection*`, `cache-first-startup`, `verified-cache-handoff-confirmation`, `zstd-frame-and-dict-profitability`) lived side-by-side in `docs/`, making it difficult for new users to find task-oriented onboarding without wading through historical research protocols.
2. **Static Diagram Readability**: Complex Mermaid sequence diagrams, architecture flowcharts, and ISA matrices rendered at narrow column widths with no fullscreen inspection, vector zoom, pan, source copy, or standalone SVG view.
3. **Single-Run Benchmark Visibility**: The Benchmark Explorer displayed only the `v0.5.0` pre-publication paired dataset (`docs/benchmarks/v050-paired-47335809560/`), without multi-run switching, side-by-side run comparison, comparability guardrails, release trend trajectories (`v0.3.0` through `v0.5.0`), or browser-local result upload.

## Decision

`microfat` restructures its documentation corpus and GitHub Pages portal around the **Diátaxis** framework while preserving all [ADR-0012](ADR-0012-engineering-governance-and-docs-as-code.md) governance paths and pure-GFM invariants:

1. **Diátaxis Portal Taxonomy (`site/hugo.toml`, `site/content/<quadrant>/_index.md`)**:
   - Organize portal navigation into six top-level sections: **Start Here / Tutorials** (`/tutorials/`), **Guides** (`/guides/`), **Concepts** (`/concepts/`), **Reference** (`/reference/`), **Benchmarks** (`/benchmarks/` + `/explorer/`), and collapsible **Assurance & Research** (`/assurance/`, collapsed by default in the sidebar so onboarding stays uncluttered).
   - Mount all pages single-source via Hugo `[[module.mounts]]` directly from `README.md`, `docs/`, and `examples/demo/README.md` with zero Markdown duplication, supported by curated portal-only `_index.md` hubs and single-source repository path mapping for `editURL` and relative link resolution.
   - Preserve legacy `/docs/...`, `/examples/...`, and root virtual paths via non-searchable, sidebar-excluded redirect stubs (`noindex`) so existing bookmarks and external links continue resolving cleanly.
2. **Historical Research Consolidation (`docs/research/`)**:
   - Consolidate the 18 historical investigation protocols and result cohorts into `docs/research/` with an index at [`docs/research/README.md`](../research/README.md), keeping canonical governance and reference paths (`docs/adr/`, `docs/specs/`, `docs/verification/README.md`, `docs/cli-reference.md`, `docs/architecture.md`, `docs/design/adr-0001-formal-verification-and-v3-lab.md`) unchanged in Git.
   - Add pure-GFM hands-on tutorials under `docs/tutorials/` ([`first-fat-binary.md`](../tutorials/first-fat-binary.md) and [`container-deployment.md`](../tutorials/container-deployment.md)) and keep `README.md`'s `### Programmatic CLI Integration` Go snippet verbatim for `TestExternalCLIPackagingExample`.
3. **Interactive Mermaid Lightbox & Multi-Run Benchmark Explorer**:
   - Wrap rendered Mermaid diagrams with an accessible inline toolbar and singleton `<dialog>` pan-zoom inspector (`50%`–`500%`, Fit/Reset, Copy source, Open SVG, keyboard navigation, `<noscript>` source fallback) served strictly from vendored local assets.
   - Back the multi-run Benchmark Explorer with a pure-Go offline-verifiable catalog generator and validator (`internal/benchcatalog` and `internal/cmd/benchmark-catalog`, zero Python, zero runtime CDN requests) storing `runs.json` and compact summary TSVs inside isolated `site/static/data/benchmarks/` so root Go module zip size remains within the `3 MiB` budget (`site/go.mod`).

### Alternatives Rejected

- **Moving `docs/adr/`, `docs/specs/`, or `docs/verification/` into `docs/assurance/`**: Rejected because [ADR-0012](ADR-0012-engineering-governance-and-docs-as-code.md) and `internal/docgate` enforce those exact repository paths, and moving them would break release links, CI scripts, and external references. Hugo `[[module.mounts]]` achieves the Diátaxis `/assurance/` portal hierarchy without altering canonical Git paths.
- **Embedding Hugo Frontmatter or Shortcodes into `docs/`**: Rejected because `.goreleaser.yaml` packages `docs/*` verbatim into release archives and `internal/docgate` validates pure GFM across all repository Markdown.
- **Fetching Historical Release Benchmark Archives Dynamically at Site Build or Browser Runtime**: Rejected because builds must remain offline-deterministic (`task docs-build`) and browser views must issue zero runtime cross-origin requests; pre-normalized summary TSVs and `runs.json` live under `site/static/data/benchmarks/`.

## Consequences & Tradeoffs

- **Cleaner User Onboarding Without Breaking Governance**: New users land directly on Quick Start, Diátaxis tutorials, and role-based entry cards while formal verification ledgers, ADRs, SPECs, compliance matrices, and archived studies remain one click away under `/assurance/` and `docs/research/`.
- **Zero Impact on Root Go Module Budget**: Keeping static catalog data and portal scaffolding inside isolated `site/` prevents bloating downstream `go get` module downloads while preserving `< 3 MiB` root zip compliance.
- **Synchronized Mapping Obligation**: Adding or moving documents under `docs/` requires keeping `site/hugo.toml` mounts, `render-link.html` path mappings, legacy redirect stubs, and `internal/sitecheck` assertions synchronized alongside `task lint-docs` and `task docs-build`.

## Rollback

Revert the Diátaxis mount configuration, redirect stubs, and `Assurance & Research` sidebar overrides in `site/`, and restore flat `docs/` mounts if needed without altering `docs/` content. Historical research reports in `docs/research/` can be restored to `docs/` via `git mv` with matching link updates validated by `task lint-docs`. Because all `docs/` and `README.md` files remain pure GFM, raw GitHub browsing and GoReleaser archive packaging remain unaffected.

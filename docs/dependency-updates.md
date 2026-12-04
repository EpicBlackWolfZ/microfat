# Dependency updates

The root `go.mod` selects the executable Go version. CI reads its `go` directive
with `go-version-file`, and test fixtures derive their version from that
toolchain. The Prometheus and OpenTelemetry runtimeinfo example modules carry
matching directives because they replace the microfat module with the root
checkout. Renovate updates all three directives in one patch PR.

`.config/tool-versions.env` owns the developer, CI and release tool versions.
The local CI composite reads that file and exports action inputs. Shell
installers read the same pins. Downloaded tools use `version@SHA-256` tuples,
with one tuple per supported platform.

## Update ownership

| Dependencies | Updater | Integrity data |
| --- | --- | --- |
| Direct and indirect Go module requirements | Dependabot `gomod` | `go.sum`, including transitive modules |
| Production Rust workspace crates (`/rust`) | Dependabot `cargo` | `rust/Cargo.lock`, all dependency types |
| Workflow and composite action `uses:` references | Dependabot `github-actions` | Full upstream commit SHA and version comment |
| Fixture Docker base images | Dependabot `docker` | Image tag and manifest digest |
| Go patch in root, runtimeinfo example, and archive `go.mod` files | Renovate custom manager | Five synchronized Go directives, restricted to Go 1.27 |
| Task, GoReleaser, golangci-lint, govulncheck, actionlint, gotestsum, Codecov CLI, and Rust toolchain | Renovate custom manager | Exact release or module version in the shared environment file |
| ShellCheck, Gitleaks, cdxgen, Cosign, Elan, `cargo-llvm-cov`, Hugo, and Kani downloads | Renovate release attachments | Exact release tag (`v*` or `kani-*`) and SHA-256 of each asset |
| Z3, Verus, `cargo-audit`, `cargo-deny`, and Hextra downloads | Renovate releases / tags (dashboard approval) | Dashboard alert for `z3-*` / `glibc-*`, slash-prefixed tags, single-column `.sha256` sidecars, or paired tarball hashes; maintainers refresh paired SHA-256 digests together |
| Gobra container image (`ghcr.io/viperproject/gobra`) | Renovate docker manager | OCI release tag and `sha256:` manifest digest in the shared environment file |
| Homebrew qualification source | Renovate GitHub tags | Release tag and exact source commit in the shared environment file |
| Fortio benchmark tool | Renovate Go datasource | Module version, source commit and source URL in `benchmarks/tools.lock.json` |
| Lean 4 specification toolchain (`formal/lean/lean-toolchain`) | Renovate custom manager | Exact `leanprover/lean4` tag |
| Adversarial `rust/fuzz` harness (`libfuzzer-sys`) | Renovate `crate` custom manager | Cargo requirement outside Dependabot workspace scope (due to `../crates/microfat-stub-core` path traversal) |

Note: `RUST_MIRI_TOOLCHAIN` in [`.config/tool-versions.env`](../.config/tool-versions.env) is intentionally pinned manually as a dated Miri nightly build rather than tracked automatically by Renovate.

Dependabot schedules Go, action and fixture image version checks at 04:00 UTC
seven days a week, including Saturdays and Sundays. Go version checks include
indirect requirements, and Go security updates have their own group. Renovate can
open update PRs daily between midnight and 06:00 Europe/Vienna. Automatic merging
is disabled.
Renovate uses custom managers for dependencies outside Dependabot's module, action
and image coverage.

The hosted bots need repository access. Dependabot reads its configuration from
the default branch. After a schedule change lands, review each ecosystem's
weekend update-job log in the repository's Dependabot page. Check that the Go
job includes indirect requirements and confirm the repository's Dependabot
alerts and security-update settings independently of the schedule.

The repository owner must enable the
[Renovate GitHub App](https://docs.renovatebot.com/getting-started/installing-onboarding/)
for this repository if it is not already selected. A configuration file or a
successful local dry run does not establish that the App is installed. The
hosted App supplies its own credentials; this setup adds no scheduled workflow
or repository token secret. Its Dependency Dashboard is the operational view
for lookup failures, held updates and open PRs after activation.

## Versions, asset checksums and source commits

For a tool with a native release or Go module version, place the datasource and
package name immediately before its assignment:

```sh
# renovate: datasource=github-releases depName=go-task/task
TASK_VERSION=3.54.0
```

The manager preserves the assignment's existing `v` prefix. A downloaded asset
instead needs a version and digest together:

```sh
# renovate: datasource=github-release-attachments depName=sigstore/cosign
COSIGN_LINUX_AMD64=v3.1.4@424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa
```

The [release attachments datasource](https://docs.renovatebot.com/modules/datasource/github-release-attachments/)
identifies the existing asset from its checksum, finds the corresponding asset
in the next release and computes its replacement digest. Each architecture is
matched separately; copies of the same package are updated in one PR. A
version-only edit with the previous release's hash is incomplete. Only upstream
releases verified free of single-column `.sha256` sidecar ambiguity may use
`github-release-attachments`. Tools whose releases vary builder suffixes across
Ubuntu LTS upgrades (`Z3_LINUX_AMD64` paired with `Z3_LINUX_AMD64_GLIBC` for
[`scripts/install-z3.sh`](../scripts/install-z3.sh)), use slash-prefixed tags
(`verus-lang/verus`, `rustsec/rustsec`), or ship single-column `.sha256` sidecars
(`EmbarkStudios/cargo-deny`) instead use `github-releases` with
`dependencyDashboardApproval: true` so maintainers refresh and verify the paired
archive SHA-256 digests together.

Renovate owns the Gitleaks engine and its Linux amd64 archive digest together.
The secret detection job verifies that digest before unpacking and runs the
installed engine directly. Review upstream rule changes when updating the pin.
The job scans commits in the PR or push and uploads a redacted SARIF report.
Manual CI runs scan the checked-out repository history.

Homebrew uses the same tuple form with a 40-character commit instead of an
asset SHA-256 and a `github-tags` annotation. `HOMEBREW_SOURCE` is its canonical
source pin; qualification reads its version and commit together. Its manager
preserves the display `v` while looking up upstream's unprefixed Git tag.
Renovate resolves the new tag to its exact commit and updates both fields.

The public `scripts/install.sh` bootstrap is downloaded on its own, so its two
Cosign tuples are self-contained. They carry the same Renovate annotations as
the shared file. Both copies must advance together. The bootstrap helper's
product release pin is a separate release compatibility contract and is not a
third-party dependency update.

Fortio's Go datasource resolves its module version to the exact Git source
commit. Its manager replaces the lock's version, commit and source URL together.
The benchmark setup enforces the public Go checksum database when downloading
the exact module version, verifies the downloaded origin commit against the
lock, and retains the acquired module checksums in benchmark provenance. Static
copies of the Go `h1` checksums are unnecessary: the checksum database
authenticates module content, while the lock independently pins its source
identity. Benchmark result files retain their historical tool identities.

## Qualification fixtures and operating-system tools

`benchmarks/kernel.lock.json` deliberately selects a Linux 5.15 cgroup v1
qualification guest. The **Guest Kernel Updates** workflow checks the signed
Ubuntu Jammy security index for matching amd64 generic image and modules builds
every day at 04:37 UTC and on manual dispatch. It fails when a newer matched
build needs review and attaches the proposed lock and signed repository metadata.

Repository maintainers review failed runs. On an Ubuntu host with `gpgv` and
`ubuntu-keyring`, reproduce the check with
`go run ./internal/cmd/benchmark-kernel-lock --check "$(mktemp -d)"`. Review the
upstream security notice and copy the proposed lock over
`benchmarks/kernel.lock.json` in a PR. This moves image and modules package
names, versions, URLs and SHA-256 values together. Verify that the hosted
**Benchmark Kernel Controls** workflow passes its `v1-tcg` job on that PR, and
link the run and its guest evidence in the PR.

QEMU, BusyBox, cpio and other runner packages are acquired through the runner's
authenticated APT repositories. They have no repository source-commit pin for
Renovate to change. The QEMU acquisition script records the selected package,
checks the signed repository's package SHA-256, and records the emulator's
version and binary checksum. Historical qualification commit IDs, release
digests and test fixtures remain evidence of those runs.

The embedded CycloneDX 1.7 and SPDX 3.0.1 schemas define supported document
formats and remain available offline. Their upstream revisions and byte hashes
are recorded in `internal/sbom/schema/README.md`. Refreshing those vendored
schemas requires replacing the complete schema/context bundle, checking its
recorded hashes and rerunning schema and release SBOM validation. Updating an
upstream tag or README pointer alone would not replace the embedded bytes;
these protocol contracts require a reviewed bundle update.

## Reviewing updates

Review the whole pin tuple and upstream release before merging. Run `task lint-pins`
(offline validation of `.config/tool-versions.env`, `scripts/install-z3.sh`,
`scripts/install.sh` Cosign parity, and `renovate.json5` sidecar/dashboard
rules), `task all`, and the CI qualification jobs. To verify pinned archive
checksums against live GitHub releases or compute copy-ready pin lines for a
dashboard-approved update, run:

```bash
go run ./internal/cmd/tool-pin-check --root . --verify-upstream
go run ./internal/cmd/tool-pin-check --root . --refresh cargo-deny
```

Tool-download tests must exercise
the actual checksums, and a Fortio change must rebuild the tool and pass the
benchmark smoke test. Required hosted checks must pass at the final PR head.

Validate changes to `renovate.json5` with the
[Renovate config validator](https://docs.renovatebot.com/config-validation/).
Use a local extract or lookup dry run to check that every annotated tool, both
bootstrap tuples, Go and Fortio are found. The
[local platform](https://docs.renovatebot.com/modules/platform/local/) supports
read-only extraction and lookup; it does not create branches or prove that a
hosted bot has permission to open PRs. For checksum-manager changes, test an
older real version and its original asset hash in an isolated fixture so the
lookup must produce a new version and digest together.

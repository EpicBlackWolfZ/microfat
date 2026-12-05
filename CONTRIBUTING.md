# Contributing to microfat

Thank you for your interest in contributing to `microfat`! We welcome contributions, bug reports, feature suggestions, and documentation improvements from the open-source community.

---

## 1. Code of Conduct

All participants in the `microfat` community are expected to adhere to the [Code of Conduct](CODE_OF_CONDUCT.md). Please review it before contributing.

---

## 2. Community Channels

- **Discussions & Ideas**: Use [GitHub Discussions](https://github.com/nodewright/microfat/discussions) for general questions, architecture ideas, and RFC proposals.
- **Roadmap & Research Planning**: Multi-phase planning, benchmark investigations, and future research work live in [GitHub Projects](https://github.com/nodewright/microfat/projects) rather than open GitHub Issues.
- **Bugs, Features & Accessibility**: Use [GitHub Issues](https://github.com/nodewright/microfat/issues/new/choose) for actionable bugs, focused feature requests, or [accessibility barriers](ACCESSIBILITY.md).

---

## 3. Development Prerequisites & Setup

- **Go Toolchain**: use the exact patch in `go.mod`; CI and qualification builds read that requirement directly.
- **Tool versions**: [`.config/tool-versions.env`](.config/tool-versions.env) pins Task, GoReleaser, linters, scanners,
  signing tools and SBOM converters for local setup and CI. See [dependency updates](docs/dependency-updates.md).
- **Git**: Working copy cloned from `https://github.com/nodewright/microfat`.
- **Required for `task all`**:
  - `golangci-lint` (use the shared pin)
  - `shellcheck` (use the shared pin)
  - `govulncheck`
- **Additional tools**: `gotestsum` is optional for test presentation; `goreleaser` is required for `task snapshot`.
- **Release SBOM tests and packaging**: install pinned standalone cdxgen `cdx-convert` from the shared pins
  with `bash scripts/install-cdxgen.sh "$HOME/.local/bin"` and add that directory to `PATH`.
  CI and the release gate set `MICROFAT_SBOM_TESTS=required`, which fails when the tool is missing.
  Run `MICROFAT_SBOM_TESTS=required task test` to require the real AMD64/ARM64 SBOM tests locally.
  These tests build variants with differing dependency versions and local replacements.

Missing mandatory linters or scanners fail the task; no weaker fallback is substituted.

Install the Go version declared in `go.mod` on `PATH` and verify it with `GOTOOLCHAIN=local go version`.
Tests and qualification subprocesses use the installed toolchain with automatic switching
disabled. If a repository-local `.go/bin/go` is present, update it too, or select the patched
binary explicitly with `task all GO=/absolute/path/to/pinned-go/bin/go`.

### Quickstart

```bash
# Clone the repository
git clone https://github.com/nodewright/microfat.git
cd microfat

# Install the exact Task version using Go module checksum verification
source .config/tool-versions.env
go install github.com/go-task/task/v3/cmd/task@v${TASK_VERSION}
export PATH="$(go env GOPATH)/bin:$PATH"

# Verify dependencies, run full linting, vulnerability scans, and test suite
task all
```

---

## 4. Task Developer Commands

All standard developer operations are automated through the root `Taskfile.yml`. Run `task --list`
for the complete list; `task` defaults to `task all`.

```bash
task help       # View all available targets and descriptions
task all        # Run tidy, lint, vuln, test, coverage gate (>=95%), and build
task build      # Compile microfat and microfat-stub into bin/
task test       # Run unit tests with race detection (-race)
task coverage   # Generate coverage profile and enforce >= 95.0% threshold gate
task coverage-unit # Enforce the same statement gate before black-box integration tests
task lint       # Run all linters (Go via golangci-lint, Bash via shellcheck, and docs via doc-gate)
task lint-go    # Run golangci-lint across all packages
task lint-shell # Run ShellCheck (v0.12.0) across all tracked Bash scripts
task lint-docs  # Validate Markdown links, ADRs, SPECs, verification ledger, and code-to-doc drift
task vuln       # Run govulncheck vulnerability scanner
task tidy       # Run go mod tidy and go mod verify
task snapshot   # Test GoReleaser release packaging and self-bundling
task demo       # Build demo fat binary in examples/demo
task bench      # Run benchmark suite in examples/demo
task clean      # Remove build artifacts and coverage files
```

Task preserves the existing command names and parameters. Set values in the environment or after
the task name; command-line values take precedence, including in nested tasks:

```bash
task build BIN_DIR='.work/custom bin' VERSION=local-check
task pprof PROFILE=block PORT=6061 HTTP_PORT=8081
NO_COLOR=1 task help
```

Other supported overrides include `GO`, `GOFMT`, `HOST_ARCH`, `LDFLAGS`, `COMMIT`, `DATE`,
`COVERAGE_FILE`, `COVERAGE_THRESHOLD`, `FUZZTIME`, `DURATION`, `TRIALS` and `BENCHMARK_CONFIG`.
The demo has its own `Taskfile.yml` (`task --dir examples/demo --list`) and supports `BINARY_NAME`,
`BIN_DIR`, `MICROFAT`, `MICROFAT_STUB`, `REPO_ROOT_BIN` and `INSTALL_DIR`. Root/demo Makefiles and
Make compatibility wrappers are removed. Formatting and tidy checks remain read-only; only
`fmt`, `fix` and `tidy` modify sources or module metadata.

Verification and shared-output producers run sequentially inside the aggregate tasks. Run snapshots
one at a time per checkout, since GoReleaser owns `dist/`. `NO_COLOR=1`, `COLOR=0` or `COLOR=false`
disable optional colors; redirected output stays plain. Profiling stops on occupied or unknown ports
and cleans up only its own child processes.

`task test` runs the Go package suite with the race detector (`internal/cigate` enforces that retired `cmd/microfat-stub` and Go `minimal` build constraints stay absent, while `task test-rust` exercises the Rust launcher crates). `task coverage` uses
the same Go package definitions and includes `cmd`, `internal`, `runtimeinit` and `benchmarks` code.
Example and E2E packages run in the default profile (and build/exercise both Rust `minimal` and `full` stubs); their source is not included as production statements.
Coverage profiles remain under ignored `.work/tests/`; `coverage.out` is produced by the coverage merger,
and the >=95% overall gate counts statements rather than averaging package percentages. JUnit
artifacts are written under `.work/tests/`. Temporary planning documents and verification evidence belong
under ignored `.work/`, not published documentation directories.

CI uses `task coverage-unit` with `MICROFAT_TEST_LEAKS=1` for its middle stage. It runs the unit tests in `cmd`, `internal`,
`runtimeinit` and `benchmarks` with the same production statement universe, while the `rust` job enforces `task coverage-rust RUST_COVERAGE_THRESHOLD=95` via `cargo-llvm-cov` (`rust-core.lcov`).
The dedicated black-box suite runs afterwards through `task e2e` with `MICROFAT_TEST_LEAKS=1`, exercising both full and minimal stubs in one pass.
Native amd64/arm64 mount qualification runs in a separate required stage using
`task qualify-mounts MOUNT_TESTS=required MOUNT_BACKEND=sudo`. Locally,
`task qualify-mounts` uses rootless namespaces and records prerequisite skips explicitly.
See [mount layouts and replay](docs/mount-layouts.md) for the matrix and evidence format.
ARM64 QEMU qualification has its own required amd64 job. Run `task qualify-qemu` locally
or `task qualify-qemu QEMU_TESTS=required` to require all prerequisites. See the
[QEMU guide](docs/qemu-qualification.md) for isolation, controls and evidence interpretation.
Native runtime concurrency and kernel-policy qualification is also required on
amd64 and arm64. Run `task qualify-runtime RUNTIME_TESTS=required` locally and
`task test-runtime-fixtures` for supervisor teardown regressions. The default
backend is rootless; CI explicitly selects sudo. See
[runtime qualification](docs/runtime-qualification.md) for authenticated candidate
inputs, evidence, replay and the mandatory v0.3.0+ publication gate.
The full local and release commands retain their existing complete test and coverage scope.

### Code Coverage Architecture & Codecov Integration

The local statement coverage gate (`task coverage-unit COVERAGE_THRESHOLD=95` in CI, `task coverage` locally) is **authoritative**. A combined statement coverage below 95% fails CI immediately with an exact rational calculation (no display rounding passes). Codecov integration serves as an auxiliary telemetry and diagnostic system; it does not replace or weaken the local gate.

- **Isolated Report Uploads**: In CI, coverage reports and test results are uploaded via isolated, explicit steps (`unified`, `default-profile`, and JUnit test results in the Go `test` job, plus `rust-stub` LCOV coverage in the `rust` job). All uploads explicitly set `disable_search: true` to prevent unintended file inclusion and ensure exclusive file selection.
- **Codecov CLI Pinning**: The Codecov CLI executable is pinned in `.config/tool-versions.env` rather than floating at `latest`, maintaining cryptographic signature verification.
- **Telemetry Error Bounding**: Upload actions specify `continue-on-error: true`, `fail_ci_if_error: false`, and tight `timeout-minutes: 3` so that external network outages do not fail an otherwise passing test suite. Conversely, a below-95% local gate failure always fails the job.
- **Dynamic Status Checks & Disabled Carryforward**: Codecov project status uses `target: auto` with zero threshold filtered to `unified` to detect regressions against the base commit. Patch status targets `95%` filtered to `unified`. `carryforward` is disabled across all normal coverage flags so missing uploads remain visibly missing rather than substituting stale measurements. Codecov statuses remain non-required during rollout without setting `informational: true`.
- **Validation**: Developers can validate `codecov.yml` online using `task codecov-validate`.

Workflow actions are pinned to upstream commit SHAs with version comments; Dependabot maintains
these pins. Publishing/OIDC permissions belong only to the release publisher. Fork PRs retain read-only
tokens, skip checks-write reporting, and still enforce test failures through the test job. The release
verification job does not inherit publishing permissions. No action-pinning exceptions are intended.

---

## 5. Conventional Commits & Pull Request Format

We strictly follow the [Conventional Commits](https://www.conventionalcommits.org/) specification for Pull Request titles.

> [!IMPORTANT]
> `microfat` enforces **Squash Merging only**. The Pull Request title becomes the final squash commit headline on `main`. Ensure your PR title is descriptive and follows the conventional commit syntax.

### PR Title Syntax:
```
<type>(<optional-scope>): <description>
```

### Allowed Types:
- `feat`: A new feature, microarchitecture level, or CLI capability
- `fix`: A bug fix
- `docs`: Documentation updates or additions
- `perf`: Performance improvements
- `refactor`: Code refactoring without behavior changes
- `test`: Adding or enhancing test suites
- `build`: Changes to build system, toolchain, or dependencies
- `ci`: Changes to CI/CD workflows or pipeline scripts
- `chore`: Housekeeping, repository maintenance, or dependency bumps
- `revert`: Reverting a previous commit

---

## 6. Automated Quality & Security Gates

The `main` ruleset requires **`CI Complete`** together with the existing six checks below.
`CI Complete` validates every expected stage result in `.github/workflows/ci.yml`; missing jobs,
failure, cancellation and unexpected skips fail the gate. A matrix must succeed as a whole.
The only accepted skips are the code stages of a positively classified documentation-only PR
and the non-baseline stages on default-branch pushes, as described below.

1. **`Validate Conventional PR Title`**: Verifies PR title follows Conventional Commits in standalone `.github/workflows/pr-title.yml` (`pull_request` types `opened`, `edited`, `reopened`, `synchronize`), so PR title or body edits re-validate the title without cancelling or restarting `.github/workflows/ci.yml`.
2. **`Lint (golangci-lint)`**: Zero tolerance for Go linter errors (`errcheck`, `goconst`, `lll`, `mnd`, `govet`, etc.) and ShellCheck (v0.12.0) static analysis violations across all tracked Bash scripts (including `shopt -s inherit_errexit` for functions called inside `$(...)` [`SC2311`] and avoiding pipes into `grep -q/-m/-L` under `pipefail` [`SC2337`; use `<<<` or `< <(...)`]).
3. **`Unit Tests & Coverage Gate (>= 95%)`**: Default/minimal unit tests with `-race`, enforcing the exact **>= 95%** production statement union across `cmd`, `internal`, `runtimeinit` and `benchmarks`.
4. **`Vulnerability Scan (govulncheck)`**: Automated scanning against the official Go Vulnerability Database.
5. **`Secrets Detection (gitleaks)`**: Audits commits for accidental credential leaks.
6. **`Build, GoReleaser Snapshot & Self-Bundling Verification`**: Verifies multi-architecture builds and self-dispatching stubs.

All heavy PR work shares one dependency graph in `.github/workflows/ci.yml` (`pull_request` types
`opened`, `synchronize`, `reopened`), while `.github/workflows/pr-title.yml` enforces PR title
syntax independently through the `main` ruleset. Formatting, module/configuration/workflow checks,
Go/ShellCheck lint, secrets and vulnerability checks run first. Only after they succeed can
unit/race/coverage/leak checks run. Integration/fuzz/leak checks, developer regressions and live
leak probes, release snapshots, benchmark smoke, all three kernel modes, native qualification and
CodeQL wait for the unit gate. `CI Complete` explicitly requires every stage in `ci.yml`,
including the reusable workflow results. CodeFactor remains a separate quality signal and release
acceptance check; it is not a named ruleset requirement.

Because the `main` ruleset enforces up-to-date branches (`strict_required_status_checks_policy`)
and squash merging, `push` runs on `main` execute only the default-branch baseline stages (`lint`,
`test` for Codecov baselines, `codeql` for Code Scanning baselines, and `CI Complete`) and fail
closed if any baseline stage fails or any non-baseline stage runs unexpectedly. Manual
`workflow_dispatch` runs and tag releases (`release.yml`) retain the full validation matrix.
Scheduled/manual deep benchmarks, calibration, release evidence and publication retain their own
workflows. Reusable jobs have distinct concurrency groups so they cannot cancel their parent CI
run. Snapshots sharing `dist/` remain serialized within one job.

The lint job also runs `task verify-cgroup-memory` for code changes, and the release gate runs
the same task. It checks two [production memory arithmetic laws](docs/design/cgroup-memory-verification.md);
it does not replace native tests or prove that a deployment avoids OOM. Use
`task verify-cgroup-memory GOBRA_ENGINE=podman` to run it locally with Podman instead of Docker.

Maintainers can use the CI workflow's manual `failure_probe` input to verify propagation of a
fast, unit, final-stage or matrix failure, or an unexpected skip. The `cancel` probe holds a
bounded cancellation window before unit tests; cancelling that run must not produce a green
aggregate. These probes deliberately fail validation. Use `none` for ordinary qualification.
When changing required checks, first prove the new context on the candidate PR, then add it to
the ruleset while retaining existing protections before merging the workflow change.

---

### CodeFactor and complexity

CodeFactor reads the root `revive.toml` alongside `.shellcheckrc`. The Revive
cyclomatic limit is 25, matching the numeric golangci-lint ceiling; its treatment
of default switch arms differs. CodeFactor's separate Complex Method metric still
requires review. Keep bounds checks, descriptor ownership and independent test
oracles explicit. Prefer existing helpers and standard assertions over abstractions
that hide validation or expand runtime dependencies.

[Reviewed complexity exceptions](QUALITY_EXCEPTIONS.md) identify exact functions
and their reasons. A narrow `revive:disable-next-line:cyclomatic` directive is
allowed only with a reason and a corresponding entry there. Do not exclude whole
test trees or handwritten runtime files. A green grade alone does not resolve an
actionable finding; review the candidate scan after tooling migrations.

## 7. Branch Protection & Contribution Flow

> [!NOTE]
> Direct pushes to `main` and tag overwrites on `v*` are blocked by Repository Rulesets. All contributions must be submitted through Pull Requests. The `main` ruleset requires **at least 1 approving review**, **CODEOWNERS review (`@nodewright`)**, **approval of the most recent push**, **dismissal of stale reviews on push**, **resolved conversation threads**, **squash-only merges**, **required web commit signoff**, and **PR-scoped** maintainer bypass (`bypass_mode: pull_request`).

### Commit Signoff & Verification

- Sign off every commit (`Signed-off-by: Name <email>`) using `git commit -s` (or the GitHub web commit signoff setting enabled on the repository).
- Cryptographically signing commits and tags with SSH or GPG (`Verified` badge on GitHub) is strongly encouraged for maintainers and contributors.

### Step-by-Step Contribution Flow:

1. **Fork the Repository**: Create a fork of `nodewright/microfat` on GitHub.
2. **Create a Topic Branch**:
   ```bash
   git checkout -s -b feat/my-awesome-feature
   ```
3. **Develop & Test Locally**: Implement your changes and verify with `task all`:
   ```bash
   task all
   ```
4. **Push & Open a Pull Request**:
   - Push your branch to your fork.
   - Open a PR against `main`, making sure every commit carries a DCO `Signed-off-by:` trailer (`git commit -s`).
   - Fill out the PR description template.
5. **Keep Branches Up-to-Date**:
   - If `main` advances, use the 1-click **Update branch** button in the GitHub PR interface.
6. **Code Review & Resolution**:
   - Address any reviewer comments. All conversation threads must be resolved and the latest push must be approved before merging.
7. **Merge**:
   - Once required checks are satisfied and reviews are complete, squash-merge the PR.

## 8. Engineering Governance & Documentation-only pull requests

Starting in `v0.5.0` ([ADR-0012](docs/adr/ADR-0012-engineering-governance-and-docs-as-code.md)), architectural decisions belong in [ADRs](docs/adr/README.md), normative contracts in [SPECs](docs/specs/README.md), and formal proof obligations in [the verification ledger](docs/verification/README.md). Behavioral changes require red-to-green TDD evidence, and all documentation is validated as code via `task lint-docs`.

The required CI workflow runs on every pull request to `main`. PR title validation, secret scanning,
lightweight **CodeQL (`actions`)** scanning, change-classification regression checks, and `task lint-docs`
(`id: docs-gate`) also run for documentation-only changes. A nonempty diff limited to root Markdown files,
Markdown under `docs/`, and `LICENSE` skips Go lint, unit/E2E tests, developer runtime checks, vulnerability
analysis, benchmarks, Go/Rust CodeQL analysis, and snapshots at the step/job level while still running
`CodeQL (actions)` so required SAST and CI statuses finish cleanly instead of remaining skipped or pending.
Other paths, mixed changes and empty diffs run code checks.

Classification uses the complete Git diff of the PR merge result against its first parent, with
rename detection disabled. A Git or classifier failure fails the required lint job; it cannot approve
a documentation-only skip. The final aggregate checks the explicit skip set while lint
classification and secrets must succeed (and standalone `.github/workflows/pr-title.yml` validates
the PR title independently). Default-branch `push` runs validate the narrowed baseline set (`lint`,
`test`, `codeql`, `CI Complete`), while ordinary manual `workflow_dispatch` runs retain the full CI
checks. Run `bash scripts/ci-code-changes-test.sh` to verify the policy and `go test ./internal/cigate`
to check the workflow dependency and completion contracts.

To inspect a staged run, open the PR's **CI Complete** check and follow its prerequisites in
GitHub Actions. A later job marked **skipped** after an earlier failure has not passed validation;
fix the first failing prerequisite and run CI again. For a docs-only PR, code-stage skips are
expected only when classification, title validation, secret scanning and **CI Complete** all pass.

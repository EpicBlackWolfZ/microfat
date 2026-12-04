# SPEC-0006: Executable Lifecycle Mutations & Advisory Locking

- **Spec ID**: SPEC-0006
- **Status**: Normative
- **Date**: 2026-11-28
- **Related ADRs**: [`ADR-0004`](../adr/ADR-0004-sealed-memfd-cache-first-dispatch-and-privilege-refusal.md), [`ADR-0007`](../adr/ADR-0007-executable-lifecycle-operations-and-advisory-locking.md)
- **Related Issues**: [#365](https://github.com/nodewright/microfat/issues/365), [#519](https://github.com/nodewright/microfat/issues/519), [#520](https://github.com/nodewright/microfat/issues/520), [#527](https://github.com/nodewright/microfat/issues/527), [#528](https://github.com/nodewright/microfat/issues/528)
- **Verified By**: [`internal/lifecycle`](../../internal/lifecycle/transaction_test.go), [`rust/crates/microfat-stub-full`](../../rust/crates/microfat-stub-full/src/trim.rs), [`tests/e2e/lifecycle_test.go`](../../tests/e2e/lifecycle_test.go), `LAW-LIFECYCLE-01`

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

## Scope & Terminology

This specification defines in-place and out-of-place executable mutation operations (`trim` and `prewarm` via [`cmd/microfat`](../../cmd/microfat/main.go) or `--microfat:*`, and `optimize`, `optimize-to`, `specialize`, `specialize-to`, `trim-to` via `--microfat:*` full-stub meta-commands, while `microfat extract` provides read-only CLI variant extraction) across [`internal/lifecycle`](../../internal/lifecycle/transaction.go), [`cmd/microfat`](../../cmd/microfat/main.go), and full Rust launcher stubs ([`rust/crates/microfat-stub-full`](../../rust/crates/microfat-stub-full/src/lifecycle.rs)).

## Normative Requirements

- `REQ-0006-01`: In-place mutations (`microfat trim` and `--microfat:trim`, `--microfat:optimize`, `--microfat:specialize`) SHALL serialize concurrent writers via non-blocking or bounded advisory file locks (`flock` / `lockFile` on Unix) prior to reading or transforming containers and SHALL clean up lock descriptors and temporary files on exit or error.
- `REQ-0006-02`: All mutations SHALL write the transformed container or raw ELF payload completely to a same-directory private staging file, call `fsync`, re-verify integrity and target format constraints, and replace the target atomically via `rename`. A failed transformation SHALL leave the original executable untouched.
- `REQ-0006-03`: Out-of-place destination publication (`--output` / `--microfat:trim-to` / `--microfat:specialize-to` / `--microfat:optimize-to`) SHALL default to `IntentCreateOnly` so destination files retain invoking-user ownership unless `PolicyStrict` is explicitly requested (`resolveOwnershipPreservation`) and normalize permissions via `computeTargetModeBits` (`PolicyStrict` preserves non-special source mode bits `cleanPerm` and accepted sticky bits, whereas `PolicyStrip` masks group/other triads to `r-x` with `0o755` fallback when owner lacks execute and strips sticky/setuid/setgid/ACL/xattr metadata), whereas in-place replacements (`IntentReplaceSource`) preserve source ownership and non-special modes under `PolicyStrict` (`#520`).
- `REQ-0006-04`: `trim` SHALL preserve at least one executable variant matching requested constraints (re-packing remaining variants and shared dictionaries cleanly when supported), SHALL honor `SOURCE_DATE_EPOCH` when set and otherwise preserve the source container's `CreatedUnix` deterministically, and SHALL reject empty or host-incompatible selections or malformed `SOURCE_DATE_EPOCH` values before modifying any file (`#519`).
- `REQ-0006-05`: `optimize` / `--microfat:optimize` SHALL extract the host-optimal verified variant ELF payload directly as a plain native standalone ELF after SHA-256 verification and decompression, stripping stub and unused variant segments cleanly.
- `REQ-0006-06`: `prewarm` SHALL support host-default and cross-target explicit variant materialization cleanly (`--all`, `--level`), SHALL resolve secure writable cache storage (honoring `ST_NOEXEC` rejection on explicit targets), and SHALL publish verified `0o700` cached variants atomically while closing returned file descriptors.

## Formal Laws & Invariants

- `LAW-LIFECYCLE-01`: `IntentCreateOnly` vs `IntentReplaceSource` ownership preservation and octal `PolicyStrip` triad masking invariants ([`resolveOwnershipPreservation`](../../internal/lifecycle/mode_policy.go), [`computeTargetModeBits`](../../internal/lifecycle/mode_policy.go), [`stripRxOnlyTriad`](../../internal/lifecycle/mode_policy.go), called by [`internal/lifecycle/transaction.go`](../../internal/lifecycle/transaction.go), `task verify-lifecycle-policy`).

## Traceability Matrix

| ID | Description | Implementation | Verification (Tests / Proofs) |
| :--- | :--- | :--- | :--- |
| `REQ-0006-01` | Advisory lock acquisition & cleanup | [`internal/lifecycle/transaction_linux.go`](../../internal/lifecycle/transaction_linux.go) | [`internal/lifecycle/transaction_linux_test.go`](../../internal/lifecycle/transaction_linux_test.go) |
| `REQ-0006-02` | Atomic staging, `fsync` & rollback safety | [`internal/lifecycle/transaction.go`](../../internal/lifecycle/transaction.go) | [`internal/lifecycle/transaction_test.go`](../../internal/lifecycle/transaction_test.go), [`tests/e2e/transformation_path_test.go`](../../tests/e2e/transformation_path_test.go) |
| `REQ-0006-03` | `IntentCreateOnly` vs `IntentReplaceSource` mode rules | [`internal/lifecycle/policy.go`](../../internal/lifecycle/policy.go) | [`internal/lifecycle/policy_test.go`](../../internal/lifecycle/policy_test.go), [`internal/lifecycle/sticky_mode_test.go`](../../internal/lifecycle/sticky_mode_test.go) |
| `REQ-0006-04` | `trim` variant retention & validation | [`rust/crates/microfat-stub-full/src/trim.rs`](../../rust/crates/microfat-stub-full/src/trim.rs), [`cmd/microfat/main.go`](../../cmd/microfat/main.go) | [`cmd/microfat/trim_path_test.go`](../../cmd/microfat/trim_path_test.go), [`tests/e2e/lifecycle_routing_test.go`](../../tests/e2e/lifecycle_routing_test.go) |
| `REQ-0006-05` | `optimize` plain native ELF specialization | [`rust/crates/microfat-stub-full/src/trim.rs`](../../rust/crates/microfat-stub-full/src/trim.rs), [`cmd/microfat/main.go`](../../cmd/microfat/main.go) | [`tests/e2e/lifecycle_test.go`](../../tests/e2e/lifecycle_test.go), [`tests/e2e/stub_profile_e2e_test.go`](../../tests/e2e/stub_profile_e2e_test.go) |
| `REQ-0006-06` | `prewarm` cache materialization matrix | [`cmd/microfat/prewarm.go`](../../cmd/microfat/prewarm.go) | [`cmd/microfat/prewarm_test.go`](../../cmd/microfat/prewarm_test.go), [`tests/e2e/prewarm_plan_matrix_test.go`](../../tests/e2e/prewarm_plan_matrix_test.go) |
| `LAW-LIFECYCLE-01` | Lifecycle ownership & mode policy invariants | [`internal/lifecycle/mode_policy.go`](../../internal/lifecycle/mode_policy.go) | `task verify-lifecycle-policy` |

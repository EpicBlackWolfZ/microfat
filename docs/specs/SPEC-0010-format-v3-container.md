# SPEC-0010: Format v3 Block-Deduplicated Container, Per-Block Codecs & Compaction

- **Spec ID**: SPEC-0010
- **Status**: Normative
- **Date**: 2026-11-28
- **Related ADRs**: [`ADR-0001`](../design/adr-0001-formal-verification-and-v3-lab.md), [`ADR-0002`](../adr/ADR-0002-format-v2-compact-binary-index-and-v1-removal.md), [`ADR-0014`](../adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md)
- **Related Issues**: [#500](https://github.com/nodewright/microfat/issues/500), [#519](https://github.com/nodewright/microfat/issues/519), [#523](https://github.com/nodewright/microfat/issues/523), [#529](https://github.com/nodewright/microfat/issues/529), [#530](https://github.com/nodewright/microfat/issues/530), [#533](https://github.com/nodewright/microfat/issues/533), [#537](https://github.com/nodewright/microfat/issues/537)
- **Verified By**: [`internal/format/v3_bounds.go`](../../internal/format/v3_bounds.go), [`internal/format/v3_bounds_test.go`](../../internal/format/v3_bounds_test.go), [`formal/lean/Microfat/FormatV3.lean`](../../formal/lean/Microfat/FormatV3.lean), [`formal/smt/format_v3_bounds.smt2`](../../formal/smt/format_v3_bounds.smt2), `LAW-FORMAT-V3-01`, `LAW-FORMAT-V3-02`, `LAW-SMT-05`, `LAW-LEAN-07`, `LAW-KANI-05`, `LAW-VERUS-08`

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

## Scope & Terminology

This specification defines the production **Format v3** block-deduplicated fat executable container format coexisting alongside Format v2 ([SPEC-0001](SPEC-0001-format-v2-container-and-bounds.md)) per [ADR-0014](../adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md). Format v3 stores instruction-aligned, optionally ISA-normalized content-addressed blocks compressed independently so multi-variant executables deduplicate shared ELF code and data while preserving bounded O(variant_size) extraction and parallel `pwrite` into a single sealed `memfd`.

### Physical Container Layout & Unified Framing

```text
+-----------------------------------------------------------------------+
| Launcher Stub Binary (ELF at offset 0)                                |
+-----------------------------------------------------------------------+
| Optional Shared Zstd Block Dictionary (<= 1 MiB)                      |
+-----------------------------------------------------------------------+
| Block Pool [0 .. BlockCount-1] (monotonic non-overlapping frames)     |
+-----------------------------------------------------------------------+
| Canonical Format v3 Binary Index (`IndexMagicV3 = "\x00\xFAM3"`)       |
+-----------------------------------------------------------------------+
| Fixed 56-Byte EOF Trailer (`MagicString = "\x00\xFA\x7FMICRO"`)       |
|  - 8B u64 LE IndexOffset | 8B u64 LE IndexSize | 32B IndexSHA256 | 8B |
+-----------------------------------------------------------------------+
```

- **Unified Trailer Framing**: Production Format v3 containers start with the executable ELF launcher stub at byte `0` and terminate with the exact same 56-byte EOF trailer (`MagicString = "\x00\xFA\x7FMICRO"`, verified against `indexSHA256`) used by Format v2 ([SPEC-0001](SPEC-0001-format-v2-container-and-bounds.md)). Prototype lab container magics from `experiments/v3lab/compress/` (`\x00\xFA\x7FM3H\x00\x01`, `\x00\xFA\x7FM3T\x00\x01`) are superseded by unified stub-prefixed ELF + trailer framing.
- **Canonical Constants**:
  - `IndexMagicV3 = "\x00\xFAM3"` (`[0x00, 0xFA, 0x4D, 0x33]`), `FormatVersion3 = 3` (`u16` LE)
  - `V3MaxIndexSize = 16 MiB` (`16 * 1024 * 1024`), `V3MaxDictionarySize = 1 MiB` (`1024 * 1024`)
  - `V3MaxBlockRawSize = 4 MiB` (`4 * 1024 * 1024`), `V3MaxPayloadSize = 1 GiB` (`1024 * 1024 * 1024`)
  - `V3MaxBlocks = 65536`, `V3MaxVariants = 32`, `V3MaxExtentsPerVariant = 65536`
  - **1-Byte Block Codec Enum (`Codec`)**: `0 = none` (`V3CodecNone`), `1 = zstd` (`V3CodecZstd`), `2 = lz4` (`V3CodecLZ4`)
  - **Index Flag Bits**: `V3FlagHasDict = 0x01` (bits `1..7` reserved MUST be `0`)
  - **Variant Flag Bits**: `V3VariantFlagFiltered = 0x01` (bits `1..7` reserved MUST be `0`)
  - **Extent Flag Bits**: `V3ExtentFlagFiltered = 0x01` (bits `1..7` reserved MUST be `0`)

### Canonical Format v3 Binary Index Wire Grammar (Little-Endian)

1. **Header**: `IndexMagicV3` (`4B`) | `Version` (`u16`, MUST be `3`) | `AppNameLen` (`u16`) + `AppName` (`AppNameLen` B) | `TargetOSLen` (`u8`, `>0`) + `TargetOS` | `TargetArchLen` (`u8`, `>0`) + `TargetArch` | `CreatedUnix` (`i64`) | `Machine` (`u16`: `0=EM_NONE`, `62=EM_X86_64`, `183=EM_AARCH64`) | `Flags` (`u8`).
2. **Optional Dictionary** *(present iff `(Flags & V3FlagHasDict) != 0`)*: `DictOffset` (`u64`) | `DictSize` (`u32`, `1..V3MaxDictionarySize`) | `DictID` (`u32`) | `DictSHA256` (`[32]byte`).
3. **Block Pool**: `BlockCount` (`u32`, `1..V3MaxBlocks`), followed by `BlockCount` entries of: `Offset` (`u64`) | `CompressedSize` (`u32`, `>0`) | `RawSize` (`u32`, `1..V3MaxBlockRawSize`) | `Codec` (`u8`, `0|1|2`) | `SHA256` (`[32]byte`, lowercase-equivalent raw digest of post-filter uncompressed block bytes).
4. **Variants**: `VariantCount` (`u32`, `1..V3MaxVariants`), followed by `VariantCount` entries (sorted canonically by `Level` with unique normalized levels) of:
   - `LevelLen` (`u8`, `>0`) + `Level` | `VariantFlags` (`u8`) | `UncompressedSize` (`u64`, `1..V3MaxPayloadSize`) | `OrigSHA256` (`[32]byte`, digest of complete reconstructed unfiltered variant ELF)
   - `ExecRangeCount` (`u32`) + `ExecRangeCount` pairs `(Start: u64, End: u64)` with `Start < End <= UncompressedSize`
   - `ExtentCount` (`u32`, `1..V3MaxExtentsPerVariant`) + `ExtentCount` entries of: `BlockIdx` (`u32`, `< BlockCount`) | `VariantOffset` (`u64`) | `Length` (`u32`, `== Blocks[BlockIdx].RawSize`) | `ExtentFlags` (`u8`) | *(present iff `(ExtentFlags & V3ExtentFlagFiltered) != 0`)* `FilterBasePos` (`u32`).

## Normative Requirements

- `REQ-0010-01`: Every Format v3 fat executable SHALL terminate with the unified 56-byte EOF trailer (`MagicString = "\x00\xFA\x7FMICRO"`) immediately following the Format v3 binary index (`indexOffset >= 0`, `0 < indexSize <= V3MaxIndexSize`, `indexOffset + indexSize == totalSize - 56`), and readers SHALL verify `indexSHA256` before parsing `IndexMagicV3` or allocating block/variant slices.
- `REQ-0010-02`: Format v3 index parsers in Go and Rust SHALL validate exact wire consumption (rejecting unrecognized `IndexMagicV3`, `Version != 3`, nonzero reserved flag bits, unrecognized `Machine`, or any unread trailing byte after decoding `VariantCount` variants).
- `REQ-0010-03`: Every block entry `V3BlockMeta` SHALL encode the explicit 1-byte per-block codec enum (`0=none`, `1=zstd`, `2=lz4`); decoders SHALL fail closed on any `Codec > 2`, and `Codec == 0` (`none`) SHALL enforce `CompressedSize == RawSize`.
- `REQ-0010-04`: All dictionary and block pool byte ranges SHALL satisfy overflow-free monotonic bounds inside `[0, indexOffset]`: optional dictionary `0 < DictSize <= V3MaxDictionarySize` with `DictOffset + DictSize <= Blocks[0].Offset`, and each block `i` satisfying `prevEnd <= Offset`, `0 < CompressedSize`, `0 < RawSize <= V3MaxBlockRawSize`, and `Offset + CompressedSize <= indexOffset`.
- `REQ-0010-05`: Every variant's extents SHALL form an exact partition of `[0, UncompressedSize)` (`1 <= UncompressedSize <= V3MaxPayloadSize`, `1 <= ExtentCount <= V3MaxExtentsPerVariant`): extent `0` starts at `VariantOffset == 0`, each extent `k` references a valid `BlockIdx < BlockCount`, has `VariantOffset == prevEnd`, `Length == Blocks[BlockIdx].RawSize`, `VariantOffset + Length <= UncompressedSize`, and total reconstructed extent length equals `UncompressedSize`.
- `REQ-0010-06`: Section-aligned instruction-snapped FastCDC chunking (`chunkMin >= 16 KiB`, `default avg = 128 KiB`) and reversible ISA normalization (`x86-64` `BCJ+RIP` `E8`/`E9`/`0F 8x`/`48|4C {8D,8B,89} ModRM(rip)` and `ARM64` `BL`/`B`/`ADRP`) SHALL only mark `V3ExtentFlagFiltered` when `Machine` matches `EM_X86_64` or `EM_AARCH64` (`FilterBasePos` encoding the section-relative uint32 base offset) and SHALL reconstruct identical original bytes (`LAW-LEAN-04`, `LAW-LEAN-07`).
- `REQ-0010-07`: When stratified shared block dictionary training is enabled, encoders SHALL bound `DictSize <= V3MaxDictionarySize` (`112 KiB` default target), gate automatic dictionary retention (`--profile size` and `--dict-profitable`) strictly on positive net complete-container byte savings unless dictionary embedding is explicitly forced, and enforce Zstd decoder window limits (`<= MaxZstdWindow`) during decode.
- `REQ-0010-08`: Decoders SHALL verify SHA-256 on the optional shared dictionary (when `HasDict`), on every decompressed block's post-filter bytes against `V3BlockMeta.SHA256` + `RawSize` prior to unfiltering or emission, and on the complete reconstructed variant image against `V3VariantMeta.OrigSHA256` prior to `execve`.
- `REQ-0010-09`: Format v3 `trim` compaction SHALL drop every unreferenced block from the block pool, compact retained blocks strictly in ascending order while reindexing every retained extent's `BlockIdx` to `[0, len(CompactedBlocks))` cleanly preserving variant reconstruction, and SHALL determine `CreatedUnix` from `SOURCE_DATE_EPOCH` when set or else preserve the source `Index.CreatedUnix` (`#519`).
- `REQ-0010-10`: Production `microfat` tooling and Rust launchers SHALL maintain full coexistence with Format v2 (`--format-version 2|3`); `--format-version 2` (`FormatVersionCurrent = FormatVersion2`) SHALL remain the default in `v0.5.0` while `--format-version 3` ships opt-in per [ADR-0014](../adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md) and `#537` native `amd64`/`arm64` paired evidence ([v0.5.0 paired results](../benchmarks/v050-paired-results.md)), and packing (`#530`) SHALL honor `SOURCE_DATE_EPOCH` deterministically.

## Formal Laws & Invariants

- `LAW-FORMAT-V3-01`: (`checkV3TrailerAndIndexBounds`, `checkV3DictionaryBounds`, `checkV3BlockBounds` in [`internal/format/v3_bounds.go`](../../internal/format/v3_bounds.go)) Trailer, dictionary, and block pool offsets form a strictly bounded, overflow-free, non-overlapping chain inside `[0, indexOffset]` with valid per-block codec enum (`0..2`) and exact `none` sizing (Gobra proof, `task verify-format-v3-bounds`; sensitivity mutant `offset + compressedSize - 1`).
- `LAW-FORMAT-V3-02`: (`checkV3ExtentStep`, `checkV3VariantCoverage` in [`internal/format/v3_bounds.go`](../../internal/format/v3_bounds.go)) Every extent step advances contiguously from `0` within `BlockCount` and `UncompressedSize` without `int64` overflow, filtered extents require `x86-64`/`aarch64`, and final coverage equals `UncompressedSize` (Gobra proof, `task verify-format-v3-bounds`; sensitivity mutant `return expectedOffset, nil`).
- `LAW-SMT-05`: Exhaustive `QF_BV` 64-bit proof of Format v3 trailer, dictionary, block pool, `none`-codec size equality, contiguous extent coverage, and `trim` compaction index bounds ([`formal/smt/format_v3_bounds.smt2`](../../formal/smt/format_v3_bounds.smt2), `task verify-z3`).
- `LAW-LEAN-07`: Canonical Format v3 index marshal/unmarshal bijection, trailing-byte rejection, block disjointness, full variant coverage, `trim` block-pool compaction soundness, and chunk-local x86-64/ARM64 filter reassembly with zero `sorryAx` ([`formal/lean/Microfat/FormatV3.lean`](../../formal/lean/Microfat/FormatV3.lean), `task verify-lean`).
- `LAW-KANI-05`: Bounded symbolic verification of Rust Format v3 trailer/dictionary/block-pool monotonicity, per-block codec enum validation, contiguous extent step containment, wire decoders (`decode_v3_block_slice`, `decode_v3_extent`), and `check_v3_variant_coverage` ([`rust/crates/microfat-stub-core/src/format_v3.rs`](../../rust/crates/microfat-stub-core/src/format_v3.rs), `task verify-kani`).
- `LAW-VERUS-08`: Verus inductive proof (`verify_v3_extent_partition_from`, `verify_v3_extent_partition_inductive`, `verify_v3_compaction_reindex_from`, `verify_v3_compaction_reindex_inductive`) of contiguous `[0, uncompressed_size)` extent coverage, `<= V3_MAX_BLOCK_RAW_SIZE`, machine filter guard, and injective compaction reindexing without overflow ([`rust/crates/microfat-stub-core/src/protocols.rs`](../../rust/crates/microfat-stub-core/src/protocols.rs), `task verify-verus`).
- `LAW-VERUS-09`: Verus + Kani bounded admission proof (`admit_v3_decode_workers` in [`rust/crates/microfat-stub-core/src/cgroup.rs`](../../rust/crates/microfat-stub-core/src/cgroup.rs)) bounding parallel Format v3 decode workers to `1..=min(4, cpu_cap, unique_blocks)` within cgroup headroom (`task verify-verus`, `task verify-kani`).

## Traceability Matrix

| ID | Description | Specification / Model | Verification (Tests / Proofs) |
| :--- | :--- | :--- | :--- |
| `REQ-0010-01` | Unified 56-byte EOF trailer & `V3MaxIndexSize` guard | [`SPEC-0010`](SPEC-0010-format-v3-container.md), [`v3_bounds.go`](../../internal/format/v3_bounds.go) | `task verify-format-v3-bounds`, [`v3_bounds_test.go`](../../internal/format/v3_bounds_test.go) |
| `REQ-0010-02` | Canonical binary v3 index & zero trailing bytes | [`FormatV3.lean`](../../formal/lean/Microfat/FormatV3.lean) | `task verify-lean`, `TestV3Bounds` |
| `REQ-0010-03` | Per-block codec enum (`0=none`, `1=zstd`, `2=lz4`) | [`SPEC-0010`](SPEC-0010-format-v3-container.md), [`format_v3_bounds.smt2`](../../formal/smt/format_v3_bounds.smt2) | `task verify-format-v3-bounds`, `task verify-z3` |
| `REQ-0010-04` | Overflow-free dict & monotonic block pool bounds | [`v3_bounds.go`](../../internal/format/v3_bounds.go) (`checkV3BlockBounds`) | `task verify-format-v3-bounds`, `task verify-lean` |
| `REQ-0010-05` | Contiguous variant extent partition `[0, UncompressedSize)` | [`v3_bounds.go`](../../internal/format/v3_bounds.go) (`checkV3ExtentStep`) | `task verify-format-v3-bounds`, `task verify-lean` |
| `REQ-0010-06` | Section-aligned FastCDC & chunk-local ISA filters | [`FormatV3.lean`](../../formal/lean/Microfat/FormatV3.lean), [`ElfFilter.lean`](../../formal/lean/Microfat/ElfFilter.lean) | `task verify-lean` (`v3_chunk_local_*_reassembly`) |
| `REQ-0010-07` | Stratified Zstd dict & profitability gating | [`v3_pack.go`](../../internal/pack/v3_pack.go), [`SPEC-0010`](SPEC-0010-format-v3-container.md) (`#519`, `#530`) | [`v3_pack_test.go`](../../internal/pack/v3_pack_test.go) |
| `REQ-0010-08` | Dual dict + block + full-image SHA-256 verification | [`v3_decode.go`](../../internal/format/v3_decode.go), [`v3_extract.rs`](../../rust/crates/microfat-stub-runtime/src/v3_extract.rs), [`SPEC-0010`](SPEC-0010-format-v3-container.md) (`#530`, `#533`) | [`v3_pack_test.go`](../../internal/pack/v3_pack_test.go), [`v3_test.go`](../../internal/format/v3_test.go), [`rust_stub_parity_test.go`](../../tests/e2e/rust_stub_parity_test.go) |
| `REQ-0010-09` | Format v3 `trim` block-pool compaction & `SOURCE_DATE_EPOCH` | [`FormatV3.lean`](../../formal/lean/Microfat/FormatV3.lean) (`compactBlockPool`), [`v3_pack.go`](../../internal/pack/v3_pack.go) | `task verify-lean`, `task verify-z3`, [`v3_pack_test.go`](../../internal/pack/v3_pack_test.go) |
| `REQ-0010-10` | Format v2 + v3 coexistence & finalized opt-in default | [`ADR-0014`](../adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md), [`v050-paired-results.md`](../benchmarks/v050-paired-results.md), [`main.go`](../../cmd/microfat/main.go) | [`abi_cli_test.go`](../../cmd/microfat/abi_cli_test.go), `#530`, `#537` |
| `LAW-FORMAT-V3-01` | Gobra Format v3 trailer/dict/block bounds & codec check | [`internal/format/v3_bounds.go`](../../internal/format/v3_bounds.go) | `task verify-format-v3-bounds` |
| `LAW-FORMAT-V3-02` | Gobra Format v3 extent step & coverage bounds | [`internal/format/v3_bounds.go`](../../internal/format/v3_bounds.go) | `task verify-format-v3-bounds` |
| `LAW-SMT-05` | Z3 `QF_BV` Format v3 bounds & trim reindex proof | [`formal/smt/format_v3_bounds.smt2`](../../formal/smt/format_v3_bounds.smt2) | `task verify-z3` |
| `LAW-LEAN-07` | Lean 4 Format v3 serialization, compaction & filter proof | [`formal/lean/Microfat/FormatV3.lean`](../../formal/lean/Microfat/FormatV3.lean) | `task verify-lean` |
| `LAW-KANI-05` | Kani Rust Format v3 bounds & bounded index parser | [`rust/crates/microfat-stub-core/src/format_v3.rs`](../../rust/crates/microfat-stub-core/src/format_v3.rs) | `task verify-kani` |
| `LAW-VERUS-08` | Verus inductive v3 extent partition & compaction reindex | [`rust/crates/microfat-stub-core/src/protocols.rs`](../../rust/crates/microfat-stub-core/src/protocols.rs) | `task verify-verus` |
| `LAW-VERUS-09` | Cgroup-bounded v3 decode worker admission (`1..=4`) | [`rust/crates/microfat-stub-core/src/cgroup.rs`](../../rust/crates/microfat-stub-core/src/cgroup.rs) | `task verify-verus`, `task verify-kani` |

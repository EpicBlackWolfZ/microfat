# Microfat Architecture & Format Specification

[**← Main Index**](../README.md#documentation-guide) | [**CLI Reference →**](cli-reference.md)

---

This document provides a technical specification of the **Microfat** binary format, fixed 56-byte trailer structure, Format v2 compact binary index table, shared dictionary mechanics, in-memory execution pipeline, and ARM64/AMD64 hardware detection engine.

---

## 1. Binary Layout Specification

A Microfat fat executable is a composite single-file binary starting with the executable ELF launcher stub at offset `0` and terminating with a fixed 56-byte EOF trailer (`MagicString = "\x00\xFA\x7FMICRO"`). Format v2 (default) stores contiguous compressed variants; opt-in Format v3 (`--format-version 3`) stores a content-addressed block pool with shared variant extents:

```mermaid
flowchart TB
    subgraph F2["Format v2 Container (Default, IndexMagicV2 = 0x00 FA M2)"]
        direction TB
        F2_S["1. Launcher Stub ELF (x86_64 or aarch64)"] --> F2_D["2. Optional Zstd Dict (112 KiB)"]
        F2_D --> F2_P["3. Contiguous Compressed Variants (v1, v2, v3, ...)"]
        F2_P --> F2_I["4. Compact Binary v2 Index Table"]
        F2_I --> F2_T["5. Fixed 56-Byte EOF Trailer (IndexOffset, IndexSize, IndexSHA256, 0x00 FA 7F MICRO)"]
    end
    subgraph F3["Format v3 Container (Opt-In, IndexMagicV3 = 0x00 FA M3)"]
        direction TB
        F3_S["1. Launcher Stub ELF (x86_64 or aarch64)"] --> F3_D["2. Optional Stratified Block Dict (up to 1 MiB)"]
        F3_D --> F3_P["3. Content-Addressed Block Pool 0..N-1 (per-block none/zstd/lz4 + optional ISA filter)"]
        F3_P --> F3_I["4. Canonical Binary v3 Index (Variant Extents + OrigSHA256)"]
        F3_I --> F3_T["5. Fixed 56-Byte EOF Trailer (IndexOffset, IndexSize, IndexSHA256, 0x00 FA 7F MICRO)"]
    end
```

---

## 2. Fixed 56-Byte Trailer & Payload Integrity

The last 56 bytes of every Microfat fat binary contain fixed-width binary fields in Little Endian encoding:

| Field Name | Type | Size | Description |
| :--- | :--- | :--- | :--- |
| `IndexOffset` | `uint64` (LE) | 8 bytes | Absolute byte offset from start of file where the Metadata Index begins. |
| `IndexSize` | `uint64` (LE) | 8 bytes | Byte length of the Metadata Index payload. |
| `IndexSHA256` | `[32]byte` | 32 bytes | SHA-256 checksum of the uncompressed Index bytes. |
| `Magic` | `[8]byte` | 8 bytes | Fixed magic constant: `\x00\xFA\x7FMICRO`. |

### Trailer Integrity Verification Sequence
1. The launcher seeks to `file_size - 56`.
2. Reads the 56-byte trailer and verifies `Magic == "\x00\xFA\x7FMICRO"`.
3. Validates boundary safety: verifies `IndexOffset + IndexSize == file_size - 56`.
4. Reads the Index bytes from `IndexOffset` for `IndexSize` bytes.
5. Computes `sha256(index_bytes)` and verifies it matches `IndexSHA256`. If mismatched, execution immediately aborts with `ErrIndexCorrupted`.

> [!NOTE]
> **Integrity vs Authenticity**: The 56-byte trailer and metadata index record SHA-256 digests to guarantee payload integrity against storage corruption, network bit-flips, and partial binary modification. They do not provide digital signatures or publisher authenticity against an adversary who rewrites the entire executable. For end-to-end supply-chain provenance, sign the resulting fat binary with Sigstore Cosign or GPG.

See the [threat model and enforcement map](../SECURITY.md#8-threat-model-and-enforcement-map)
for trusted actors, parser/resource bounds and the regression tests behind each runtime boundary.

---

## 3. Format v2: Reflection-Free Compact Binary Index Table

**Format v2** (`IndexMagicV2 = "\x00\xFAM2"`) is the default metadata index format in Microfat (exclusive in `v0.4.x`; default alongside opt-in Format v3 in `v0.5.0`). It uses a compact reflection-free binary table rather than the removed legacy Format v1 JSON schema. Measure index parsing separately from process cold-start latency; parser microbenchmarks do not establish end-to-end launch cost.

### Binary Header Layout

| Offset | Field Name | Type | Encoding | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0..3` | `IndexMagic` | `[4]byte` | ASCII | Fixed magic signature `\x00\xFAM2`. |
| `4..5` | `FormatVersion` | `uint16` | Little Endian | Version number (`2`). |
| `6..13` | `CreatedUnix` | `int64` | Little Endian, two's complement | Signed Unix creation epoch in seconds. |
| `14..21` | `DictOffset` | `uint64` | Little Endian | Byte offset of shared dictionary (`0` if unused). |
| `22..29` | `DictSize` | `uint64` | Little Endian | Byte length of shared dictionary (`0` if unused). |
| `30..33` | `DictID` | `uint32` | Little Endian | Zstandard dictionary ID. |
| `34` | `DictSHALen` | `uint8` | Byte length | Length $N_{\text{sha}}$ of dictionary SHA-256 string. |
| `35..` | `DictSHA` | `[N]byte` | UTF-8 | Hex-encoded dictionary SHA-256 hash. |
| `+0` | `TargetOSLen` | `uint8` | Byte length | Length $N_{\text{os}}$ of target OS string (e.g. `"linux"`). |
| `+1..` | `TargetOS` | `[N]byte` | UTF-8 | Target operating system. |
| `+0` | `TargetArchLen`| `uint8` | Byte length | Length $N_{\text{arch}}$ of target architecture (e.g. `"amd64"`). |
| `+1..` | `TargetArch` | `[N]byte` | UTF-8 | Target architecture string. |
| `+0..1`| `AppNameLen` | `uint16` | Little Endian | Length $N_{\text{app}}$ of application name. |
| `+2..` | `AppName` | `[N]byte` | UTF-8 | Application name string. |
| `+0..1`| `VariantCount` | `uint16` | Little Endian | Number of embedded variant records ($K$). |

`CreatedUnix` preserves the full signed 64-bit range; its wire layout is unchanged. New Pack operations use an explicit `pack.Options.CreatedUnix` when supplied,
otherwise wall-clock seconds. The CLI resolves `SOURCE_DATE_EPOCH` into that option before
building/snapshotting. The epoch is informational caller-supplied metadata, not an authenticity
signal or measured build time. See [reproducible packaging](cli-reference.md#reproducible-creation-epoch)
for input validation and the limits of byte reproducibility.

### Per-Variant Record Layout ($K$ records)

| Field Name | Type | Encoding | Description |
| :--- | :--- | :--- | :--- |
| `LevelLen` | `uint8` | Byte length | Length $N_{\text{lvl}}$ of microarchitecture level string. |
| `Level` | `[N]byte` | UTF-8 | Microarchitecture level (e.g. `"v1"`, `"v3"`, `"v8.2"`). |
| `Offset` | `uint64` | Little Endian | Byte offset from file start where compressed payload begins. |
| `CompressedSize` | `uint64` | Little Endian | Compressed payload size in bytes. |
| `UncompressedSize`| `uint64` | Little Endian | Raw uncompressed ELF size in bytes. |
| `SHALen` | `uint8` | Byte length | Length $N_{\text{hash}}$ of uncompressed payload SHA-256 string. |
| `SHA256` | `[N]byte` | UTF-8 | Hex-encoded payload SHA-256 hash. |
| `CompLen` | `uint8` | Byte length | Length $N_{\text{comp}}$ of compression codec string. |
| `Compression` | `[N]byte` | UTF-8 | Codec identifier (e.g. `"zstd"`, `"lz4"`, `"none"`). |

Payload and dictionary SHA-256 fields accept lowercase, uppercase, or mixed-case hexadecimal.
Readers normalize these digests to lowercase after verifying the original index bytes against the trailer hash.
Verification and cache filenames use the normalized digest, so casing does not change integrity results or cache identity.

---

## 4. Shared Inter-Variant Dictionary Mechanics (`--dict`)

When packaging multi-variant matrices (e.g. `v1`, `v2`, `v3`, `v4`), embedded binaries can share runtime routines and symbol tables; the fraction depends on the program and toolchain.

1. **Dictionary Generation**: `microfat pack --dict` trains a custom 112 KB Zstandard dictionary across all variant ELF payloads.
2. **Payload Compression**: Variants are compressed using the trained dictionary, which may reduce size when the variants share suitable byte sequences. Measure the dictionary benefit and extraction cost.
3. **Payload Decompression**: At launch time, the launcher reads the dictionary once from `DictOffset` into memory and initializes bounded decompression streams.

---

## 5. Legacy Format v1 Removal

Legacy Format v1 JSON manifests were deprecated in `v0.2.3` and permanently removed in `v0.4.0`. Packaging requests specifying `--format-version 1` and runtime/CLI attempts to inspect, verify, transform, or launch legacy Format v1 binaries fail closed with `ErrUnsupportedVersion`. Re-package legacy artifacts into Format v2 or Format v3 using `microfat pack`.

### Format v3 Coexistence

Format v3 (`IndexMagicV3 = "\x00\xFAM3"`, [SPEC-0010](specs/SPEC-0010-format-v3-container.md)) shares the unified 56-byte trailer (`MagicString = "\x00\xFA\x7FMICRO"`) with Format v2 (`IndexMagicV2 = "\x00\xFAM2"`).

---

## 6. In-Memory Execution Pipeline & Kernel Memory Sealing (`memfd_create`)

Explicit `MICROFAT_EXEC_MODE=memfd`, a cold auto lookup, or fallback from a verified warm cache
that cannot execute uses this pipeline. It preserves process identity and signal behavior:

```mermaid
sequenceDiagram
    participant OS as "Linux Kernel"
    participant Stub as "Rust Launcher Stub (PID 100)"
    participant RAM as "Anonymous RAM (memfd)"
    participant App as "Selected Variant (PID 100)"

    OS->>Stub: execve("./myapp")
    Stub->>Stub: Read 56B trailer & verify index SHA-256
    Stub->>Stub: Detect Host CPUID / AT_HWCAP & cgroup limits
    OS-->>Stub: memfd_create("microfat_payload", MFD_EXEC | MFD_CLOEXEC | MFD_ALLOW_SEALING) -> fd=3
    Stub->>RAM: Stream, decode & verify selected payload SHA-256 into fd=3
    Stub->>OS: fcntl(fd=3, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)
    OS-->>Stub: 0 (sealed read-only and immutable)
    Stub->>OS: execve("/proc/self/fd/3", argv, envp)
    Note over OS,App: Kernel replaces process image in-place (same PID 100)
    OS->>App: Native execution of selected machine code
```

### Memory Sealing Lifecycle & Threat Model

Microfat enforces kernel-level memory descriptor sealing to protect decompressed ELF executables in RAM:

1. **Seal-Permissive Creation**: The anonymous file descriptor is created with `MFD_EXEC | MFD_CLOEXEC | MFD_ALLOW_SEALING`. Only `EINVAL` permits a retry without `MFD_EXEC` for older kernels; policy denial is not bypassed.
2. **Payload Extraction & Digest Verification**: The target variant is streamed and decompressed directly into anonymous RAM while verifying the SHA-256 digest.
3. **Mandatory Kernel Sealing**: Before execution, `fcntl(fd, F_ADD_SEALS, ...)` applies four mandatory seals:
   - `F_SEAL_WRITE`: Prevents writes and writable shared mappings to the backing file; it does not provide general process-memory isolation.
   - `F_SEAL_SHRINK` & `F_SEAL_GROW`: Prevents truncating or expanding the memory file bounds.
   - `F_SEAL_SEAL`: Permanently freezes the seal bitmask, preventing any subsequent seal additions or alterations.
4. **Direct Descriptor Execution**: The process image is replaced in-place via `/proc/self/fd/<fd>`.
5. **Sealing Failure Guarantees**: Microfat strictly treats unsealed memory as unsafe. If sealing fails (e.g., `ENOSYS`, `EINVAL`, or `EPERM` due to seccomp filters or kernel restrictions):
   - Under auto-dispatch (`MICROFAT_EXEC_MODE=auto`) after a cache miss, the launcher closes the unsealed descriptor and can materialize a verified cache entry. If memfd was attempted after a warm-cache execution failure, it reports both failures without retrying cache.
   - Under explicit memfd mode (`MICROFAT_EXEC_MODE=memfd`), execution halts immediately with `ErrMemfdSealingFailed` without attempting fallback.

---

## 7. Cache-First Auto Dispatch & Descriptor-Bound Execution

Unset `MICROFAT_EXEC_MODE` and explicit `auto` use the same policy in full and minimal launchers:

```mermaid
flowchart TD
    Entry["Stub Entry"] --> Priv{"Privilege Gate<br/>uid==euid, gid==egid<br/>AT_SECURE==0, no caps"}
    Priv -- "Fail" --> FailPriv["Fail Closed"]
    Priv -- "Pass" --> Mode{"MICROFAT_EXEC_MODE"}

    Mode -- "memfd" --> MemfdCreate["memfd_create MFD_EXEC | MFD_CLOEXEC | MFD_ALLOW_SEALING<br/>(retry without MFD_EXEC on EINVAL only)"]
    Mode -- "cache" --> CacheMat["Atomic .exec-*.tmp Materialize, Verify & Install"]
    CacheMat --> CacheExec["Open O_RDONLY | O_NOFOLLOW | O_NONBLOCK -> execve /proc/self/fd/fd"]

    Mode -- "auto (default)" --> DirCheck["Read-Only Dir Lookup<br/>O_DIRECTORY | O_NOFOLLOW, ST_NOEXEC clear"]
    DirCheck -- "Dir absent or noexec" --> MemfdCreate
    DirCheck -- "Dir valid" --> OpenEntry["Open Entry O_RDONLY | O_NOFOLLOW | O_NONBLOCK<br/>+ CacheEntryCheck (size, uid, mode, SHA-256)"]
    OpenEntry -- "Unsafe (symlink/FIFO/foreign uid/unsafe mode/uninspectable)" --> FailUnsafe["Reject Dispatch (No Repair)"]
    OpenEntry -- "Valid Warm Hit" --> WarmExec["execve /proc/self/fd/fd"]
    WarmExec -- "Exec fails" --> MemfdRetry["Single Sealed memfd Retry<br/>(no cache rewrite)"]
    MemfdRetry -- "Fail" --> FailBoth["Report Cache then memfd Errors"]
    OpenEntry -- "Absent or Corrupt Safe Entry" --> MemfdCreate

    MemfdCreate --> DecodeVerify["Decode & Verify Payload / Block SHA-256"]
    DecodeVerify -- "Corruption / Budget Error" --> FailExtract["Terminal Error (Cache Untouched)"]
    DecodeVerify -- "OK" --> Seal["fcntl F_ADD_SEALS<br/>F_SEAL_WRITE | SHRINK | GROW | SEAL"]
    Seal -- "OK" --> MemfdExec["execve /proc/self/fd/fd"]
    Seal -- "Cold auto memfd denied" --> CacheMat
    MemfdExec -- "Cold auto exec denied" --> CacheMat
```

| Existing cache result | Next action | Filesystem effects |
| :--- | :--- | :--- |
| Valid selected entry | Execute its verified descriptor without source extraction | Read-only lookup and verification |
| Directory absent/unavailable, entry absent, or safe regular entry cannot open | Extract, verify, seal and execute memfd | Lookup leaves paths untouched |
| Corrupt safe regular entry | Extract, verify, seal and execute memfd | Corrupt entry remains untouched |
| Symlink, special file, foreign owner or unsafe entry mode | Reject dispatch | No repair, deletion or fallback |
| Safe regular entry missing owner execute permission | Cache miss; try sealed memfd | Leave entry untouched; explicit prewarm/cache rematerializes it |
| Entry metadata cannot be inspected after a non-ENOENT open failure | Reject dispatch | No repair, deletion or fallback |
| Verified entry cannot execute | Try sealed memfd once | No cache rewrite or retry |

On a miss, memfd creation, sealing or execution failure permits the existing verified disk
materialization path. That path can create the cache or replace a corrupt safe regular entry.
After a warm entry fails execution, a memfd failure returns both attempts in order (cache, then
memfd), without another cache attempt. Payload/dictionary corruption or decompression errors found
during extraction are terminal under all modes.
On an auto miss, extraction-memory-budget rejection is also terminal: it occurs before memfd
creation and leaves cache directories, permissions and existing entries untouched. A verified
warm cache hit does not extract the source payload and therefore bypasses this extraction check.

Explicit `memfd` skips cache discovery and requires creation, verification, sealing and execution
to succeed. Explicit `cache` skips memfd and materializes/repairs only safe regular cache entries.
`MICROFAT_VERIFY_CACHE` is ignored: it cannot disable any cache validation.

Launchers preserve caller `MICROFAT_EXEC_MODE` untouched (or unset) across `execve`, strip any
inherited `MICROFAT_DISPATCH_MODE` on entry, and export output-only `MICROFAT_DISPATCH_MODE`
(`memfd` or `cache`) to record the realized mechanism without turning a parent's dispatch outcome
into a forced policy override for child processes.

### Cache validation and materialization

1. **Read-only discovery**: Auto first opens existing cache directories, using
   `$MICROFAT_CACHE_DIR` when supplied, otherwise the XDG/home and temporary-directory candidates
   (`$XDG_CACHE_HOME/microfat`, `~/.cache/microfat`, `/tmp/.microfat-<uid>`). It does not create
   directories, repair permissions, extract payloads or remove entries during lookup.
2. **Private permission and mount boundary**: Existing directories must have the expected owner and no
   group/other write permission, and on Linux must reside on an executable filesystem (`fstatfs` `ST_NOEXEC`
   clear). Automatic cascade discovery skips `noexec` directories without mutating permissions; explicit
   `$MICROFAT_CACHE_DIR` / `--cache-dir` paths on a `noexec` mount fail fast with `ErrCacheDirNoExec`.
   Materialized directories and variant binaries use `0o700`. Entries must be regular files owned by the
   effective UID, without group/other write or special permission bits.
3. **Descriptor-bound verification**: Opens use
   `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK` relative to the validated directory descriptor.
   `O_NOFOLLOW` rejects a symlink in the final entry component; `O_NONBLOCK` prevents FIFO waits.
   Every hit checks the exact descriptor's size, owner, mode and SHA-256 against the selected index
   entry. No environment setting weakens those checks. If an open fails before a descriptor exists,
   no-follow metadata inspection can only add a refusal reason; uninspectable entry metadata fails
   closed. Pathname metadata never authorizes execution.
4. **Descriptor-bound execution**: `/proc/self/fd/<fd>` executes the verified inode. Pathname
   replacement cannot redirect that descriptor to another inode, but trusted same-UID writers can
   still modify its contents. Cache execution does not provide memfd's immutable backing storage.
5. **Atomic materialization when requested**: Explicit cache mode, prewarming or a cold memfd
   fallback extracts to a private `.exec-*.tmp` file, verifies and synchronizes it, then atomically
   installs it. The published file is opened read-only with the canonical flags above and fully
   checked once. Cold cache execution takes ownership of that verified descriptor and executes it
   directly, without reopening the pathname or repeating the post-publication hash. Path-only
   materialization callers, including prewarming, close it before returning. Extraction hashing
   and every warm-hit check remain mandatory. Validation or execution errors close every owned
   descriptor. Unsafe entries are rejected rather than repaired.

A warm hit avoids source payload/dictionary decompression and uses the cached executable's digest
as integrity evidence against the validated index. It does not verify unused compressed bytes;
authenticate the complete distribution externally before execution. Cache hashing, launcher work
and normal ELF startup still apply. A successful cold memfd launch leaves no persistent cache,
so use prewarming or explicit cache mode to populate one.

The [startup measurements](research/cache-first-startup.md) compare full-process cold and warm launches
across formats, stub profiles, codecs and execution modes with identical tuning.
The [verified-descriptor confirmation protocol](research/verified-cache-handoff-confirmation.md) freezes
the separate native cold-materialization experiment and unchanged warm-cache/memfd controls.

Read-only roots can use a valid executable warm entry or sealed memfd without cache writes.
If neither executes, cold disk fallback requires writable cache storage. See the
[runbook](troubleshooting.md#3-read-only-container-root-filesystems-readonlyrootfilesystem-true),
[security boundary](../SECURITY.md#7-launcher-and-cache-deployment-boundary),
[Rust parity regressions](../tests/e2e/rust_stub_parity_test.go) and
[full/minimal regressions](../tests/e2e/cache_first_test.go).

---

## 8. ARM64 (aarch64) Microarchitecture Matrix

Selection checks exact feature requirements before applying policy/ranking; ARM
v8/v9 branches do not form a numeric compatibility ladder. The
[requirements-exact evaluation](research/requirements-exact-selection-results.md) retains
the simpler selector after the test-only mask candidate missed its fixed gates.
AMD64 architecture aliases `amd64`, `x86_64` and `x86-64` share compatibility and
safe AVX-512 policy behavior; forced levels retain their explicit precedence.

```mermaid
flowchart LR
    subgraph AMD64["AMD64 Linear Chain (CPUID / XGETBV)"]
        direction LR
        X1["v1 (x86-64 baseline)"] --> X2["v2 (LAHF/SAHF, CX16, POPCNT, SSE3..4.2)"]
        X2 --> X3["v3 (AVX, AVX2, BMI1/2, FMA, OSXSAVE, F16C, LZCNT, MOVBE)"]
        X3 --> X4["v4 (AVX-512F/BW/CD/DQ/VL)"]
        X4 -. "safe_avx512 / no_downclock cap<br/>(Skylake-X / Cascade Lake)" .-> X3
    end

    subgraph ARM64["ARM64 Non-Linear ISA DAG (AT_HWCAP / auxv)"]
        direction LR
        A80["v8.0"] --> A81["v8.1"] --> A82["v8.2"] --> A83["v8.3"] --> A84["v8.4"] --> A85["v8.5"]
        A85 --> A86["v8.6 (i8mm, bf16)"]
        A86 --> A87["v8.7 (wfxt)"]
        A87 --> A88["v8.8 (mops, nmi, hbc)<br/>native auto-select unavailable: nmi"]
        A88 --> A89["v8.9 (gcs, the)<br/>native auto-select unavailable: nmi, the"]
        A85 --> A90["v9.0 (sve)"]
        A90 --> A91["v9.1 (Prereqs: v9.0 + v8.6)"]
        A86 --> A91
        A91 --> A92["v9.2 (sve2)"] --> A93["v9.3 (sme)"] --> A94["v9.4"] --> A95["v9.5 (sme2)"]
    end

    subgraph POL["Policy Precedence (SPEC-0002 REQ-0002-04)"]
        direction LR
        P1["1. MICROFAT_FORCE_LEVEL"] --> P2["2. min(MICROFAT_MAX_LEVEL, AVX-512 cap)"]
        P2 --> P3["3. Exclude MICROFAT_DISABLE_VARIANTS"]
        P3 --> P4["4. Highest compatible remaining variant"]
    end
```

Microfat provides an ARM64 compatibility model based on the Arm Architecture Reference Manual (ARM DDI 0487) ISA specifications and aligned with the Go compiler `GOARM64` level hierarchy (`v8.0` through `v9.5`):

| Level | Compiler Flag | Key Instruction Set Extensions | Target Cloud Silicon & Hardware |
| :--- | :--- | :--- | :--- |
| `v8.0` | `GOARM64=v8.0` | Baseline FP, ASIMD (NEON), 64-bit general registers | Cortex-A53/A72, AWS Graviton 1, Raspberry Pi 3/4 |
| `v8.1` | `GOARM64=v8.1` | `v8.0` + LSE Atomics (`atomics`), CRC32 (`crc32`) | Early server and mobile silicon |
| `v8.2` | `GOARM64=v8.2` | `v8.1` + Half-precision FP (`fphp`, `asimdhp`) | AWS Graviton 2/3, Apple Silicon M1/M2, Ampere Altra |
| `v8.3` | `GOARM64=v8.3` | `v8.2` + JS float conversion (`jscvt`), `fcma`, `lrcpc` | Apple M1/M2+, Cortex-A76+ |
| `v8.4` | `GOARM64=v8.4` | `v8.3` + Dot Product (`asimddp`), `dcpop` | Apple M1 Max/Pro, Neoverse N2 |
| `v8.5` | `GOARM64=v8.5` | `v8.4` + Data Independent Timing (`dit`), `flagm` | Apple M2/M3, modern server cores |
| `v8.6` | `GOARM64=v8.6` | `v8.5` + Matrix Multiplication (`i8mm`), BFloat16 (`bf16`) | Apple M3/M4 |
| `v8.7` | `GOARM64=v8.7` | `v8.6` + Enhanced WFIT/WFIS acceleration (`wfxt`) | Modern enterprise ARM silicon |
| `v8.8` | `GOARM64=v8.8` | `v8.7` + Memory Operations (`mops`), `nmi`, `hbc` | Native automatic selection unavailable: `nmi` is unobservable |
| `v8.9` | `GOARM64=v8.9` | `v8.8` + Guarded Control Stack (`gcs`), `the` | Native automatic selection unavailable: `nmi` and `the` are unobservable |
| `v9.0` | `GOARM64=v9.0` | Scalable Vector Extension (`sve`), SVE BitPerm | AWS Graviton 4, Neoverse V2 |
| `v9.1` | `GOARM64=v9.1` | `v9.0` + SVE2 baseline extensions | Enterprise HPC nodes |
| `v9.2` | `GOARM64=v9.2` | `v9.0` + SVE2 + `i8mm` + `bf16` | AI & HPC cloud instances |
| `v9.3`–`v9.5` | `GOARM64=v9.3..9.5` | Scalable Matrix Extension (`sme`, `sme2`) | Next-generation server processors |

### Architectural Layering: Compiler Semantics vs Runtime Probing vs ISA

Microfat strictly distinguishes between three complementary layers:
1. **Go Toolchain Target Levels (`GOARM64`)**: The Go toolchain (`src/internal/buildcfg/cfg.go`) defines accepted compilation targets (`GOARM64=v8.0`..`v9.5`). The compiler emits instruction subsets gated by compile-time flags (e.g., mandatory LSE atomics starting at `v8.1`).
2. **Microfat ARM ISA Compatibility Model**: Microfat defines a granular, forward-compatible hardware capability contract derived from Arm Architecture Reference Manual Armv8-A / Armv9-A specifications for each milestone (including `v8.8` MOPS/NMI/HBC and `v8.9` GCS/THE).
3. **Runtime CPU Probing (`auxv` / `AT_HWCAP`)**: The launcher stub never assumes compilation targets. It probes the host kernel via Linux Auxiliary Vectors (`AT_HWCAP`, `AT_HWCAP2`) or Darwin `sysctl` to dynamically match the highest satisfied tier, safely degrading execution if any prerequisite is missing.

Accepting a compiler target or packing a variant does not establish that native detection can select
it. Linux exposes `mops` and `hbc` through `AT_HWCAP2` bits 43 and 44, and `gcs` through
`AT_HWCAP` bit 32. The collector reports those observed features, but the published Linux userspace
interfaces do not provide a safe probe for this model's `nmi` or `the` requirements. They remain
false. Consequently native automatic selection cannot satisfy `v8.8` or `v8.9`; diagnostics report
the missing requirements and the launcher selects another compatible variant, or fails if none
exists. Include a compatible fallback when packing these levels. The separate `v9.x` prerequisite
branch is unchanged, and forcing a level still requires compatibility.

The mappings follow the [Linux HWCAP definitions](https://github.com/torvalds/linux/blob/v6.19/arch/arm64/include/uapi/asm/hwcap.h),
[ELF HWCAP ABI](https://docs.kernel.org/arch/arm64/elf_hwcaps.html), and
[userspace feature-register ABI](https://docs.kernel.org/arch/arm64/cpu-feature-registers.html).
Injected collector fixtures verify feature mappings and conservative selection; native ARM64 CI
checks the running kernel's actual auxv against CLI diagnostics. A native pass with those bits
absent does not qualify execution on hardware that provides MOPS, HBC or GCS. Emulator evidence
is separate from native hardware evidence.

### Dual-Tier CPU Feature Probing Architecture

1. **AMD64 Microarchitecture (Exclusive CPUID Authority)**:
   - Queries hardware instruction flags directly via unprivileged native CPUID instructions: in Go `internal/microarch` (`golang.org/x/sys/cpu` and native assembly CPUID leaf probing in `cpuid_amd64.s` for `MOVBE`, `F16C`, and `LZCNT`/`ABM`), and at runtime in the Rust launcher stub (`rust/crates/microfat-stub-runtime/src/cpuid.rs` via `CPUID`/`XGETBV`).
   - CPUID acts as the **sole authoritative source of truth**, eliminating false-positive feature flag promotions and runtime `SIGILL` hazards across virtualized or asymmetric multi-core systems. `/proc/cpuinfo` is restricted strictly to non-authoritative model metadata (e.g., detecting Intel Xeon AVX-512 frequency downclocking risks).

2. **ARM64 Microarchitecture (Auxiliary Vectors & Fallback)**:
   - **Primary Layer**: Directly inspects Linux Auxiliary Vectors (`AT_HWCAP` & `AT_HWCAP2` via `golang.org/x/sys/cpu` in Go `internal/microarch`, and `libc::getauxval` with `/proc/self/auxv` fallback in `rust/crates/microfat-stub-runtime/src/cpuid.rs`) or Darwin `sysctl`.
   - **Supplemental Linux Layer**: Reads `/proc/self/auxv` for BF16, WFxT, SME, SME2, MOPS, HBC and GCS. Unavailable or missing entries leave these supplemental flags false. The baseline `golang.org/x/sys/cpu` collector has its own register or `/proc/cpuinfo` fallback; microfat adds no such fallback for supplemental flags and never promotes from a CPU model or target level.

---

## 9. Launcher Stub Operational Profiles

| Profile | Build Directive | Stub Binary Size | Supported Capabilities | Recommended Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **Minimal Stub (Default)** | `task build` (`rust/crates/microfat-stub-minimal`) | `~215–223 KiB` (`228,000 B` `amd64`; `220,368 B` `arm64`) | Fast binary table decoding (Format v2 + v3), cache-first auto/sealed memfd dispatch, cgroup auto-tuning. Meta-commands rejected fail-closed. | Default profile (`--stub-profile=minimal`): production containers, microVMs, CLIs, general cloud services. |
| **Standard Full Stub** | `task build` (`rust/crates/microfat-stub-full`) | `~284–300 KiB` (`307,520 B` `amd64`; `290,472 B` `arm64`) | Same verified runtime dispatch plus full interactive meta-commands (`--microfat:info`, `--microfat:prewarm`, `--microfat:trim`, `--microfat:optimize`, `--microfat:specialize`). | Opt-in (`--stub-profile=full`) standalone troubleshooting and on-host inspection/specialization. |

---

[**← Main Index**](../README.md#documentation-guide) | [**CLI Reference →**](cli-reference.md)

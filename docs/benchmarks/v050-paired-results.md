# Native v0.5.0 Paired Qualification & ADR-0014 Decision Results

The native `v050-paired` and `compatibility` qualification suites evaluate `v0.5.0`
(`Format v2` and `Format v3`, `#![no_std]` static-musl Rust `minimal` and `full` stubs,
`{none, lz4, zstd, zstd+dict}`) against the published `v0.4.1` Go-stub controls on native
Linux `amd64` (`ubuntu-24.04`) and `arm64` (`ubuntu-24.04-arm`) runners
([#537](https://github.com/nodewright/microfat/issues/537)). Every candidate and control
bundles identical host-built `./cmd/microfat` (`detect --json`) variant ELFs inside delegated
cgroup v2 controls (`scripts/benchmark-controls.sh`), plus `128`, `256`, `512` MiB, and
unlimited memory envelopes (`10` startup blocks, `5` Pack blocks per arm).

## Campaigns

1. **Initial Stage 1 baseline (identified `arm64` SHA-256 bottleneck):**
   - Dispatched on `origin/main` at `cd4e548e01b24e840672a177713f7068284520f3` after
     merging [#642](https://github.com/nodewright/microfat/pull/642).
   - `compatibility` run
     [`47305015411`, attempt 1](https://github.com/nodewright/microfat/actions/runs/47305015411/attempts/1)
     passed `16/16` scenarios on both `ubuntu-24.04` (job `144945700573`) and
     `ubuntu-24.04-arm` (job `144945701015`), while `v050-paired` run
     [`47305009854`, attempt 1](https://github.com/nodewright/microfat/actions/runs/47305009854/attempts/1)
     (jobs `144945690508` amd64, `144945691199` arm64) surfaced a `+37.6 ms` (`+235%`)
     warm-cache latency regression on `arm64` (`53.62 ms` across `v0.5.0` vs `16.05 ms` in
     `v0.4.1`) caused by `FastSha256` falling back to scalar software SHA-256 on `aarch64`.
2. **ARMv8 SHA2 hardware dispatch fix ([#643](https://github.com/nodewright/microfat/pull/643)):**
   - Added runtime-dispatched little-endian `aarch64` ARMv8 SHA2 intrinsics gated on
     `HWCAP_ASIMD | HWCAP_SHA2` (`AT_HWCAP` / `/proc/self/auxv`) in
     [PR #643](https://github.com/nodewright/microfat/pull/643). Pre-merge branch verification
     [`47307916228`, attempt 1](https://github.com/nodewright/microfat/actions/runs/47307916228/attempts/1)
     recovered `arm64` `warm_auto` latency from `53.6–54.0 ms` to `15.85–16.23 ms` (below
     `v0.4.1`'s `16.77 ms`).
3. **Canonical `main` measurement dispatch (archived evidence):**
   - Dispatched on `origin/main` at `c8e0b1f73eea7028672e956dd0fabef18998273d` against
     `v0.4.1` (`118fd760d22db272b9e35883928906a2f1705a56`) with `go1.27.4`:
   - `v050-paired` run
     [`47335809560`, attempt 1](https://github.com/nodewright/microfat/actions/runs/47335809560/attempts/1)
     (`amd64` job `145050756904`, `arm64` job `145050757313`). Both artifact digests match
     GitHub Actions SHA-256 metadata, and all `7/7` files in each `SHA256SUMS` pass offline
     verification.
   - `compatibility` run
     [`47335814974`, attempt 1](https://github.com/nodewright/microfat/actions/runs/47335814974/attempts/1)
     (`amd64` job `145050775989`, `arm64` job `145050775627`). All `16/16` scenarios on both
     architectures (`32/32` total) exited `0` with `complete: true`.

## Host Environments (`47335809560`)

| Field | `amd64` (`ubuntu-24.04`) | `arm64` (`ubuntu-24.04-arm`) |
| --- | --- | --- |
| Kernel | `Linux 7.0.0-1018-aws x86_64` | `Linux 7.0.0-1020-azure aarch64` |
| Host ISA -> Selected | `v4` -> `v3` (`v1,v2,v3` packed) | `v8.4` -> `v8.2` (`v8.0,v8.1,v8.2` packed) |
| Selected Native ELF | `13,914,272` bytes (`13.27 MiB`) | `12,779,680` bytes (`12.19 MiB`) |
| Stub Bytes (`v0.5.0` min / full) | `228,000` / `307,520` B | `220,368` / `290,472` B |
| Stub Bytes (`v0.4.1` min / full) | `2,900,128` / `3,920,032` B | `2,752,672` / `3,604,640` B |
| Delegated Cgroup v2 Active | `true` (`4 KiB` pages, CPUs `0`/`3`, `2 GiB`) | `true` (`4 KiB` pages, CPUs `0`/`3`, `2 GiB`) |

## Results on Native `amd64`

Selected native baseline: **13.27 MiB** (`13,914,272` bytes), `6.09 / 6.31 ms` (p50/p99),
`12.87 MiB` p50 RSS.

| Arm | MiB (Ratio) | Cold Memfd p50/p99 (ms) | Cold Cache p50/p99 (ms) | Warm Auto p50/p99 (ms) | Cold Memfd RSS (MiB) | Pack p50 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `native-selected` | 13.27 (1.00x) | 6.09 / 6.31 | 6.09 / 6.31 | 6.09 / 6.31 | 12.87 | - |
| `v0.5.0-f2-full-none` | 40.12 (3.02x) | 23.19 / 23.61 | 33.33 / 36.76 | 16.86 / 17.71 | 26.85 | 82.4 |
| `v0.5.0-f2-full-lz4` | 21.95 (1.65x) | 30.17 / 31.08 | 38.86 / 43.16 | 14.83 / 15.44 | 20.80 | 138.8 |
| `v0.5.0-f2-full-zstd` | 15.94 (1.20x) | 45.52 / 46.99 | 57.93 / 58.99 | 15.96 / 17.48 | 32.30 | 276.4 |
| `v0.5.0-f2-full-zstd-dict` | 15.98 (1.20x) | 45.53 / 47.05 | 58.41 / 61.11 | 15.73 / 17.15 | 32.58 | 303.1 |
| `v0.5.0-f2-minimal-none` | 40.04 (3.02x) | 23.13 / 23.93 | 32.90 / 35.00 | 16.60 / 17.34 | 26.70 | 84.5 |
| `v0.5.0-f2-minimal-lz4` | 21.87 (1.65x) | 30.06 / 30.72 | 38.99 / 44.11 | 15.02 / 15.72 | 20.72 | 144.3 |
| `v0.5.0-f2-minimal-zstd` | 15.86 (1.20x) | 45.03 / 46.33 | 56.85 / 61.00 | 16.27 / 17.57 | 32.21 | 281.0 |
| `v0.5.0-f2-minimal-zstd-dict` | 15.90 (1.20x) | 45.68 / 46.37 | 57.96 / 60.32 | 16.32 / 17.14 | 32.44 | 307.4 |
| `v0.5.0-f3-full-none` | 36.62 (2.76x) | 30.28 / 31.93 | 45.82 / 48.25 | 17.20 / 17.91 | 27.19 | 352.3 |
| `v0.5.0-f3-full-lz4` | 19.73 (1.49x) | 31.91 / 32.79 | 46.25 / 48.86 | 16.61 / 17.46 | 20.77 | 392.0 |
| `v0.5.0-f3-full-zstd` | 14.72 (1.11x) | 35.50 / 36.64 | 50.74 / 54.33 | 17.17 / 18.11 | 19.09 | 466.4 |
| `v0.5.0-f3-full-zstd-dict` | 14.65 (1.10x) | 36.37 / 37.17 | 51.09 / 54.31 | 17.34 / 18.20 | 19.20 | 771.2 |
| `v0.5.0-f3-minimal-none` | 36.54 (2.75x) | 29.82 / 30.04 | 45.87 / 49.01 | 16.91 / 17.95 | 27.13 | 351.6 |
| `v0.5.0-f3-minimal-lz4` | 19.65 (1.48x) | 31.15 / 32.23 | 45.49 / 50.03 | 16.87 / 17.72 | 20.83 | 393.1 |
| `v0.5.0-f3-minimal-zstd` | 14.65 (1.10x) | 34.87 / 35.45 | 49.68 / 55.36 | 16.87 / 18.21 | 18.94 | 463.4 |
| `v0.5.0-f3-minimal-zstd-dict` | 14.57 (1.10x) | 35.85 / 36.70 | 50.16 / 54.47 | 16.68 / 17.67 | 19.06 | 767.0 |
| `v0.4.1-f2-full-none` | 43.56 (3.28x) | 20.10 / 20.53 | 33.75 / 35.23 | 15.57 / 15.86 | 12.55 | 84.4 |
| `v0.4.1-f2-full-lz4` | 25.39 (1.91x) | 30.49 / 31.32 | 40.20 / 44.18 | 15.12 / 15.53 | 12.49 | 142.5 |
| `v0.4.1-f2-full-zstd` | 19.39 (1.46x) | 26.21 / 26.77 | 38.56 / 41.40 | 15.51 / 15.68 | 20.28 | 282.3 |
| `v0.4.1-f2-full-zstd-dict` | 19.42 (1.46x) | 28.20 / 29.30 | 39.87 / 42.87 | 15.44 / 15.76 | 21.16 | 303.1 |
| `v0.4.1-f2-minimal-none` | 42.59 (3.21x) | 20.14 / 21.06 | 31.60 / 34.51 | 15.26 / 15.59 | 12.49 | 79.4 |
| `v0.4.1-f2-minimal-lz4` | 24.42 (1.84x) | 30.69 / 31.07 | 40.70 / 45.44 | 15.10 / 15.23 | 12.55 | 139.1 |
| `v0.4.1-f2-minimal-zstd` | 18.41 (1.39x) | 25.92 / 26.44 | 37.31 / 41.79 | 15.29 / 15.74 | 19.32 | 279.4 |
| `v0.4.1-f2-minimal-zstd-dict` | 18.45 (1.39x) | 28.57 / 29.00 | 40.36 / 42.60 | 15.38 / 15.57 | 20.32 | 301.0 |

## Results on Native `arm64`

Selected native baseline: **12.19 MiB** (`12,779,680` bytes), `7.63 / 7.99 ms` (p50/p99),
`12.13 MiB` p50 RSS.

| Arm | MiB (Ratio) | Cold Memfd p50/p99 (ms) | Cold Cache p50/p99 (ms) | Warm Auto p50/p99 (ms) | Cold Memfd RSS (MiB) | Pack p50 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `native-selected` | 12.19 (1.00x) | 7.63 / 7.99 | 7.63 / 7.99 | 7.63 / 7.99 | 12.13 | - |
| `v0.5.0-f2-full-none` | 36.84 (3.02x) | 25.41 / 25.83 | 56.35 / 58.12 | 15.67 / 16.16 | 24.56 | 166.4 |
| `v0.5.0-f2-full-lz4` | 19.80 (1.62x) | 31.65 / 32.27 | 59.19 / 61.66 | 15.69 / 15.93 | 18.96 | 149.8 |
| `v0.5.0-f2-full-zstd` | 14.31 (1.17x) | 44.86 / 46.38 | 76.85 / 77.70 | 15.74 / 16.26 | 29.41 | 369.0 |
| `v0.5.0-f2-full-zstd-dict` | 14.34 (1.18x) | 45.91 / 46.82 | 75.27 / 77.51 | 15.62 / 15.86 | 29.68 | 427.1 |
| `v0.5.0-f2-minimal-none` | 36.77 (3.02x) | 25.60 / 26.18 | 56.39 / 57.51 | 15.68 / 15.99 | 24.55 | 171.5 |
| `v0.5.0-f2-minimal-lz4` | 19.73 (1.62x) | 31.19 / 31.80 | 60.63 / 61.70 | 15.75 / 16.00 | 18.82 | 149.0 |
| `v0.5.0-f2-minimal-zstd` | 14.24 (1.17x) | 45.12 / 46.40 | 75.85 / 78.22 | 15.71 / 15.86 | 29.34 | 368.0 |
| `v0.5.0-f2-minimal-zstd-dict` | 14.27 (1.17x) | 45.25 / 46.45 | 76.04 / 77.17 | 15.71 / 15.89 | 29.68 | 418.2 |
| `v0.5.0-f3-full-none` | 23.47 (1.93x) | 25.81 / 26.29 | 56.25 / 56.74 | 16.08 / 16.45 | 24.87 | 210.3 |
| `v0.5.0-f3-full-lz4` | 12.53 (1.03x) | 26.96 / 28.21 | 56.36 / 62.50 | 16.11 / 16.29 | 19.07 | 195.9 |
| `v0.5.0-f3-full-zstd` | 9.31 (0.76x) | 29.12 / 30.00 | 62.71 / 63.61 | 16.09 / 16.40 | 17.53 | 235.2 |
| `v0.5.0-f3-full-zstd-dict` | 9.29 (0.76x) | 30.10 / 30.54 | 62.09 / 62.91 | 15.99 / 16.54 | 17.44 | 452.6 |
| `v0.5.0-f3-minimal-none` | 23.41 (1.92x) | 25.80 / 26.47 | 56.25 / 58.04 | 15.96 / 16.72 | 24.97 | 221.4 |
| `v0.5.0-f3-minimal-lz4` | 12.47 (1.02x) | 27.04 / 28.43 | 59.77 / 63.58 | 16.10 / 16.25 | 18.94 | 198.0 |
| `v0.5.0-f3-minimal-zstd` | 9.25 (0.76x) | 29.43 / 29.85 | 62.23 / 64.05 | 16.03 / 16.21 | 17.39 | 244.5 |
| `v0.5.0-f3-minimal-zstd-dict` | 9.23 (0.76x) | 30.32 / 30.81 | 62.26 / 63.67 | 16.13 / 16.48 | 17.43 | 448.3 |
| `v0.4.1-f2-full-none` | 40.00 (3.28x) | 23.05 / 23.53 | 58.05 / 58.64 | 16.66 / 16.84 | 11.90 | 172.6 |
| `v0.4.1-f2-full-lz4` | 22.96 (1.88x) | 31.04 / 32.49 | 60.41 / 61.80 | 16.43 / 16.83 | 12.15 | 160.1 |
| `v0.4.1-f2-full-zstd` | 17.47 (1.43x) | 27.93 / 28.26 | 63.85 / 64.78 | 16.79 / 17.08 | 18.91 | 369.1 |
| `v0.4.1-f2-full-zstd-dict` | 17.50 (1.44x) | 29.51 / 31.11 | 63.76 / 65.29 | 16.48 / 17.02 | 19.57 | 437.2 |
| `v0.4.1-f2-minimal-none` | 39.19 (3.22x) | 23.30 / 23.78 | 57.71 / 58.31 | 16.50 / 16.79 | 12.03 | 173.0 |
| `v0.4.1-f2-minimal-lz4` | 22.15 (1.82x) | 30.78 / 31.61 | 61.06 / 62.58 | 16.49 / 16.97 | 12.15 | 158.6 |
| `v0.4.1-f2-minimal-zstd` | 16.66 (1.37x) | 27.73 / 30.00 | 62.98 / 65.49 | 16.65 / 16.93 | 18.15 | 365.2 |
| `v0.4.1-f2-minimal-zstd-dict` | 16.69 (1.37x) | 29.00 / 30.16 | 63.68 / 64.94 | 16.61 / 16.86 | 18.78 | 436.2 |

## Visual Comparisons

### Bundle Size (`minimal` stub, MiB)

*Series key (left-to-right bars per codec):* **1.** `v0.4.1-f2` (Go stub) · **2.** `v0.5.0-f2` (Rust minimal) · **3.** `v0.5.0-f3` (Rust minimal). Native single-variant baselines: `13.27 MiB` (`amd64`), `12.19 MiB` (`arm64`).

```mermaid
xychart-beta
    title "amd64 3-Variant Bundle Size (MiB, minimal stub; native 13.27 MiB)"
    x-axis ["none", "lz4", "zstd", "zstd+dict"]
    y-axis "Bundle Size (MiB)" 0 --> 45
    bar [42.59, 24.42, 18.41, 18.45]
    bar [40.04, 21.87, 15.86, 15.90]
    bar [36.54, 19.65, 14.65, 14.57]
```

```mermaid
xychart-beta
    title "arm64 3-Variant Bundle Size (MiB, minimal stub; native 12.19 MiB)"
    x-axis ["none", "lz4", "zstd", "zstd+dict"]
    y-axis "Bundle Size (MiB)" 0 --> 45
    bar [39.19, 22.15, 16.66, 16.69]
    bar [36.77, 19.73, 14.24, 14.27]
    bar [23.41, 12.47, 9.25, 9.23]
```

### Startup Latency (`minimal` `zstd`, p50 ms)

*Series key (left-to-right bars per mode):* **1.** `v0.4.1-f2` (Go stub) · **2.** `v0.5.0-f2` (Rust minimal) · **3.** `v0.5.0-f3` (Rust minimal, parallel decode). Native baselines: `6.09 ms` (`amd64`), `7.63 ms` (`arm64`).

```mermaid
xychart-beta
    title "amd64 Startup p50 Latency (ms, minimal zstd; native 6.09 ms)"
    x-axis ["cold_memfd", "cold_cache", "warm_auto"]
    y-axis "p50 Latency (ms)" 0 --> 80
    bar [25.92, 37.31, 15.29]
    bar [45.03, 56.85, 16.27]
    bar [34.87, 49.68, 16.87]
```

```mermaid
xychart-beta
    title "arm64 Startup p50 Latency (ms, minimal zstd; native 7.63 ms)"
    x-axis ["cold_memfd", "cold_cache", "warm_auto"]
    y-axis "p50 Latency (ms)" 0 --> 80
    bar [27.73, 62.98, 16.65]
    bar [45.12, 75.85, 15.71]
    bar [29.43, 62.23, 16.03]
```

### Cold `zstd` Peak RSS (`minimal` stub, MiB)

*Series key (left-to-right bars per arm):* **1.** `v0.4.1-f2` (`19.32 / 20.32 / 18.15 / 18.78 MiB`) · **2.** `v0.5.0-f2` (`32.21 / 32.44 / 29.34 / 29.68 MiB`) · **3.** `v0.5.0-f3` (`18.94 / 19.06 / 17.39 / 17.43 MiB`, `-40.7%` to `-41.3%` vs `v0.5.0-f2`). Native baselines: `12.87 MiB` (`amd64`), `12.13 MiB` (`arm64`).

```mermaid
xychart-beta
    title "Cold Memfd zstd Peak RSS (MiB, minimal stub; lower is better)"
    x-axis ["amd64 zstd", "amd64 zstd+dict", "arm64 zstd", "arm64 zstd+dict"]
    y-axis "Peak RSS (MiB)" 0 --> 35
    bar [19.32, 20.32, 18.15, 18.78]
    bar [32.21, 32.44, 29.34, 29.68]
    bar [18.94, 19.06, 17.39, 17.43]
```

## Detailed Comparisons Required by Issue #537

### 1. Cold `zstd` Format v2 Delta (`v0.5.0` Rust Stub vs `v0.4.1` Go Stub)

Replacing the `v0.4.1` Go stub (`2.63–3.74 MiB`) with the `#![no_std]` static-musl Rust stub
(`215–300 KiB`) eliminates `2,672,128 B` (`minimal`) / `3,612,512 B` (`full`) on `amd64` and
`2,532,337 B` (`minimal`) / `3,314,201 B` (`full`) on `arm64`, cutting `f2-*-zstd` bundle size by
`-13.84%` to `-18.09%`. On cold `zstd` Format v2 paths, sequential `#![no_std]` `zrip-decode`
decompression is slower than `v0.4.1`'s Go `klauspost/compress/zstd` decoder, while warm-cache
verification matches or improves upon `v0.4.1`:

- **`amd64` `v0.5.0-f2-minimal-zstd` vs `v0.4.1-f2-minimal-zstd`:** `bundle_bytes` `-2.55 MiB`
  (`-13.84%`), `cold_memfd` `+19.26 ms` (`+74.50%`), `cold_cache` `+18.91 ms` (`+50.10%`),
  `warm_auto` `+1.02 ms` (`+6.63%`, not significant). `full-zstd`: `cold_memfd` `+19.37 ms`
  (`+73.15%`), `cold_cache` `+18.50 ms` (`+48.02%`), `warm_auto` `+0.39 ms` (`+2.50%`, not
  significant).
- **`arm64` `v0.5.0-f2-minimal-zstd` vs `v0.4.1-f2-minimal-zstd`:** `bundle_bytes` `-2.42 MiB`
  (`-14.50%`), `cold_memfd` `+17.35 ms` (`+62.43%`), `cold_cache` `+13.96 ms` (`+22.03%`),
  `warm_auto` **`-0.93 ms` (`-5.58%`, significant win)**. `full-zstd`: `cold_memfd`
  `+17.16 ms` (`+61.59%`), `cold_cache` `+12.98 ms` (`+20.19%`), `warm_auto` **`-1.00 ms`
  (`-5.96%`, significant win)**.

### 2. Format v3 Parallel Speedup, Compression, and Pack Tradeoffs

Format v3 stores deduplicated, instruction-snapped chunks that decompress independently in parallel:

- **Bundle size & `arm64` deduplication (`v3-vs-v2`):**
  - On `arm64`, Format v3 reduces bundle size by `-34.91%` to `-36.83%` across all codecs;
    `v0.5.0-f3-minimal-zstd` shrinks to `9.25 MiB` (`0.76x` vs the single native ELF's
    `12.19 MiB`, `-35.08%` vs `v0.5.0-f2-minimal-zstd` and `-44.49%` vs `v0.4.1-f2-minimal-zstd`).
  - On `amd64`, Format v3 reduces bundle size by `-7.64%` to `-10.14%` across codecs
    (`14.65 MiB` for `f3-minimal-zstd`, `-7.68%` vs `v0.5.0-f2` and `-20.45%` vs `v0.4.1`).
- **Parallel cold `zstd` speedup (`v3-vs-v2`):**
  - `arm64` `f3-minimal-zstd`: `cold_memfd` **`-15.72 ms` (`-34.75%`, `29.43 ms` vs `45.12 ms`)**,
    `cold_cache` **`-13.68 ms` (`-18.13%`, `62.23 ms` vs `75.85 ms`)**, closing the gap with
    `v0.4.1`'s Go Zstd decoder to `+1.61 ms` (`+5.78%`) on `cold_memfd` and statistically tied
    on `cold_cache` (`+0.09 ms`, `+0.14%`, not significant; `f3-minimal-zstd-dict` beats
    `v0.4.1` by `-1.35 ms` / `-2.14%`). `Pack` wall time also improves on non-dict `zstd`
    (`-33.61%`, `244.5 ms` vs `368.0 ms`).
  - `amd64` `f3-minimal-zstd`: `cold_memfd` **`-10.04 ms` (`-22.33%`, `34.87 ms` vs `45.03 ms`)**,
    `cold_cache` **`-6.47 ms` (`-11.56%`, `49.68 ms` vs `56.85 ms`)**, though still slower than
    `v0.4.1` (`+9.08 ms` / `+35.04%` `cold_memfd`).
- **Peak RSS savings (`v3-vs-v2` `zstd`):** Decoding independent chunk buffers instead of a whole
  monolithic stream cuts `zstd` cold RSS by **`-40.40%` to `-41.27%`** (`18.94 MiB` vs `32.21 MiB`
  on `amd64`; `17.39 MiB` vs `29.34 MiB` on `arm64`), beating `v0.4.1` (`-1.94%` to `-10.76%`).
- **Regressions outside `zstd`:** Format v3 increases `pack_wall_ns` on all `8/8` `amd64` pairs
  (`+165.17%` median; `+316.19%` for `minimal-none` and `+67.43%` for `minimal-zstd`) and on
  `none`/`lz4`/`zstd-dict` on `arm64` (`+17.93%` median), and slows `none`/`lz4` cold startup on
  `amd64` (`+28.52%` / `+39.46%` on `minimal-none` `cold_memfd` / `cold_cache`).

### 3. Memory Envelopes (`128 / 256 / 512 MiB`)

All `392` envelope trials (`196` per architecture across `128`, `256`, `512` MiB enforced via
`cgroup/memory.peak`, plus unlimited `0` MiB) recorded **`0` OOM kills**:

- Every `v0.5.0` Format v2 and Format v3 arm exited `0` in both `memfd` and `cache` modes at
  `128`, `256`, and `512` MiB (`17.5–27.8 MiB` peak RSS on `amd64`, `16.6–25.4 MiB` on `arm64`).
- Every `v0.4.1` `zstd` / `zstd-dict` arm failed under all constrained budgets (`24/24` per
  architecture = `48` total failures across `128 / 256 / 512 MiB`) with `exit_code=1`
  (`insufficient or invalid extraction memory budget: estimated extraction 617926816 bytes` on
  `amd64` / `616792224 bytes` on `arm64`, `+dict` `+98,454 B` / `+98,449 B`).

### 4. Compatibility Matrix (`47335814974`)

All `16` matrix cases (`{format2, format3} x {full, minimal} x {none, lz4, zstd+dict0, zstd+dict1}`)
passed (`exit_code=0`, `complete=true`) on both `ubuntu-24.04` (`amd64`, AMD EPYC 9V45,
`7.0.0-1020-azure`) and `ubuntu-24.04-arm` (`arm64`, `7.0.0-1020-azure`), matching the
earlier `32/32` pass in run `47305015411`.

## ADR-0014 Decision (`opt-in`)

Under [ADR-0014](../adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md)
Section 2.2, both architectures independently report **`opt-in`**:

| Metric Family (`v3-vs-v2`, 8 pairs/arch) | `amd64` Median (Wins / Regs) | `arm64` Median (Wins / Regs) |
| --- | ---: | ---: |
| `bundle_bytes` | `-8.53%` (0 / 0) | `-35.82%` (0 / 0) |
| `cold_memfd_ns` | `-8.95%` (4 / 3) | `-23.98%` (6 / 0) |
| `cold_cache_ns` | `+3.31%` (4 / 4) | `-10.93%` (4 / 0) |
| `warm_auto_ns` | `+4.69%` (0 / 3) | `+2.29%` (0 / 0) |
| `cold_memfd_rss_bytes` | `-20.53%` (4 / 0) | `-19.91%` (4 / 0) |
| `cold_cache_rss_bytes` | `-20.30%` (4 / 0) | `-19.99%` (4 / 0) |
| `pack_wall_ns` | `+165.17%` (0 / 8) | `+17.93%` (2 / 6) |
| `pack_rss_bytes` | `-8.70%` (6 / 2) | `-17.55%` (6 / 2) |

Because `amd64` records `5` metric families with significant `>5%` regressions (`pack_wall_ns`
`+165.17%`, `none`/`lz4` cold paths, and `warm_auto_ns`) and `arm64` records `2` (`pack_wall_ns`
and `none` `pack_rss_bytes`), `--format-version 2` (`FormatVersionCurrent = FormatVersion2`) remains
the `v0.5.0` default packer format while `--format-version 3` ships **opt-in** for size-constrained
and `zstd`-compressed multi-variant bundles.

## Retained Records & Measurement Limits

- [Campaign & artifact shard index (`shards.tsv`)](v050-paired-47335809560/shards.tsv)
- `amd64` TSV records and checksums:
  [sizes.tsv](v050-paired-47335809560/amd64/sizes.tsv),
  [startup.tsv](v050-paired-47335809560/amd64/startup.tsv),
  [pack.tsv](v050-paired-47335809560/amd64/pack.tsv),
  [envelopes.tsv](v050-paired-47335809560/amd64/envelopes.tsv),
  [comparisons.tsv](v050-paired-47335809560/amd64/comparisons.tsv),
  [SHA256SUMS](v050-paired-47335809560/amd64/SHA256SUMS)
- `arm64` TSV records and checksums:
  [sizes.tsv](v050-paired-47335809560/arm64/sizes.tsv),
  [startup.tsv](v050-paired-47335809560/arm64/startup.tsv),
  [pack.tsv](v050-paired-47335809560/arm64/pack.tsv),
  [envelopes.tsv](v050-paired-47335809560/arm64/envelopes.tsv),
  [comparisons.tsv](v050-paired-47335809560/arm64/comparisons.tsv),
  [SHA256SUMS](v050-paired-47335809560/arm64/SHA256SUMS)

The raw JSON bundles (`results.json`, ~1.2 MiB each) remain retained in the immutable GitHub Actions
artifacts linked in `shards.tsv`; their SHA-256 digests are pinned in each architecture's
`SHA256SUMS`. As standard public GitHub-hosted VM runs, these measurements provide controlled
within-VM paired comparative evidence and cgroup memory-cap enforcement, not dedicated physical
hardware certification (`#182`).

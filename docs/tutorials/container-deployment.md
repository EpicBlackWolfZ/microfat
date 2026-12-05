# Tutorial: Container Deployment, Trimming & Read-Only Rootfs Prewarming

This tutorial shows how to ship a `microfat` binary in hardened Linux containers: trimming variants in a multi-stage `Containerfile`, running as unprivileged `nonroot` (`UID 65532`) under cgroup v2 memory/CPU limits, prewarming a read-only root filesystem via a Kubernetes `initContainer`, and inspecting runtime settings with `microfat doctor` and `runtimeinfo`.

---

## 1. Multi-Stage `Containerfile` with `microfat trim`

When your container fleet shares a known minimum CPU level (for example `v1` for portable `amd64`, `v3` for modern AVX2 clusters, or `v8.0` for `arm64`), trim the universal fat binary in the builder stage. Trimming keeps the launcher stub and automatic cgroup tuning while dropping unneeded ISA variants.

```dockerfile
FROM debian:bookworm-slim AS builder
WORKDIR /build
COPY microfat /usr/local/bin/microfat
COPY myapp /build/myapp

# Explicitly pin the deployment floor rather than inheriting the builder host CPU.
ARG MICROFAT_TARGET_LEVEL=v1
RUN microfat verify /build/myapp && \
    microfat trim /build/myapp --level "${MICROFAT_TARGET_LEVEL}"

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /build/myapp /usr/local/bin/myapp
ENTRYPOINT ["/usr/local/bin/myapp"]
```

Always pass `--level` explicitly in container builds so the build host's CPU does not silently strip variants required by deployment nodes. See [Binary Lifecycle Modes](../lifecycle-modes.md) for `--metadata-policy` and signature notes when transforming binaries.

---

## 2. Cgroup v2 Auto-Tuning (`GOMEMLIMIT`, `GOMAXPROCS`, `MICROFAT_GC_PROFILE`)

At container startup, the launcher stub reads cgroup v1/v2 limits before `execve` and sets:

- **`GOMEMLIMIT`**: Computed from the container ceiling minus retained `memfd` storage and safety headroom (default `90%` ratio, `64 MiB` reserve, capped smoothly below `128 MiB`).
- **`GOMAXPROCS`**: Preserves Go's native container-aware `GOMAXPROCS` by default (`MICROFAT_CPU_POLICY=native`), or floors `quota / period` when `MICROFAT_CPU_POLICY=static` is set.
- **`MICROFAT_GC_PROFILE`**: Tunes `GOGC` and `GOMEMLIMIT` ratios for workload behavior (`default`, `latency_critical`, `memory_constrained`, `batch_etl`, `adaptive`).

Run with an explicit GC profile and inspect the strict host diagnostic preview:

```bash
# Validate container prerequisites and preview tuning without modifying the environment
microfat doctor --strict --json --gc-profile=latency_critical

# Launch with the latency_critical GC profile (GOGC=75, 90% memory ratio)
MICROFAT_GC_PROFILE=latency_critical /usr/local/bin/myapp
```

See [Container Runtime Tuning](../runtime-tuning.md) for the exact calculation formulas and profile table.

---

## 3. Read-Only Root Filesystem & `initContainer` Prewarming

With `readOnlyRootFilesystem: true`:

- **Warm Cache or Sealed `memfd`**: Default `auto` dispatch checks an existing verified cache entry read-only (`O_NOFOLLOW | O_NONBLOCK`, owner, mode, size, and SHA-256) and otherwise executes via sealed `memfd_create`.
- **`initContainer` Prewarm**: If `memfd_create` is blocked by seccomp or you want decompression performed once per pod startup into an `emptyDir` cache volume, run `microfat prewarm --plan` first to inspect unique logical payload bytes, then populate the cache under an explicit `--max-payload-bytes` admission cap.

```yaml
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
  volumes:
    - name: microfat-cache
      emptyDir:
        sizeLimit: 64Mi
  initContainers:
    - name: prewarm-cache
      image: ghcr.io/example/myapp:latest
      command:
        - /bin/sh
        - -c
        - |
          microfat prewarm --plan --max-payload-bytes=33554432 --cache-dir /var/cache/microfat /usr/local/bin/myapp && \
          microfat prewarm --max-payload-bytes=33554432 --cache-dir /var/cache/microfat /usr/local/bin/myapp
      volumeMounts:
        - name: microfat-cache
          mountPath: /var/cache/microfat
  containers:
    - name: myapp
      image: ghcr.io/example/myapp:latest
      env:
        - name: MICROFAT_CACHE_DIR
          value: /var/cache/microfat
        - name: MICROFAT_GC_PROFILE
          value: latency_critical
      securityContext:
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - name: microfat-cache
          mountPath: /var/cache/microfat
          readOnly: true
```

In the application container, mounting `microfat-cache` `readOnly: true` works seamlessly for `auto` and `cache` warm hits while keeping the runtime container completely read-only. If your distroless image omits `/bin/sh` and `microfat`, perform prewarming in a separate image or invoke `myapp --microfat:prewarm` directly when packaged with `--stub-profile=full`.

---

## 4. Observe Runtime Settings in Go (`runtimeinfo`)

Import the stdlib-only `github.com/nodewright/microfat/runtimeinfo` package inside your Go service to expose verified outer executable metadata alongside `Configured` and `Observed` Go runtime metrics:

```go
snapshot := runtimeinfo.Read()
if snapshot.Observed.GOMEMLIMITBytes.Status == runtimeinfo.StatusPresent &&
    snapshot.Observed.GOMEMLIMITBytes.Value != math.MaxInt64 {
    log.Printf("observed GOMEMLIMIT=%d (source=%s)",
        snapshot.Observed.GOMEMLIMITBytes.Value,
        snapshot.Observed.GOMEMLIMITBytes.Source)
}
if snapshot.Observed.GOMAXPROCS.Status == runtimeinfo.StatusPresent {
    log.Printf("observed GOMAXPROCS=%d (source=%s)",
        snapshot.Observed.GOMAXPROCS.Value,
        snapshot.Observed.GOMAXPROCS.Source)
}
```

See [Runtime Metadata (`runtimeinfo`)](../runtimeinfo.md) for `ResolveVerifiedExecutable` and Prometheus/OpenTelemetry export examples.

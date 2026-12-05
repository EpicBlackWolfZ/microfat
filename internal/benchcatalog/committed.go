package benchcatalog

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	parallelPackRunID      = "43745098495"
	parallelPackAttempt    = "1"
	parallelPackCommit     = "831c22d865606b89a5a1b59c8d9e15d7a44e3583"
	parallelPackOrder      = 5
	v050PairedOrder        = 6
	committedRunCount      = 2
	minTSVLines            = 2
	v050RepresentativeArm  = "v0.5.0-f2-full-zstd"
	v050PairedSuiteName    = "v050-paired"
	multiShardArchiveLabel = "per-shard (see shards/provenance TSV)"
)

type generatedArtifact struct {
	Catalog *Catalog
	Files   map[string][]byte
}

// Generate fetches and verifies all configured release archives, ingests committed
// docs/benchmarks datasets, and builds the complete catalog and normalized TSVs in memory.
func Generate(ctx context.Context, opts Options) (*Catalog, error) {
	resolved, err := resolveOptions(opts)
	if err != nil {
		return nil, err
	}
	art, err := buildCatalogArtifact(ctx, resolved)
	if err != nil {
		return nil, err
	}
	return art.Catalog, nil
}

// GenerateAndWrite generates the catalog and normalized TSVs and writes them under
// opts.StaticBenchmarksDir atomically, then runs Verify to confirm parity.
func GenerateAndWrite(ctx context.Context, opts Options) (*Catalog, error) {
	resolved, err := resolveOptions(opts)
	if err != nil {
		return nil, err
	}
	art, err := buildCatalogArtifact(ctx, resolved)
	if err != nil {
		return nil, err
	}
	if err := writeCatalogArtifact(resolved.StaticBenchmarksDir, art); err != nil {
		return nil, err
	}
	if err := Verify(resolved); err != nil {
		return nil, err
	}
	return art.Catalog, nil
}

func buildCatalogArtifact(ctx context.Context, opts Options) (*generatedArtifact, error) {
	files := make(map[string][]byte)

	v050Run, err := buildV050PairedRun(opts.DocsBenchmarksDir)
	if err != nil {
		return nil, err
	}

	packRun, packSummaryTSV, packProvTSV, err := buildParallelPackRun(opts.DocsBenchmarksDir)
	if err != nil {
		return nil, err
	}
	files[packRun.Files[fileKeySummary]] = packSummaryTSV
	files[packRun.Files[fileKeyProvenance]] = packProvTSV

	releaseRuns := make([]Run, 0, len(opts.ReleaseSources))
	for _, src := range opts.ReleaseSources {
		extracted, err := extractReleaseSource(ctx, src, opts)
		if err != nil {
			return nil, err
		}
		releaseRuns = append(releaseRuns, extracted.Run)
		files[extracted.Run.Files[fileKeySummary]] = extracted.SummaryTSV
		files[extracted.Run.Files[fileKeyComparisons]] = extracted.CompTSV
		files[extracted.Run.Files[fileKeyProvenance]] = extracted.ProvTSV
	}

	runs := make([]Run, 0, committedRunCount+len(releaseRuns))
	runs = append(runs, v050Run)
	runs = append(runs, releaseRuns...)
	runs = append(runs, packRun)

	// Keep runs sorted newest-first by TrendSummary.Order descending.
	slices.SortStableFunc(runs, func(a, b Run) int {
		if a.TrendSummary.Order != b.TrendSummary.Order {
			return b.TrendSummary.Order - a.TrendSummary.Order
		}
		return strings.Compare(a.RunID, b.RunID)
	})

	catalog := &Catalog{
		SchemaVersion: SchemaVersion,
		Runs:          runs,
	}
	runsJSON, err := json.MarshalIndent(catalog, "", "  ")
	if err != nil {
		return nil, err
	}
	files["runs.json"] = append(runsJSON, '\n')
	return &generatedArtifact{Catalog: catalog, Files: files}, nil
}

func writeCatalogArtifact(staticDir string, art *generatedArtifact) error {
	if err := os.MkdirAll(staticDir, dirPerm); err != nil {
		return fmt.Errorf("creating %s: %w", staticDir, err)
	}
	for rel, data := range art.Files {
		target := filepath.Join(staticDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), dirPerm); err != nil {
			return err
		}
		if err := writeFileAtomic(target, data); err != nil {
			return err
		}
	}
	return nil
}

func writeFileAtomic(target string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".benchcatalog-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func buildV050PairedRun(docsBenchDir string) (Run, error) {
	shardsRows, err := readTSVRecords(docsBenchDir, path.Join(RunIDV050Paired, "shards.tsv"))
	if err != nil {
		return Run{}, err
	}

	var commit, baseCommit, runID, attempt, verdict string
	kernels := make(map[string]string)
	runners := make(map[string]bool)
	archSet := make(map[string]bool)

	for _, r := range shardsRows {
		if r["suite"] != v050PairedSuiteName {
			continue
		}
		arch := r["arch"]
		archSet[arch] = true
		if commit == "" {
			commit = r["head_commit"]
			baseCommit = r["base_commit"]
			runID = r["run_id"]
			attempt = r["attempt"]
			verdict = r["verdict"]
		}
		if r["runner"] != "" {
			runners[r["runner"]] = true
		}
		if k := extractNoteKV(r["notes"], "kernel"); k != "" {
			kernels[arch] = k
		}
	}

	arches := sortedKeys(archSet)
	if len(arches) == 0 || commit == "" || runID == "" {
		return Run{}, fmt.Errorf("%w: %s/shards.tsv missing %s entries", ErrParityDrift, RunIDV050Paired, v050PairedSuiteName)
	}

	trendByArch := make(map[string]ArchTrendMetrics, len(arches))
	for _, arch := range arches {
		m, err := readV050ArchTrend(docsBenchDir, arch)
		if err != nil {
			return Run{}, err
		}
		trendByArch[arch] = m
	}

	files := map[string]string{
		"shards":            path.Join(RunIDV050Paired, "shards.tsv"),
		"amd64_sizes":       path.Join(RunIDV050Paired, "amd64", "sizes.tsv"),
		"amd64_startup":     path.Join(RunIDV050Paired, "amd64", "startup.tsv"),
		"amd64_pack":        path.Join(RunIDV050Paired, "amd64", "pack.tsv"),
		"amd64_envelopes":   path.Join(RunIDV050Paired, "amd64", "envelopes.tsv"),
		"amd64_comparisons": path.Join(RunIDV050Paired, "amd64", "comparisons.tsv"),
		"arm64_sizes":       path.Join(RunIDV050Paired, "arm64", "sizes.tsv"),
		"arm64_startup":     path.Join(RunIDV050Paired, "arm64", "startup.tsv"),
		"arm64_pack":        path.Join(RunIDV050Paired, "arm64", "pack.tsv"),
		"arm64_envelopes":   path.Join(RunIDV050Paired, "arm64", "envelopes.tsv"),
		"arm64_comparisons": path.Join(RunIDV050Paired, "arm64", "comparisons.tsv"),
	}

	return Run{
		RunID:            RunIDV050Paired,
		Title:            "v0.5.0-main Paired CLI Qualification (run " + runID + ")",
		SuiteKind:        SuiteKindPairedCLIMatrix,
		ReleaseTag:       "v0.5.0-main",
		IsPrePublication: true,
		Commit:           commit,
		BaseCommit:       baseCommit,
		WorkflowRunID:    runID,
		WorkflowAttempt:  attempt,
		StartupProtocol:  startupProtoCLI,
		Workload:         "detect --json CLI matrix (Format v2/v3, minimal/full, none/lz4/zstd/zstd-dict)",
		RunnerClass:      "github-hosted (" + strings.Join(sortedKeys(runners), ", ") + ")",
		Kernels:          kernels,
		Architectures:    arches,
		ArchiveSHA256:    multiShardArchiveLabel,
		Verdict:          verdict,
		Files:            files,
		TrendSummary: TrendSummary{
			Order:        v050PairedOrder,
			PayloadScope: "cli-detect-zstd-full-f2",
			ByArch:       trendByArch,
		},
	}, nil
}

func readV050ArchTrend(docsBenchDir, arch string) (ArchTrendMetrics, error) {
	sizesRows, err := readTSVRecords(docsBenchDir, path.Join(RunIDV050Paired, arch, "sizes.tsv"))
	if err != nil {
		return ArchTrendMetrics{}, err
	}
	startupRows, err := readTSVRecords(docsBenchDir, path.Join(RunIDV050Paired, arch, "startup.tsv"))
	if err != nil {
		return ArchTrendMetrics{}, err
	}

	var out ArchTrendMetrics
	foundSize := false
	for _, r := range sizesRows {
		if r["arm"] != v050RepresentativeArm {
			continue
		}
		out.ArtifactBytes, err = strconv.ParseInt(r["bytes"], 10, 64)
		if err != nil {
			return ArchTrendMetrics{}, fmt.Errorf("parsing sizes bytes for %s: %w", arch, err)
		}
		out.StubBytes, err = strconv.ParseInt(r["stub_bytes"], 10, 64)
		if err != nil {
			return ArchTrendMetrics{}, fmt.Errorf("parsing stub_bytes for %s: %w", arch, err)
		}
		out.NativeBytes, err = strconv.ParseInt(r["native_bytes"], 10, 64)
		if err != nil {
			return ArchTrendMetrics{}, fmt.Errorf("parsing native_bytes for %s: %w", arch, err)
		}
		foundSize = true
		break
	}
	if !foundSize {
		return ArchTrendMetrics{}, fmt.Errorf("%w: missing %s in %s/sizes.tsv", ErrParityDrift, v050RepresentativeArm, arch)
	}

	foundMode := 0
	for _, r := range startupRows {
		if r["arm"] != v050RepresentativeArm {
			continue
		}
		p50, err := strconv.ParseFloat(r["p50_ms"], 64)
		if err != nil {
			return ArchTrendMetrics{}, fmt.Errorf("parsing p50_ms for %s/%s: %w", arch, r["mode"], err)
		}
		switch r["mode"] {
		case "cold_memfd":
			out.ColdMemfdStartupP50Ms = floatPtr(round3(p50))
			maxRSS, err := strconv.ParseFloat(r["max_rss_mib"], 64)
			if err != nil {
				return ArchTrendMetrics{}, fmt.Errorf("parsing max_rss_mib for %s: %w", arch, err)
			}
			out.MaxRSSMiB = floatPtr(round2(maxRSS))
			foundMode++
		case "cold_cache":
			out.ColdCacheStartupP50Ms = floatPtr(round3(p50))
			foundMode++
		case "warm_auto":
			out.WarmAutoStartupP50Ms = floatPtr(round3(p50))
			foundMode++
		}
	}
	const expectedModes = 3
	if foundMode != expectedModes {
		return ArchTrendMetrics{}, fmt.Errorf("%w: incomplete startup modes for %s/%s", ErrParityDrift, arch, v050RepresentativeArm)
	}
	return out, nil
}

func buildParallelPackRun(docsBenchDir string) (Run, []byte, []byte, error) {
	shardRows, err := readTSVRecords(docsBenchDir, path.Join(RunIDParallelPack, "shards.tsv"))
	if err != nil {
		return Run{}, nil, nil, err
	}
	cellRows, err := readTSVRecords(docsBenchDir, path.Join(RunIDParallelPack, "cells.tsv"))
	if err != nil {
		return Run{}, nil, nil, err
	}

	archSet := make(map[string]bool)
	passByArch := make(map[string]int)
	totalByArch := make(map[string]int)
	fasterByArch := make(map[string]int)

	var provOut [][]string
	for _, r := range shardRows {
		arch, app, vm, parseErr := parsePackShardName(r["shard"])
		if parseErr != nil {
			return Run{}, nil, nil, parseErr
		}
		archSet[arch] = true
		passCells, err := strconv.Atoi(r["cells_pass"])
		if err != nil {
			return Run{}, nil, nil, fmt.Errorf("parsing cells_pass for %s: %w", r["shard"], err)
		}
		incCells, err := strconv.Atoi(r["cells_inconclusive"])
		if err != nil {
			return Run{}, nil, nil, fmt.Errorf("parsing cells_inconclusive for %s: %w", r["shard"], err)
		}
		regCells, err := strconv.Atoi(r["cells_regression"])
		if err != nil {
			return Run{}, nil, nil, fmt.Errorf("parsing cells_regression for %s: %w", r["shard"], err)
		}
		fasterCells, err := strconv.Atoi(r["faster_cells"])
		if err != nil {
			return Run{}, nil, nil, fmt.Errorf("parsing faster_cells for %s: %w", r["shard"], err)
		}
		passByArch[arch] += passCells
		totalByArch[arch] += passCells + incCells + regCells
		fasterByArch[arch] += fasterCells

		provOut = append(provOut, []string{
			r["shard"], arch, app, vm, r["decision"], r["complete_pairs"], r["missing_pairs"],
			r["failed_pairs"], r["different_artifacts"], r["peak_overshoot_pairs"],
			r["cells_pass"], r["cells_inconclusive"], r["cells_regression"],
			r["fallback_cells_pass"], r["parallel_cells_pass"], r["faster_cells"],
			r["slow_regression_cells"], r["serial_only_oom_pairs"], r["default_only_oom_pairs"],
			r["both_oom_pairs"], r["max_overshoot_bytes"], r["archive_id"], r["archive_bytes"],
			r["archive_sha256"],
		})
	}

	var summaryOut [][]string
	for _, r := range cellRows {
		arch, app, vm, parseErr := parsePackShardName(r["shard"])
		if parseErr != nil {
			return Run{}, nil, nil, parseErr
		}
		summaryOut = append(summaryOut, []string{
			r["shard"], arch, app, vm, r["binary_profile"], r["pack_profile"], r["cpu_budget"],
			r["memory_mib"], r["decision"], r["expected_pairs"], r["complete_pairs"], r["failed_pairs"],
			r["baseline_oom_pairs"], r["default_oom_pairs"], r["fallback_pairs"], r["parallel_pairs"],
			r["memory_peak_overshoots"], r["median_ratio"], r["lower_ratio"], r["upper_ratio"],
			sanitizeCell(r["reasons"]),
		})
	}

	summaryTSV := encodeTSV(PackSummaryHeader, summaryOut)
	provTSV := encodeTSV(PackProvenanceHeader, provOut)

	arches := sortedKeys(archSet)
	trendByArch := make(map[string]ArchTrendMetrics, len(arches))
	for _, arch := range arches {
		p := passByArch[arch]
		tot := totalByArch[arch]
		f := fasterByArch[arch]
		trendByArch[arch] = ArchTrendMetrics{
			PassCells:           &p,
			TotalCells:          &tot,
			FasterParallelCells: &f,
		}
	}

	run := Run{
		RunID:            RunIDParallelPack,
		Title:            "v0.4.0 Native Parallel Pack Campaign (run " + parallelPackRunID + ")",
		SuiteKind:        SuiteKindParallelPackMatrix,
		ReleaseTag:       "v0.4.0-pack",
		IsPrePublication: false,
		Commit:           parallelPackCommit,
		BaseCommit:       parallelPackCommit,
		WorkflowRunID:    parallelPackRunID,
		WorkflowAttempt:  parallelPackAttempt,
		StartupProtocol:  parallelPackProto,
		Workload:         "parallel vs serial Pack matrix (actionlint, fortio, govulncheck, task)",
		RunnerClass:      "github-hosted (ubuntu-24.04 / ubuntu-24.04-arm)",
		Kernels:          map[string]string{"amd64": "ubuntu-24.04", "arm64": "ubuntu-24.04-arm"},
		Architectures:    arches,
		ArchiveSHA256:    multiShardArchiveLabel,
		Verdict:          "regression (122 parallel >10% faster; finite-cap OOM limits documented)",
		Files: map[string]string{
			fileKeySummary:    path.Join("runs", RunIDParallelPack, "summary.tsv"),
			fileKeyProvenance: path.Join("runs", RunIDParallelPack, "provenance.tsv"),
		},
		TrendSummary: TrendSummary{
			Order:        parallelPackOrder,
			PayloadScope: "parallel-pack-corpus",
			ByArch:       trendByArch,
		},
	}

	return run, summaryTSV, provTSV, nil
}

func parsePackShardName(shard string) (arch, app, vm string, err error) {
	// Format: parallel-pack-<arch>-<app>-<vm>-<runID>-<attempt>
	parts := strings.Split(shard, "-")
	const minShardParts = 7
	if len(parts) < minShardParts || parts[0] != "parallel" || parts[1] != "pack" {
		return "", "", "", fmt.Errorf("%w: unexpected parallel-pack shard name %q", ErrInvalidCatalog, shard)
	}
	return parts[2], parts[3], parts[4], nil
}

func extractNoteKV(notes, key string) string {
	prefix := key + "="
	for tok := range strings.FieldsSeq(notes) {
		if val, ok := strings.CutPrefix(tok, prefix); ok {
			return val
		}
	}
	return ""
}

func readTSVRecords(baseDir, relPath string) ([]map[string]string, error) {
	header, rows, err := readTSVTable(baseDir, relPath)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		rec := make(map[string]string, len(header))
		for i, col := range header {
			if i < len(row) {
				rec[col] = row[i]
			}
		}
		out = append(out, rec)
	}
	return out, nil
}

func readTSVTable(baseDir, relPath string) ([]string, [][]string, error) {
	data, err := readRegularFileBounded(baseDir, relPath, maxCatalogFileBytes)
	if err != nil {
		return nil, nil, err
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	all, err := r.ReadAll()
	if err != nil {
		return nil, nil, fmt.Errorf("parsing TSV %s: %w", relPath, err)
	}
	if len(all) < minTSVLines {
		return nil, nil, fmt.Errorf("%w: TSV %s has no data rows", ErrInvalidCatalog, relPath)
	}
	return all[0], all[1:], nil
}

func readRegularFileBounded(baseDir, relPath string, limit int64) ([]byte, error) {
	cleanRel := path.Clean(strings.TrimPrefix(relPath, "/"))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.Contains(relPath, "\\") {
		return nil, fmt.Errorf("%w: unsafe path %q", ErrUnsafeArchiveEntry, relPath)
	}
	if err := ensureNoSymlinks(baseDir, cleanRel); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(cleanRel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafeArchiveEntry, cleanRel)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%w: %s exceeds %d byte limit", ErrInvalidCatalog, cleanRel, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s grew past %d byte limit", ErrInvalidCatalog, cleanRel, limit)
	}
	return data, nil
}

func ensureNoSymlinks(baseDir, cleanRel string) error {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return err
	}
	cur := absBase
	if info, err := os.Lstat(cur); err != nil {
		return err
	} else if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: base directory %s must not be a symlink", ErrUnsafeArchiveEntry, cur)
	}
	for seg := range strings.SplitSeq(cleanRel, "/") {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink disallowed at %s", ErrUnsafeArchiveEntry, cur)
		}
	}
	return nil
}

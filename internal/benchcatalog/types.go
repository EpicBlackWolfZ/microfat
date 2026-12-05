// Package benchcatalog generates and offline-verifies the versioned multi-run
// benchmark catalog under site/static/data/benchmarks/.
package benchcatalog

import (
	"errors"
	"net/http"
	"path/filepath"
	"time"
)

const (
	// SchemaVersion is the supported runs.json catalog schema version.
	SchemaVersion = 1

	// SuiteKindPairedCLIMatrix identifies the v0.5.0-main vs v0.4.1 CLI paired matrix.
	SuiteKindPairedCLIMatrix = "paired-cli-matrix"
	// SuiteKindReleaseServerSuite identifies the v0.3.0-v0.4.1 hosted Fortio server suite.
	SuiteKindReleaseServerSuite = "release-server-suite"
	// SuiteKindParallelPackMatrix identifies the parallel Pack qualification matrix.
	SuiteKindParallelPackMatrix = "parallel-pack-matrix"

	// RunIDV050Paired is the canonical catalog run_id for the pre-publication v0.5.0 paired matrix.
	RunIDV050Paired = "v050-paired-47335809560"
	// RunIDV041Release is the canonical catalog run_id for the v0.4.1 release server suite.
	RunIDV041Release = "v041-release-45025185980"
	// RunIDV040Release is the canonical catalog run_id for the v0.4.0 release server suite.
	RunIDV040Release = "v040-release-43821212933"
	// RunIDV031Release is the canonical catalog run_id for the v0.3.1 release server suite.
	RunIDV031Release = "v031-release-39881545059"
	// RunIDV030Release is the canonical catalog run_id for the v0.3.0 release server suite.
	RunIDV030Release = "v030-release-38334917565"
	// RunIDParallelPack is the canonical catalog run_id for the v0.4.0 parallel Pack campaign.
	RunIDParallelPack = "parallel-pack-43745098495"

	defaultDownloadTimeout = 2 * time.Minute
	maxArchiveBytes        = 256 << 20
	maxTarMemberBytes      = 64 << 20
	maxCatalogFileBytes    = 8 << 20
	expectedReleaseBundles = 12
	expectedPackShards     = 16
	expectedPackCells      = 768

	nsPerMillisecond = 1e6
	bytesPerMiB      = 1024 * 1024
	msPerSecond      = 1000.0
	dirPerm          = 0o755
	filePerm         = 0o644

	manifestPathInTar = "verified-manifest.json"
	startupProtoV2    = "helper-spawn-to-ready-line-v2"
	startupProtoCLI   = "cli-detect-paired-v1"
	parallelPackProto = "parallel-pack-cgroup-v1"

	fileKeySummary     = "summary"
	fileKeyComparisons = "comparisons"
	fileKeyProvenance  = "provenance"
	colArch            = "arch"

	v030Order = 1
	v031Order = 2
	v040Order = 3
	v041Order = 4
)

var (
	// ErrInvalidCatalog indicates a malformed or schema-violating runs.json catalog.
	ErrInvalidCatalog = errors.New("invalid benchmark catalog")
	// ErrIntegrityMismatch indicates an archive or digest verification failure.
	ErrIntegrityMismatch = errors.New("benchmark archive integrity mismatch")
	// ErrUnsafeArchiveEntry indicates a path traversal, symlink, or non-regular tar member.
	ErrUnsafeArchiveEntry = errors.New("unsafe benchmark archive entry")
	// ErrParityDrift indicates generated catalog metadata disagrees with docs/benchmarks/.
	ErrParityDrift = errors.New("benchmark catalog parity drift")
)

// ReleaseSummaryHeader defines the canonical columns for release-server-suite summary.tsv.
var ReleaseSummaryHeader = []string{
	"bundle_id", colArch, "workload", "intensity", "config_id", "mode", "cache", "tuning",
	"artifact_bytes", "n", "startup_p50_ms", "startup_p95_ms", "startup_p99_ms",
	"max_rss_mib", "http_p50_ms", "http_p99_ms", "http_qps", "runner_image", "kernel", "protocol",
}

// ReleaseComparisonsHeader defines the canonical columns for release-server-suite comparisons.tsv.
var ReleaseComparisonsHeader = []string{
	"bundle_id", colArch, "workload", "intensity", "baseline", "candidate", "metric", "unit",
	"pairs", "median_diff", "relative_percent", "ci_low", "ci_high", "significant", "status",
}

// ReleaseProvenanceHeader defines the canonical columns for release-server-suite provenance.tsv.
var ReleaseProvenanceHeader = []string{
	"bundle_id", colArch, "workload", "intensity", "source_sha", "checksum_manifest",
	"run_id", "attempt", "complete", "release_eligible", "warnings",
}

// PackSummaryHeader defines the canonical columns for parallel-pack-matrix summary.tsv.
var PackSummaryHeader = []string{
	"shard", colArch, "app", "vm", "binary_profile", "pack_profile", "cpu_budget", "memory_mib",
	"decision", "expected_pairs", "complete_pairs", "failed_pairs", "baseline_oom_pairs",
	"default_oom_pairs", "fallback_pairs", "parallel_pairs", "memory_peak_overshoots",
	"median_ratio", "lower_ratio", "upper_ratio", "reasons",
}

// PackProvenanceHeader defines the canonical columns for parallel-pack-matrix provenance.tsv.
var PackProvenanceHeader = []string{
	"shard", colArch, "app", "vm", "decision", "complete_pairs", "missing_pairs", "failed_pairs",
	"different_artifacts", "peak_overshoot_pairs", "cells_pass", "cells_inconclusive",
	"cells_regression", "fallback_cells_pass", "parallel_cells_pass", "faster_cells",
	"slow_regression_cells", "serial_only_oom_pairs", "default_only_oom_pairs", "both_oom_pairs",
	"max_overshoot_bytes", "archive_id", "archive_bytes", "archive_sha256",
}

// Catalog is the root JSON document stored at site/static/data/benchmarks/runs.json.
type Catalog struct {
	SchemaVersion int   `json:"schema_version"`
	Runs          []Run `json:"runs"`
}

// Run records provenance, normalized TSV pointers, and trend metrics for one benchmark campaign.
type Run struct {
	RunID            string            `json:"run_id"`
	Title            string            `json:"title"`
	SuiteKind        string            `json:"suite_kind"`
	ReleaseTag       string            `json:"release_tag"`
	IsPrePublication bool              `json:"is_pre_publication"`
	Commit           string            `json:"commit"`
	BaseCommit       string            `json:"base_commit"`
	WorkflowRunID    string            `json:"workflow_run_id"`
	WorkflowAttempt  string            `json:"workflow_attempt"`
	StartupProtocol  string            `json:"startup_protocol"`
	Workload         string            `json:"workload"`
	RunnerClass      string            `json:"runner_class"`
	Kernels          map[string]string `json:"kernels"`
	Architectures    []string          `json:"architectures"`
	ArchiveSHA256    string            `json:"archive_sha256"`
	Verdict          string            `json:"verdict"`
	Files            map[string]string `json:"files"`
	TrendSummary     TrendSummary      `json:"trend_summary"`
}

// TrendSummary captures representative per-architecture summary metrics for release trajectories.
type TrendSummary struct {
	Order        int                         `json:"order"`
	PayloadScope string                      `json:"payload_scope"`
	ByArch       map[string]ArchTrendMetrics `json:"by_arch"`
}

// ArchTrendMetrics stores per-architecture representative KPIs for a single run.
type ArchTrendMetrics struct {
	ArtifactBytes         int64    `json:"artifact_bytes,omitempty"`
	StubBytes             int64    `json:"stub_bytes,omitempty"`
	NativeBytes           int64    `json:"native_bytes,omitempty"`
	ColdMemfdStartupP50Ms *float64 `json:"cold_memfd_startup_p50_ms,omitempty"`
	ColdCacheStartupP50Ms *float64 `json:"cold_cache_startup_p50_ms,omitempty"`
	WarmAutoStartupP50Ms  *float64 `json:"warm_auto_startup_p50_ms,omitempty"`
	MaxRSSMiB             *float64 `json:"max_rss_mib,omitempty"`
	HTTPP50Ms             *float64 `json:"http_p50_ms,omitempty"`
	HTTPP99Ms             *float64 `json:"http_p99_ms,omitempty"`
	HTTPQPS               *float64 `json:"http_qps,omitempty"`
	PassCells             *int     `json:"pass_cells,omitempty"`
	TotalCells            *int     `json:"total_cells,omitempty"`
	FasterParallelCells   *int     `json:"faster_parallel_cells,omitempty"`
}

// ReleaseSource defines one immutable published GitHub Release benchmark evidence archive.
type ReleaseSource struct {
	RunID         string
	Title         string
	ReleaseTag    string
	Order         int
	Commit        string
	BaseCommit    string
	WorkflowRunID string
	Attempt       string
	ArchiveName   string
	URL           string
	ArchiveSHA256 string
	Verdict       string
}

// Options configures catalog generation and verification paths.
type Options struct {
	RepoRoot              string
	StaticBenchmarksDir   string
	DocsBenchmarksDir     string
	RenderedBenchmarksDir string
	ArchiveDir            string
	HTTPClient            *http.Client
	ReleaseSources        []ReleaseSource
}

// DefaultReleaseSources returns the pinned immutable release benchmark archives for v0.3.0-v0.4.1.
func DefaultReleaseSources() []ReleaseSource {
	return []ReleaseSource{
		{
			RunID:         RunIDV041Release,
			Title:         "v0.4.1 Release Server Suite (run 45025185980)",
			ReleaseTag:    "v0.4.1",
			Order:         v041Order,
			Commit:        "118fd760d22db272b9e35883928906a2f1705a56",
			BaseCommit:    "48032c2c6b9b66e0f2148ae023a74466ccd2c391",
			WorkflowRunID: "45025185980",
			Attempt:       "1",
			ArchiveName:   "benchmark-evidence-118fd760d22db272b9e35883928906a2f1705a56-45025185980-1.tar.gz",
			URL: "https://github.com/nodewright/microfat/releases/download/v0.4.1/" +
				"benchmark-evidence-118fd760d22db272b9e35883928906a2f1705a56-45025185980-1.tar.gz",
			ArchiveSHA256: "9f1e707dc554f65ec0e94aa09df87801e56f6a3a40f8083f68a0b3bea5894545",
			Verdict:       "hosted-comparative (publishable=true, release_eligible=false)",
		},
		{
			RunID:         RunIDV040Release,
			Title:         "v0.4.0 Release Server Suite (run 43821212933)",
			ReleaseTag:    "v0.4.0",
			Order:         v040Order,
			Commit:        "48032c2c6b9b66e0f2148ae023a74466ccd2c391",
			BaseCommit:    "94cb9f6ad26c14931ea28e53a8969f09790eff80",
			WorkflowRunID: "43821212933",
			Attempt:       "1",
			ArchiveName:   "benchmark-evidence-48032c2c6b9b66e0f2148ae023a74466ccd2c391-43821212933-1.tar.gz",
			URL: "https://github.com/nodewright/microfat/releases/download/v0.4.0/" +
				"benchmark-evidence-48032c2c6b9b66e0f2148ae023a74466ccd2c391-43821212933-1.tar.gz",
			ArchiveSHA256: "9457abde6c85ddc532fefe850fa6e17d0575c743ae2284003e4f3af478ae1ac3",
			Verdict:       "hosted-comparative (publishable=true, release_eligible=false)",
		},
		{
			RunID:         RunIDV031Release,
			Title:         "v0.3.1 Release Server Suite (run 39881545059)",
			ReleaseTag:    "v0.3.1",
			Order:         v031Order,
			Commit:        "94cb9f6ad26c14931ea28e53a8969f09790eff80",
			BaseCommit:    "d3883d59674eb32351717f6d28744862d1cc45c9",
			WorkflowRunID: "39881545059",
			Attempt:       "1",
			ArchiveName:   "benchmark-evidence-94cb9f6ad26c14931ea28e53a8969f09790eff80-39881545059-1.tar.gz",
			URL: "https://github.com/nodewright/microfat/releases/download/v0.3.1/" +
				"benchmark-evidence-94cb9f6ad26c14931ea28e53a8969f09790eff80-39881545059-1.tar.gz",
			ArchiveSHA256: "b15e6d205721464c3938c75b77930a361e828574a6fdfd5926151dccf056eb8e",
			Verdict:       "hosted-comparative (publishable=true, release_eligible=false)",
		},
		{
			RunID:         RunIDV030Release,
			Title:         "v0.3.0 Release Server Suite (run 38334917565)",
			ReleaseTag:    "v0.3.0",
			Order:         v030Order,
			Commit:        "d3883d59674eb32351717f6d28744862d1cc45c9",
			BaseCommit:    "",
			WorkflowRunID: "38334917565",
			Attempt:       "1",
			ArchiveName:   "benchmark-evidence-d3883d59674eb32351717f6d28744862d1cc45c9-38334917565-1.tar.gz",
			URL: "https://github.com/nodewright/microfat/releases/download/v0.3.0/" +
				"benchmark-evidence-d3883d59674eb32351717f6d28744862d1cc45c9-38334917565-1.tar.gz",
			ArchiveSHA256: "220d25d25640555989211ce03d483776db9e5fa2b16662103b470e6a06b5efeb",
			Verdict:       "hosted-comparative (publishable=true, release_eligible=false)",
		},
	}
}

func resolveOptions(opts Options) (Options, error) {
	root := opts.RepoRoot
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return Options{}, err
	}
	opts.RepoRoot = absRoot
	if opts.StaticBenchmarksDir == "" {
		opts.StaticBenchmarksDir = filepath.Join(absRoot, "site", "static", "data", "benchmarks")
	}
	if opts.DocsBenchmarksDir == "" {
		opts.DocsBenchmarksDir = filepath.Join(absRoot, "docs", "benchmarks")
	}
	if len(opts.ReleaseSources) == 0 {
		opts.ReleaseSources = DefaultReleaseSources()
	}
	return opts, nil
}

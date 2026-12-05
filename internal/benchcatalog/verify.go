package benchcatalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/nodewright/microfat/benchmarks/schema"
)

const (
	v050PairedPrefix = RunIDV050Paired + "/"
	runsDirPrefix    = "runs/"
)

var requiredFilesBySuite = map[string][]string{
	SuiteKindPairedCLIMatrix: {
		"shards",
		"amd64_sizes", "amd64_startup", "amd64_pack", "amd64_envelopes", "amd64_comparisons",
		"arm64_sizes", "arm64_startup", "arm64_pack", "arm64_envelopes", "arm64_comparisons",
	},
	SuiteKindReleaseServerSuite: {
		fileKeySummary, fileKeyComparisons, fileKeyProvenance,
	},
	SuiteKindParallelPackMatrix: {
		fileKeySummary, fileKeyProvenance,
	},
}

// Verify performs offline schema, regular-file, TSV header, and docs/benchmarks parity checks.
func Verify(opts Options) error {
	resolved, err := resolveOptions(opts)
	if err != nil {
		return err
	}
	raw, err := readRegularFileBounded(resolved.StaticBenchmarksDir, "runs.json", maxCatalogFileBytes)
	if err != nil {
		return fmt.Errorf("reading runs.json: %w", err)
	}
	var cat Catalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return fmt.Errorf("%w: decoding runs.json: %w", ErrInvalidCatalog, err)
	}
	if cat.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d (want %d)", ErrInvalidCatalog, cat.SchemaVersion, SchemaVersion)
	}
	if len(cat.Runs) == 0 {
		return fmt.Errorf("%w: runs array must not be empty", ErrInvalidCatalog)
	}

	seenIDs := make(map[string]bool, len(cat.Runs))
	byID := make(map[string]Run, len(cat.Runs))
	for _, run := range cat.Runs {
		if err := validateRunEntry(run, seenIDs, resolved); err != nil {
			return err
		}
		seenIDs[run.RunID] = true
		byID[run.RunID] = run
	}

	if err := verifyV050Parity(byID, resolved); err != nil {
		return err
	}
	return verifyParallelPackParity(byID, resolved)
}

func validateRunEntry(run Run, seenIDs map[string]bool, opts Options) error {
	if run.RunID == "" || seenIDs[run.RunID] {
		return fmt.Errorf("%w: missing or duplicate run_id %q", ErrInvalidCatalog, run.RunID)
	}
	reqKeys, ok := requiredFilesBySuite[run.SuiteKind]
	if !ok {
		return fmt.Errorf("%w: unsupported suite_kind %q for %s", ErrInvalidCatalog, run.SuiteKind, run.RunID)
	}
	if run.Title == "" || run.ReleaseTag == "" || run.Commit == "" || run.WorkflowRunID == "" ||
		run.StartupProtocol == "" || len(run.Architectures) == 0 || run.Verdict == "" {
		return fmt.Errorf("%w: %s is missing required provenance metadata", ErrInvalidCatalog, run.RunID)
	}
	if run.SuiteKind == SuiteKindReleaseServerSuite && !schema.ValidDigest(run.ArchiveSHA256) {
		return fmt.Errorf("%w: %s requires a valid 64-hex archive_sha256", ErrInvalidCatalog, run.RunID)
	}
	if len(run.TrendSummary.ByArch) == 0 {
		return fmt.Errorf("%w: %s missing trend_summary.by_arch", ErrInvalidCatalog, run.RunID)
	}
	for _, k := range reqKeys {
		if strings.TrimSpace(run.Files[k]) == "" {
			return fmt.Errorf("%w: %s missing required files[%q]", ErrInvalidCatalog, run.RunID, k)
		}
	}
	for key, rel := range run.Files {
		if err := verifyCatalogTSV(run.SuiteKind, key, rel, opts); err != nil {
			return fmt.Errorf("%s (%s): %w", run.RunID, key, err)
		}
	}
	return nil
}

func verifyCatalogTSV(suiteKind, key, relPath string, opts Options) error {
	if !schema.SafeReference(relPath) {
		return fmt.Errorf("%w: unsafe file reference %q", ErrUnsafeArchiveEntry, relPath)
	}
	baseDir := opts.StaticBenchmarksDir
	if strings.HasPrefix(relPath, v050PairedPrefix) {
		baseDir = opts.DocsBenchmarksDir
	} else if !strings.HasPrefix(relPath, runsDirPrefix) {
		return fmt.Errorf("%w: TSV reference %q must live under %q or %q",
			ErrInvalidCatalog, relPath, runsDirPrefix, v050PairedPrefix)
	}

	header, _, err := readTSVTable(baseDir, relPath)
	if err != nil {
		return err
	}
	if opts.RenderedBenchmarksDir != "" {
		if _, _, err := readTSVTable(opts.RenderedBenchmarksDir, relPath); err != nil {
			return fmt.Errorf("rendered site check: %w", err)
		}
	}
	return verifyExpectedTSVHeader(suiteKind, key, header)
}

func verifyExpectedTSVHeader(suiteKind, key string, header []string) error {
	var want []string
	switch suiteKind {
	case SuiteKindReleaseServerSuite:
		switch key {
		case fileKeySummary:
			want = ReleaseSummaryHeader
		case fileKeyComparisons:
			want = ReleaseComparisonsHeader
		case fileKeyProvenance:
			want = ReleaseProvenanceHeader
		}
	case SuiteKindParallelPackMatrix:
		switch key {
		case fileKeySummary:
			want = PackSummaryHeader
		case fileKeyProvenance:
			want = PackProvenanceHeader
		}
	}
	if want != nil && !slices.Equal(header, want) {
		return fmt.Errorf("%w: unexpected TSV header %v (want %v)", ErrInvalidCatalog, header, want)
	}
	return nil
}

func verifyV050Parity(byID map[string]Run, opts Options) error {
	actual, ok := byID[RunIDV050Paired]
	if !ok {
		return fmt.Errorf("%w: missing required run %s", ErrParityDrift, RunIDV050Paired)
	}
	expected, err := buildV050PairedRun(opts.DocsBenchmarksDir)
	if err != nil {
		return err
	}
	if actual.Commit != expected.Commit || actual.BaseCommit != expected.BaseCommit ||
		actual.WorkflowRunID != expected.WorkflowRunID || actual.Verdict != expected.Verdict ||
		!reflect.DeepEqual(actual.Kernels, expected.Kernels) ||
		!reflect.DeepEqual(actual.TrendSummary, expected.TrendSummary) {
		return fmt.Errorf("%w: %s metadata or trend_summary drifted from docs/benchmarks/%s",
			ErrParityDrift, RunIDV050Paired, RunIDV050Paired)
	}
	return nil
}

func verifyParallelPackParity(byID map[string]Run, opts Options) error {
	actual, ok := byID[RunIDParallelPack]
	if !ok {
		return fmt.Errorf("%w: missing required run %s", ErrParityDrift, RunIDParallelPack)
	}
	expected, expectedSummary, expectedProv, err := buildParallelPackRun(opts.DocsBenchmarksDir)
	if err != nil {
		return err
	}
	if actual.Commit != expected.Commit || actual.WorkflowRunID != expected.WorkflowRunID ||
		!reflect.DeepEqual(actual.TrendSummary, expected.TrendSummary) {
		return fmt.Errorf("%w: %s metadata or trend_summary drifted from docs/benchmarks/%s",
			ErrParityDrift, RunIDParallelPack, RunIDParallelPack)
	}
	gotSummary, err := readRegularFileBounded(opts.StaticBenchmarksDir, actual.Files[fileKeySummary], maxCatalogFileBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(gotSummary, expectedSummary) {
		return fmt.Errorf("%w: %s drifted from docs/benchmarks/%s/cells.tsv",
			ErrParityDrift, actual.Files[fileKeySummary], RunIDParallelPack)
	}
	gotProv, err := readRegularFileBounded(opts.StaticBenchmarksDir, actual.Files[fileKeyProvenance], maxCatalogFileBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(gotProv, expectedProv) {
		return fmt.Errorf("%w: %s drifted from docs/benchmarks/%s/shards.tsv",
			ErrParityDrift, actual.Files[fileKeyProvenance], RunIDParallelPack)
	}
	return nil
}

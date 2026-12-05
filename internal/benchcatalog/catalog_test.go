package benchcatalog

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testHeadCommit  = "1111111111111111111111111111111111111111"
	testBaseCommit  = "2222222222222222222222222222222222222222"
	testReleaseTag  = "v0.4.1"
	testBundleRaw0  = "bundles/00/raw.json"
	testArchiveName = "a.tar.gz"
)

type tarEntry struct {
	name         string
	typeflag     byte
	linkname     string
	data         []byte
	size         int64
	skipTarClose bool
}

func buildTarGz(t *testing.T, entries []tarEntry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	skipClose := false
	for _, e := range entries {
		sz := e.size
		if sz == 0 && len(e.data) > 0 {
			sz = int64(len(e.data))
		}
		if e.skipTarClose {
			skipClose = true
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Linkname: e.linkname,
			Mode:     0o644,
			Size:     sz,
		}
		if e.typeflag == tar.TypeDir {
			hdr.Mode = 0o755
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if e.typeflag == tar.TypeReg || e.typeflag == tar.TypeRegA {
			_, err := tw.Write(e.data)
			require.NoError(t, err)
		}
	}
	if !skipClose {
		require.NoError(t, tw.Close())
	}
	require.NoError(t, gz.Close())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func syntheticReleaseEntries(t *testing.T, commit, runID string) []tarEntry {
	t.Helper()
	var entries []tarEntry
	var manifest manifestPayload
	manifest.MeasurementRun = runID
	manifest.VerificationRun = runID
	manifest.VerificationSHA = commit

	arches := []string{"amd64", "arm64"}
	workloads := []string{"cpu", "memory", "mixed"}
	iters := []int{4, 32}

	idx := 0
	for _, arch := range arches {
		nativeArt := "native-v3"
		if arch == "arm64" {
			nativeArt = "native-v8.4"
		}
		for _, wl := range workloads {
			for _, it := range iters {
				bundleDir := fmt.Sprintf("bundles/%02d", idx)
				idx++
				manifest.Bundles = append(manifest.Bundles, struct {
					Bundle           string `json:"bundle"`
					Source           string `json:"source"`
					ChecksumManifest string `json:"checksum_manifest"`
				}{
					Bundle:           bundleDir,
					Source:           commit,
					ChecksumManifest: strings.Repeat("a", 64),
				})

				relPct := -2.5
				zero := 0.0
				b := rawBundle{
					SchemaVersion:   "v2",
					ID:              fmt.Sprintf("release-%s-%d", wl, it),
					SourceSHA:       commit,
					Complete:        true,
					ReleaseEligible: false,
					Warnings:        []string{"shared hosted VM"},
					Runner: &schema.RunnerInfo{
						Provider:     "github-hosted",
						Image:        "ubuntu24",
						ImageVersion: "20261116.1",
						RunID:        runID,
						Attempt:      "1",
						Protocol:     startupProtoV2,
					},
					Artifacts: []schema.Artifact{
						{ID: "fat", Bytes: 9500000},
						{ID: "stub", Bytes: 3900000},
						{ID: nativeArt, Bytes: 6800000},
					},
					Configurations: []rawConfig{
						{ID: "head-native-specialized", ArtifactID: nativeArt, Mode: "native", Cache: "", Tuning: "matched"},
						{ID: configHeadMemfd, ArtifactID: "fat", Mode: "memfd", Cache: "absent", Tuning: "matched"},
						{ID: configHeadCold, ArtifactID: "fat", Mode: "cache", Cache: "cold", Tuning: "matched"},
						{ID: configHeadWarm, ArtifactID: "fat", Mode: "cache", Cache: "warm", Tuning: ""},
					},
					Trials: []rawTrial{
						{
							ConfigurationID: "head-native-specialized",
							Outcome:         "ok",
							Metrics: map[string]schema.Measurement{
								metricStartupNS: schema.Measured(10_000_000, "ns", "startup", "test"),
								metricPeakRSS:   schema.Measured(64*1024*1024, "bytes", "lifetime", "test"),
							},
							Load: &rawLoad{
								ActualQPS:          999.5,
								PercentilesSeconds: map[string]float64{"p50": 0.0001, "p99": 0.0002},
							},
						},
						{
							ConfigurationID: configHeadMemfd,
							Outcome:         "ok",
							Metrics: map[string]schema.Measurement{
								metricStartupNS: schema.Measured(30_000_000, "ns", "startup", "test"),
								metricPeakRSS:   schema.Measured(128*1024*1024, "bytes", "lifetime", "test"),
								metricLatP50:    schema.Measured(0.00008, "s", "steady_state", "fortio"),
								metricLatP99:    schema.Measured(0.00015, "s", "steady_state", "fortio"),
								metricQPS:       schema.Measured(999.4, "requests/s", "steady_state", "fortio"),
							},
						},
						{
							ConfigurationID: configHeadMemfd,
							Outcome:         "ok",
							Metrics: map[string]schema.Measurement{
								metricStartupNS: schema.Measured(32_000_000, "ns", "startup", "test"),
								metricPeakRSS:   schema.Measured(130*1024*1024, "bytes", "lifetime", "test"),
								metricLatP50:    schema.Measured(0.00009, "s", "steady_state", "fortio"),
								metricLatP99:    schema.Measured(0.00017, "s", "steady_state", "fortio"),
								metricQPS:       schema.Measured(999.6, "requests/s", "steady_state", "fortio"),
							},
						},
						{
							ConfigurationID: configHeadCold,
							Outcome:         "ok",
							Metrics: map[string]schema.Measurement{
								metricStartupNS: schema.Measured(40_000_000, "ns", "startup", "test"),
								metricPeakRSS:   schema.Measured(128*1024*1024, "bytes", "lifetime", "test"),
							},
						},
						{
							ConfigurationID: configHeadWarm,
							Outcome:         "ok",
							Metrics: map[string]schema.Measurement{
								metricStartupNS: schema.Measured(17_000_000, "ns", "startup", "test"),
								metricPeakRSS:   schema.Measured(64*1024*1024, "bytes", "lifetime", "test"),
							},
						},
					},
					Comparisons: []rawComparison{
						{
							Baseline:        "base-fat-memfd",
							Candidate:       configHeadMemfd,
							Metric:          metricStartupNS,
							Unit:            "ns",
							Pairs:           []any{1, 2},
							Status:          "complete",
							MedianDiff:      -500000,
							RelativePercent: &relPct,
							Low:             -800000,
							High:            -200000,
							Significant:     true,
						},
						{
							Baseline:        "base-fat-memfd",
							Candidate:       configHeadMemfd,
							Metric:          "ignored_sampled_metric",
							Unit:            "bytes",
							Pairs:           []any{1},
							Status:          "complete",
							RelativePercent: &zero,
						},
					},
				}
				b.Environment.Host.Arch = arch
				b.Environment.Host.KernelRelease = "7.0.0-test"
				b.Config.Workload = wl
				b.Config.Iterations = it

				rawBytes, err := json.Marshal(b)
				require.NoError(t, err)
				entries = append(entries, tarEntry{name: bundleDir, typeflag: tar.TypeDir})
				entries = append(entries, tarEntry{name: bundleDir + "/raw.json", typeflag: tar.TypeReg, data: rawBytes})
			}
		}
	}
	manifestBytes, err := json.Marshal(manifest)
	require.NoError(t, err)
	return append([]tarEntry{{name: manifestPathInTar, typeflag: tar.TypeReg, data: manifestBytes}}, entries...)
}

func writeSyntheticDocsBenchmarks(t *testing.T, docsDir string) {
	t.Helper()
	v050Dir := filepath.Join(docsDir, RunIDV050Paired)
	require.NoError(t, os.MkdirAll(filepath.Join(v050Dir, "amd64"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(v050Dir, "arm64"), 0o755))

	shards := strings.Join([]string{
		"suite\tarch\trunner\trun_id\tattempt\tjob_id\thead_commit\tbase_commit\t" +
			"artifact_name\tartifact_id\tarchive_bytes\tarchive_sha256\tverdict\toom_kills\tnotes",
		"v050-paired\tamd64\tubuntu-24.04\t47335809560\t1\t10\t" + testHeadCommit + "\t" +
			testBaseCommit + "\ta\t1\t100\t" + strings.Repeat("1", 64) + "\topt-in\t0\tkernel=7.0.0-aws",
		"v050-paired\tarm64\tubuntu-24.04-arm\t47335809560\t1\t11\t" + testHeadCommit + "\t" +
			testBaseCommit + "\tb\t2\t100\t" + strings.Repeat("2", 64) + "\topt-in\t0\tkernel=7.0.0-azure",
		"compatibility\tamd64\tubuntu-24.04\t47335814974\t1\t12\t" + testHeadCommit + "\t-\t" +
			"c\t3\t100\t" + strings.Repeat("3", 64) + "\tpass\t0\tkernel=7.0.0-aws",
	}, "\n") + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(v050Dir, "shards.tsv"), []byte(shards), 0o644))

	for _, arch := range []string{"amd64", "arm64"} {
		sizes := strings.Join([]string{
			"arm\trevision\tformat\tprofile\tcodec\tdict\tbytes\tstub_bytes\tdict_bytes\tnative_bytes\tsize_ratio",
			"v0.5.0-f2-full-zstd\tv0.5.0\t2\tfull\tzstd\tfalse\t16714720\t307520\t0\t13914272\t1.2013",
		}, "\n") + "\n"
		startup := strings.Join([]string{
			"arm\trevision\tformat\tprofile\tcodec\tdict\tmode\tcount\tmin_ms\tp50_ms\tp95_ms\tp99_ms\tmax_ms\tp50_rss_mib\tmax_rss_mib",
			"v0.5.0-f2-full-zstd\tv0.5.0\t2\tfull\tzstd\tfalse\tcold_memfd\t10\t43.0\t45.520\t46.6\t46.9\t47.0\t32.2\t32.30",
			"v0.5.0-f2-full-zstd\tv0.5.0\t2\tfull\tzstd\tfalse\tcold_cache\t10\t55.0\t57.932\t58.9\t58.9\t59.0\t32.2\t32.30",
			"v0.5.0-f2-full-zstd\tv0.5.0\t2\tfull\tzstd\tfalse\twarm_auto\t10\t14.0\t15.960\t17.2\t17.4\t17.5\t14.5\t14.93",
		}, "\n") + "\n"
		pack := "arm\trevision\tformat\tprofile\tcodec\tdict\tcount\tmin_ms\tp50_ms\tp95_ms\tmax_ms\tp50_rss_mib\tmax_rss_mib\n" +
			"v0.5.0-f2-full-zstd\tv0.5.0\t2\tfull\tzstd\tfalse\t5\t270\t276\t280\t285\t140\t145\n"
		envelopes := "arm\tbudget_mib\tmode\texit_code\tpeak_rss_mib\twall_ms\toom_kills\tsource\terror\n" +
			"v0.5.0-f2-full-zstd\t128\tmemfd\t0\t24.1\t46.0\t0\tcgroup\t\n"
		comps := "family\tbaseline\tcandidate\tmetric\tunit\tpairs\tmedian_diff\trelative_percent\tci_low\tci_high\tsignificant\tstatus\n" +
			"v050-vs-v041\tv0.4.1-f2-full-zstd\tv0.5.0-f2-full-zstd\tbundle_bytes\tbytes\t1\t-3612512\t-17.77\t0\t0\tfalse\tdescriptive\n"
		archDir := filepath.Join(v050Dir, arch)
		require.NoError(t, os.WriteFile(filepath.Join(archDir, "sizes.tsv"), []byte(sizes), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(archDir, "startup.tsv"), []byte(startup), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(archDir, "pack.tsv"), []byte(pack), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(archDir, "envelopes.tsv"), []byte(envelopes), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(archDir, "comparisons.tsv"), []byte(comps), 0o644))
	}

	packDir := filepath.Join(docsDir, RunIDParallelPack)
	require.NoError(t, os.MkdirAll(packDir, 0o755))
	packShards := strings.Join([]string{
		"shard\tdecision\tcomplete_pairs\tmissing_pairs\tfailed_pairs\tdifferent_artifacts\t" +
			"peak_overshoot_pairs\tcells_pass\tcells_inconclusive\tcells_regression\tfallback_cells_pass\t" +
			"parallel_cells_pass\tfaster_cells\tslow_regression_cells\tserial_only_oom_pairs\t" +
			"default_only_oom_pairs\tboth_oom_pairs\tmax_overshoot_bytes\ttimed_out_attempts\t" +
			"uncontrolled_attempts\tarchive_id\tarchive_bytes\tarchive_sha256",
		"parallel-pack-amd64-actionlint-0-43745098495-1\tregression\t1056\t0\t96\t0\t" +
			"39\t33\t10\t5\t22\t11\t11\t0\t0\t0\t96\t4096\t0\t0\t14174633543\t6820229\t" + strings.Repeat("5", 64),
		"parallel-pack-arm64-actionlint-0-43745098495-1\tregression\t1056\t0\t96\t0\t" +
			"36\t30\t14\t4\t19\t11\t11\t0\t0\t0\t96\t8192\t0\t0\t14174854861\t6830772\t" + strings.Repeat("6", 64),
	}, "\n") + "\n"
	packCells := strings.Join([]string{
		"shard\tbinary_profile\tpack_profile\tcpu_budget\tmemory_mib\tdecision\texpected_pairs\t" +
			"complete_pairs\tmissing_pairs\tfailed_pairs\tbaseline_oom_pairs\tdefault_oom_pairs\t" +
			"fallback_pairs\tparallel_pairs\tartifact_mismatches\tmemory_peak_overshoots\t" +
			"median_ratio\tlower_ratio\tupper_ratio\treasons",
		"parallel-pack-amd64-actionlint-0-43745098495-1\tstripped\tlatency\t4\t256\tpass\t" +
			"24\t24\t0\t0\t0\t0\t0\t24\t0\t0\t0.82\t0.77\t0.88\tfaster",
		"parallel-pack-arm64-actionlint-0-43745098495-1\tstripped\tlatency\t4\t256\tpass\t" +
			"24\t24\t0\t0\t0\t0\t0\t24\t0\t0\t0.81\t0.76\t0.87\tfaster",
	}, "\n") + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(packDir, "shards.tsv"), []byte(packShards), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(packDir, "cells.tsv"), []byte(packCells), 0o644))
}

func setupValidCatalog(t *testing.T) (Options, string, string) {
	t.Helper()
	archiveBytes, archiveDigest := buildTarGz(t, syntheticReleaseEntries(t, testHeadCommit, "9001"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archiveBytes)
	}))
	t.Cleanup(srv.Close)

	tmp := t.TempDir()
	docsDir := filepath.Join(tmp, "docs", "benchmarks")
	staticDir := filepath.Join(tmp, "site", "static", "data", "benchmarks")
	writeSyntheticDocsBenchmarks(t, docsDir)

	opts := Options{
		RepoRoot:            tmp,
		DocsBenchmarksDir:   docsDir,
		StaticBenchmarksDir: staticDir,
		HTTPClient:          srv.Client(),
		ReleaseSources: []ReleaseSource{{
			RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
			Commit: testHeadCommit, BaseCommit: testBaseCommit, WorkflowRunID: "9001", Attempt: "1",
			ArchiveName: testArchiveName, URL: srv.URL, ArchiveSHA256: archiveDigest, Verdict: "ok",
		}},
	}
	_, err := GenerateAndWrite(context.Background(), opts)
	require.NoError(t, err)
	return opts, staticDir, docsDir
}

func mutateRunsJSON(t *testing.T, staticDir string, fn func(*Catalog)) {
	t.Helper()
	p := filepath.Join(staticDir, "runs.json")
	raw, err := os.ReadFile(p)
	require.NoError(t, err)
	var cat Catalog
	require.NoError(t, json.Unmarshal(raw, &cat))
	fn(&cat)
	out, err := json.Marshal(cat)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(p, out, 0o644))
}

func TestRepositoryCatalogOfflineVerify(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "..")
	// Handle running from package dir (internal/benchcatalog is 2 levels deep).
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		root = filepath.Join("..", "..")
	}
	require.NoError(t, Verify(Options{RepoRoot: root}))
}

func TestGenerateAndVerifyRoundTrip(t *testing.T) {
	t.Parallel()

	archiveBytes, archiveDigest := buildTarGz(t, syntheticReleaseEntries(t, testHeadCommit, "9001"))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/archive.tar.gz" {
			_, _ = w.Write(archiveBytes)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	docsDir := filepath.Join(tmp, "docs", "benchmarks")
	staticDir := filepath.Join(tmp, "site", "static", "data", "benchmarks")
	writeSyntheticDocsBenchmarks(t, docsDir)

	opts := Options{
		RepoRoot:            tmp,
		DocsBenchmarksDir:   docsDir,
		StaticBenchmarksDir: staticDir,
		HTTPClient:          srv.Client(),
		ReleaseSources: []ReleaseSource{
			{
				RunID:         RunIDV041Release,
				Title:         "v0.4.1 Release Server Suite",
				ReleaseTag:    testReleaseTag,
				Order:         v041Order,
				Commit:        testHeadCommit,
				BaseCommit:    testBaseCommit,
				WorkflowRunID: "9001",
				Attempt:       "1",
				ArchiveName:   "benchmark-evidence-test.tar.gz",
				URL:           srv.URL + "/archive.tar.gz",
				ArchiveSHA256: archiveDigest,
				Verdict:       "hosted-comparative",
			},
		},
	}

	cat, err := Generate(context.Background(), opts)
	require.NoError(t, err)
	require.Equal(t, SchemaVersion, cat.SchemaVersion)
	require.Len(t, cat.Runs, 3)

	cat2, err := GenerateAndWrite(context.Background(), opts)
	require.NoError(t, err)
	require.Len(t, cat2.Runs, 3)

	renderedDir := filepath.Join(tmp, "rendered", "data", "benchmarks")
	require.NoError(t, os.CopyFS(renderedDir, os.DirFS(staticDir)))
	require.NoError(t, os.CopyFS(filepath.Join(renderedDir, RunIDV050Paired), os.DirFS(filepath.Join(docsDir, RunIDV050Paired))))
	opts.RenderedBenchmarksDir = renderedDir
	require.NoError(t, Verify(opts))

	// Local archive cache hit path.
	archiveDir := filepath.Join(tmp, "cache")
	require.NoError(t, os.MkdirAll(archiveDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(archiveDir, "benchmark-evidence-test.tar.gz"), archiveBytes, 0o644))
	opts.ArchiveDir = archiveDir
	opts.HTTPClient = http.DefaultClient
	opts.ReleaseSources[0].URL = "https://127.0.0.1:1/unreachable.tar.gz"
	_, err = Generate(context.Background(), opts)
	require.NoError(t, err)
}

func TestExtractArchiveSecurityAndErrors(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	docsDir := filepath.Join(tmp, "docs", "benchmarks")
	writeSyntheticDocsBenchmarks(t, docsDir)

	baseSource := func(rawURL, digest string) []ReleaseSource {
		return []ReleaseSource{{
			RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
			Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
			ArchiveName: "archive.tar.gz", URL: rawURL, ArchiveSHA256: digest, Verdict: "ok",
		}}
	}

	t.Run("sha256_mismatch", func(t *testing.T) {
		t.Parallel()
		data, _ := buildTarGz(t, syntheticReleaseEntries(t, testHeadCommit, "9001"))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(data)
		}))
		defer srv.Close()

		_, err := Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			HTTPClient:        srv.Client(),
			ReleaseSources:    baseSource(srv.URL, strings.Repeat("0", 64)),
		})
		require.ErrorIs(t, err, ErrIntegrityMismatch)
	})

	t.Run("http_error_status", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "nope", http.StatusNotFound)
		}))
		defer srv.Close()

		_, err := Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			HTTPClient:        srv.Client(),
			ReleaseSources:    baseSource(srv.URL, strings.Repeat("a", 64)),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HTTP 404")
	})

	t.Run("rejects_non_https_without_injected_client", func(t *testing.T) {
		t.Parallel()
		_, err := Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			ReleaseSources:    baseSource("http://example.com/a.tar.gz", strings.Repeat("a", 64)),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must use https")
	})

	t.Run("invalid_url_and_invalid_digest", func(t *testing.T) {
		t.Parallel()
		_, err := Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			ReleaseSources:    baseSource("://bad-url", strings.Repeat("a", 64)),
		})
		require.Error(t, err)

		_, err = Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			ReleaseSources:    baseSource("https://example.com/a.tar.gz", "not-hex"),
		})
		require.ErrorIs(t, err, ErrIntegrityMismatch)
	})

	t.Run("corrupt_gzip_stream", func(t *testing.T) {
		t.Parallel()
		badGzip := []byte("not-gzip-at-all")
		sum := sha256.Sum256(badGzip)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(badGzip)
		}))
		defer srv.Close()

		_, err := Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			HTTPClient:        srv.Client(),
			ReleaseSources:    baseSource(srv.URL, hex.EncodeToString(sum[:])),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "opening gzip stream")
	})

	maliciousEntries := []struct {
		name    string
		entries []tarEntry
		wantErr error
	}{
		{
			name:    "path_traversal",
			entries: []tarEntry{{name: "../evil.json", typeflag: tar.TypeReg, data: []byte("{}")}},
			wantErr: ErrUnsafeArchiveEntry,
		},
		{
			name:    "absolute_path",
			entries: []tarEntry{{name: "/etc/passwd", typeflag: tar.TypeReg, data: []byte("{}")}},
			wantErr: ErrUnsafeArchiveEntry,
		},
		{
			name:    "symlink_rejected",
			entries: []tarEntry{{name: testBundleRaw0, typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}},
			wantErr: ErrUnsafeArchiveEntry,
		},
		{
			name:    "hardlink_rejected",
			entries: []tarEntry{{name: testBundleRaw0, typeflag: tar.TypeLink, linkname: manifestPathInTar}},
			wantErr: ErrUnsafeArchiveEntry,
		},
		{
			name: "duplicate_entry",
			entries: []tarEntry{
				{name: manifestPathInTar, typeflag: tar.TypeReg, data: []byte("{}")},
				{name: manifestPathInTar, typeflag: tar.TypeReg, data: []byte("{}")},
			},
			wantErr: ErrUnsafeArchiveEntry,
		},
		{
			name:    "oversized_member_header",
			entries: []tarEntry{{name: manifestPathInTar, typeflag: tar.TypeReg, size: maxTarMemberBytes + 1, skipTarClose: true}},
			wantErr: ErrUnsafeArchiveEntry,
		},
		{
			name:    "missing_manifest",
			entries: []tarEntry{{name: "other.txt", typeflag: tar.TypeReg, data: []byte("hi")}},
			wantErr: ErrInvalidCatalog,
		},
		{
			name:    "corrupt_manifest_json",
			entries: []tarEntry{{name: manifestPathInTar, typeflag: tar.TypeReg, data: []byte("{bad")}},
		},
		{
			name:    "wrong_bundle_count_in_manifest",
			entries: []tarEntry{{name: manifestPathInTar, typeflag: tar.TypeReg, data: []byte(`{"bundles":[]}`)}},
			wantErr: ErrInvalidCatalog,
		},
	}

	for _, tc := range maliciousEntries {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data, digest := buildTarGz(t, tc.entries)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(data)
			}))
			defer srv.Close()

			_, err := Generate(context.Background(), Options{
				DocsBenchmarksDir: docsDir,
				HTTPClient:        srv.Client(),
				ReleaseSources:    baseSource(srv.URL, digest),
			})
			require.Error(t, err)
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
			}
		})
	}

	t.Run("missing_raw_bundle_and_corrupt_raw_json", func(t *testing.T) {
		t.Parallel()
		entries := syntheticReleaseEntries(t, testHeadCommit, "9001")
		// Drop last raw.json so only 11 bundles exist.
		trimmed := entries[:len(entries)-1]
		data, digest := buildTarGz(t, trimmed)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(data)
		}))
		defer srv.Close()

		_, err := Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			HTTPClient:        srv.Client(),
			ReleaseSources:    baseSource(srv.URL, digest),
		})
		require.ErrorIs(t, err, ErrInvalidCatalog)

		// Corrupt bundles/00/raw.json.
		entries = syntheticReleaseEntries(t, testHeadCommit, "9001")
		for i := range entries {
			if entries[i].name == testBundleRaw0 {
				entries[i].data = []byte("{broken-json")
				entries[i].size = int64(len(entries[i].data))
			}
		}
		data, digest = buildTarGz(t, entries)
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(data)
		}))
		defer srv2.Close()

		_, err = Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			HTTPClient:        srv2.Client(),
			ReleaseSources:    baseSource(srv2.URL, digest),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "decoding "+testBundleRaw0)
	})

	t.Run("bundle_validation_errors", func(t *testing.T) {
		t.Parallel()
		mutateBundle := func(mutate func(*rawBundle)) []tarEntry {
			entries := syntheticReleaseEntries(t, testHeadCommit, "9001")
			for i := range entries {
				if entries[i].name == testBundleRaw0 {
					var b rawBundle
					require.NoError(t, json.Unmarshal(entries[i].data, &b))
					mutate(&b)
					out, err := json.Marshal(&b)
					require.NoError(t, err)
					entries[i].data = out
					entries[i].size = int64(len(out))
				}
			}
			return entries
		}

		cases := []struct {
			name    string
			mutate  func(*rawBundle)
			wantErr error
		}{
			{"wrong_schema", func(b *rawBundle) { b.SchemaVersion = "v1" }, ErrInvalidCatalog},
			{"source_sha_mismatch", func(b *rawBundle) { b.SourceSHA = strings.Repeat("9", 40) }, ErrIntegrityMismatch},
			{"run_id_mismatch", func(b *rawBundle) { b.Runner.RunID = "999999" }, ErrIntegrityMismatch},
			{"missing_arch", func(b *rawBundle) { b.Environment.Host.Arch = "" }, ErrInvalidCatalog},
		}

		for _, tc := range cases {
			entries := mutateBundle(tc.mutate)
			data, digest := buildTarGz(t, entries)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(data)
			}))
			_, err := Generate(context.Background(), Options{
				DocsBenchmarksDir: docsDir,
				HTTPClient:        srv.Client(),
				ReleaseSources:    baseSource(srv.URL, digest),
			})
			srv.Close()
			require.ErrorIs(t, err, tc.wantErr, tc.name)
		}
	})

	t.Run("local_archive_errors", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "archive.tar.gz"), []byte("bad"), 0o644))

		_, err := Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			ArchiveDir:        cacheDir,
			ReleaseSources:    baseSource("https://example.com/a.tar.gz", strings.Repeat("a", 64)),
		})
		require.ErrorIs(t, err, ErrIntegrityMismatch)

		badSrc := baseSource("https://example.com/a.tar.gz", strings.Repeat("a", 64))
		badSrc[0].ArchiveName = "../escape.tar.gz"
		_, err = Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			ArchiveDir:        cacheDir,
			ReleaseSources:    badSrc,
		})
		require.ErrorIs(t, err, ErrUnsafeArchiveEntry)
	})
}

func TestVerifyFailureModes(t *testing.T) {
	t.Parallel()

	t.Run("missing_and_corrupt_runs_json", func(t *testing.T) {
		t.Parallel()
		opts, staticDir, _ := setupValidCatalog(t)
		p := filepath.Join(staticDir, "runs.json")
		require.NoError(t, os.WriteFile(p, []byte("{bad"), 0o644))
		require.ErrorIs(t, Verify(opts), ErrInvalidCatalog)
		require.NoError(t, os.Remove(p))
		require.Error(t, Verify(opts))
	})

	t.Run("catalog_schema_and_entry_validation", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			mutate  func(*Catalog)
			wantErr error
		}{
			{"bad_schema_version", func(c *Catalog) { c.SchemaVersion = 99 }, ErrInvalidCatalog},
			{"empty_runs", func(c *Catalog) { c.Runs = nil }, ErrInvalidCatalog},
			{"duplicate_run_id", func(c *Catalog) { c.Runs = append(c.Runs, c.Runs[0]) }, ErrInvalidCatalog},
			{"unknown_suite_kind", func(c *Catalog) { c.Runs[0].SuiteKind = "bogus" }, ErrInvalidCatalog},
			{"missing_provenance_title", func(c *Catalog) { c.Runs[0].Title = "" }, ErrInvalidCatalog},
			{"bad_release_digest", func(c *Catalog) {
				for i := range c.Runs {
					if c.Runs[i].SuiteKind == SuiteKindReleaseServerSuite {
						c.Runs[i].ArchiveSHA256 = "short"
					}
				}
			}, ErrInvalidCatalog},
			{"missing_trend_by_arch", func(c *Catalog) { c.Runs[0].TrendSummary.ByArch = nil }, ErrInvalidCatalog},
			{"missing_required_file_key", func(c *Catalog) { delete(c.Runs[0].Files, "shards") }, ErrInvalidCatalog},
			{"unsafe_file_reference", func(c *Catalog) { c.Runs[0].Files["shards"] = "../evil.tsv" }, ErrUnsafeArchiveEntry},
			{"invalid_file_prefix", func(c *Catalog) { c.Runs[0].Files["shards"] = "other/shards.tsv" }, ErrInvalidCatalog},
			{"missing_v050_run", func(c *Catalog) {
				var kept []Run
				for _, r := range c.Runs {
					if r.RunID != RunIDV050Paired {
						kept = append(kept, r)
					}
				}
				c.Runs = kept
			}, ErrParityDrift},
			{"missing_parallel_pack_run", func(c *Catalog) {
				var kept []Run
				for _, r := range c.Runs {
					if r.RunID != RunIDParallelPack {
						kept = append(kept, r)
					}
				}
				c.Runs = kept
			}, ErrParityDrift},
			{"v050_parity_drift", func(c *Catalog) {
				for i := range c.Runs {
					if c.Runs[i].RunID == RunIDV050Paired {
						c.Runs[i].Commit = strings.Repeat("f", 40)
					}
				}
			}, ErrParityDrift},
			{"parallel_pack_commit_drift", func(c *Catalog) {
				for i := range c.Runs {
					if c.Runs[i].RunID == RunIDParallelPack {
						c.Runs[i].Commit = strings.Repeat("e", 40)
					}
				}
			}, ErrParityDrift},
		}

		for _, tc := range cases {
			opts, staticDir, _ := setupValidCatalog(t)
			mutateRunsJSON(t, staticDir, tc.mutate)
			require.ErrorIs(t, Verify(opts), tc.wantErr, tc.name)
		}
	})

	t.Run("filesystem_and_tsv_failures", func(t *testing.T) {
		t.Parallel()
		opts, staticDir, _ := setupValidCatalog(t)
		sumPath := filepath.Join(staticDir, "runs", RunIDV041Release, "summary.tsv")
		require.NoError(t, os.Remove(sumPath))
		require.NoError(t, os.Symlink("provenance.tsv", sumPath))
		require.ErrorIs(t, Verify(opts), ErrUnsafeArchiveEntry)

		opts2, staticDir2, _ := setupValidCatalog(t)
		sumPath2 := filepath.Join(staticDir2, "runs", RunIDV041Release, "summary.tsv")
		require.NoError(t, os.WriteFile(sumPath2, []byte("wrong\theader\n1\t2\n"), 0o644))
		require.ErrorIs(t, Verify(opts2), ErrInvalidCatalog)

		opts3, staticDir3, _ := setupValidCatalog(t)
		sumPath3 := filepath.Join(staticDir3, "runs", RunIDV041Release, "summary.tsv")
		require.NoError(t, os.WriteFile(sumPath3, []byte(strings.Join(ReleaseSummaryHeader, "\t")+"\n"), 0o644))
		require.ErrorIs(t, Verify(opts3), ErrInvalidCatalog)

		opts4, staticDir4, _ := setupValidCatalog(t)
		p := filepath.Join(staticDir4, "runs", RunIDParallelPack, "summary.tsv")
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(p, []byte(strings.Replace(string(raw), "faster", "tampered", 1)), 0o644))
		require.ErrorIs(t, Verify(opts4), ErrParityDrift)

		opts5, staticDir5, _ := setupValidCatalog(t)
		pp := filepath.Join(staticDir5, "runs", RunIDParallelPack, "provenance.tsv")
		rawP, err := os.ReadFile(pp)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(pp, []byte(strings.Replace(string(rawP), "\tregression\t", "\tpass\t", 1)), 0o644))
		require.ErrorIs(t, Verify(opts5), ErrParityDrift)

		opts6, staticDir6, _ := setupValidCatalog(t)
		renderedDir := filepath.Join(t.TempDir(), "rendered")
		require.NoError(t, os.CopyFS(renderedDir, os.DirFS(staticDir6)))
		opts6.RenderedBenchmarksDir = renderedDir
		require.Error(t, Verify(opts6))

		opts7, staticDir7, _ := setupValidCatalog(t)
		symBase := filepath.Join(t.TempDir(), "sym-static")
		require.NoError(t, os.Symlink(staticDir7, symBase))
		opts7.StaticBenchmarksDir = symBase
		require.ErrorIs(t, Verify(opts7), ErrUnsafeArchiveEntry)
	})
}

func TestCommittedDatasetsFailureModes(t *testing.T) {
	t.Parallel()

	t.Run("v050_shards_and_trend_errors", func(t *testing.T) {
		t.Parallel()
		docsDir := t.TempDir()
		writeSyntheticDocsBenchmarks(t, docsDir)

		// Missing representative arm in sizes.tsv.
		sizesPath := filepath.Join(docsDir, RunIDV050Paired, "amd64", "sizes.tsv")
		require.NoError(t, os.WriteFile(sizesPath, []byte("arm\tbytes\nstub\t1\n"), 0o644))
		_, err := buildV050PairedRun(docsDir)
		require.ErrorIs(t, err, ErrParityDrift)

		// Bad bytes/stub_bytes/native_bytes integers in sizes.tsv.
		for _, row := range []string{
			v050RepresentativeArm + "\tbad\t1\t1\n",
			v050RepresentativeArm + "\t1\tbad\t1\n",
			v050RepresentativeArm + "\t1\t1\tbad\n",
		} {
			require.NoError(t, os.WriteFile(sizesPath, []byte("arm\tbytes\tstub_bytes\tnative_bytes\n"+row), 0o644))
			_, err = buildV050PairedRun(docsDir)
			require.Error(t, err)
		}

		// Missing startup mode and bad floats in startup.tsv.
		writeSyntheticDocsBenchmarks(t, docsDir)
		startupPath := filepath.Join(docsDir, RunIDV050Paired, "amd64", "startup.tsv")
		require.NoError(t, os.WriteFile(startupPath, []byte(
			"arm\tmode\tp50_ms\tmax_rss_mib\n"+v050RepresentativeArm+"\tcold_memfd\t10.0\t20.0\n"), 0o644))
		_, err = buildV050PairedRun(docsDir)
		require.ErrorIs(t, err, ErrParityDrift)

		require.NoError(t, os.WriteFile(startupPath, []byte(
			"arm\tmode\tp50_ms\tmax_rss_mib\n"+v050RepresentativeArm+"\tcold_memfd\tbad\t20.0\n"), 0o644))
		_, err = buildV050PairedRun(docsDir)
		require.Error(t, err)

		require.NoError(t, os.WriteFile(startupPath, []byte(
			"arm\tmode\tp50_ms\tmax_rss_mib\n"+v050RepresentativeArm+"\tcold_memfd\t10.0\tbad\n"), 0o644))
		_, err = buildV050PairedRun(docsDir)
		require.Error(t, err)

		// Missing v050-paired suite rows in shards.tsv.
		shardsPath := filepath.Join(docsDir, RunIDV050Paired, "shards.tsv")
		require.NoError(t, os.WriteFile(shardsPath, []byte("suite\tarch\ncompatibility\tamd64\n"), 0o644))
		_, err = buildV050PairedRun(docsDir)
		require.ErrorIs(t, err, ErrParityDrift)
		_, err = Generate(context.Background(), Options{DocsBenchmarksDir: docsDir})
		require.ErrorIs(t, err, ErrParityDrift)
	})

	t.Run("parallel_pack_parse_and_write_errors", func(t *testing.T) {
		t.Parallel()
		docsDir := t.TempDir()
		writeSyntheticDocsBenchmarks(t, docsDir)

		shardsPath := filepath.Join(docsDir, RunIDParallelPack, "shards.tsv")
		require.NoError(t, os.WriteFile(shardsPath, []byte("shard\tcells_pass\nbad\t1\n"), 0o644))
		_, _, _, err := buildParallelPackRun(docsDir)
		require.ErrorIs(t, err, ErrInvalidCatalog)

		for _, line := range []string{
			"parallel-pack-amd64-app-0-1-1\tbad\t1\t1\t1\n",
			"parallel-pack-amd64-app-0-1-1\t1\tbad\t1\t1\n",
			"parallel-pack-amd64-app-0-1-1\t1\t1\tbad\t1\n",
			"parallel-pack-amd64-app-0-1-1\t1\t1\t1\tbad\n",
		} {
			require.NoError(t, os.WriteFile(shardsPath, []byte(
				"shard\tcells_pass\tcells_inconclusive\tcells_regression\tfaster_cells\n"+line), 0o644))
			_, _, _, err = buildParallelPackRun(docsDir)
			require.Error(t, err)
		}

		// Bad shard name in cells.tsv.
		writeSyntheticDocsBenchmarks(t, docsDir)
		cellsPath := filepath.Join(docsDir, RunIDParallelPack, "cells.tsv")
		require.NoError(t, os.WriteFile(cellsPath, []byte("shard\tdecision\nbad\tpass\n"), 0o644))
		_, _, _, err = buildParallelPackRun(docsDir)
		require.ErrorIs(t, err, ErrInvalidCatalog)

		// Generate fails if parallel-pack docs fail.
		_, err = Generate(context.Background(), Options{DocsBenchmarksDir: docsDir})
		require.ErrorIs(t, err, ErrInvalidCatalog)
		_, err = GenerateAndWrite(context.Background(), Options{DocsBenchmarksDir: docsDir})
		require.ErrorIs(t, err, ErrInvalidCatalog)

		// writeCatalogArtifact fails when staticDir is an existing regular file.
		fileTarget := filepath.Join(t.TempDir(), "not-a-dir")
		require.NoError(t, os.WriteFile(fileTarget, []byte("x"), 0o644))
		err = writeCatalogArtifact(fileTarget, &generatedArtifact{Files: map[string][]byte{"runs.json": []byte("{}")}})
		require.Error(t, err)

		// readRegularFileBounded rejects directories and path escapes.
		_, err = readRegularFileBounded(docsDir, "../escape", maxCatalogFileBytes)
		require.ErrorIs(t, err, ErrUnsafeArchiveEntry)
		_, err = readRegularFileBounded(docsDir, RunIDParallelPack, maxCatalogFileBytes)
		require.ErrorIs(t, err, ErrUnsafeArchiveEntry)
	})

	t.Run("archive_edge_cases_and_dot_dir", func(t *testing.T) {
		t.Parallel()
		entries := syntheticReleaseEntries(t, testHeadCommit, "9001")
		entries = append([]tarEntry{
			{name: "./", typeflag: tar.TypeDir},
			{name: "bundles/00/extra/raw.json", typeflag: tar.TypeReg, data: []byte("{}")},
		}, entries...)
		data, digest := buildTarGz(t, entries)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(data)
		}))
		defer srv.Close()

		tmp := t.TempDir()
		docsDir := filepath.Join(tmp, "docs", "benchmarks")
		writeSyntheticDocsBenchmarks(t, docsDir)

		// Missing local archive in ArchiveDir falls back to HTTP download.
		emptyCache := filepath.Join(tmp, "empty-cache")
		require.NoError(t, os.MkdirAll(emptyCache, 0o755))
		cat, err := Generate(context.Background(), Options{
			DocsBenchmarksDir: docsDir,
			ArchiveDir:        emptyCache,
			HTTPClient:        srv.Client(),
			ReleaseSources: []ReleaseSource{{
				RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
				Commit: testHeadCommit, BaseCommit: testBaseCommit, WorkflowRunID: "9001", Attempt: "1",
				ArchiveName: "missing.tar.gz", URL: srv.URL, ArchiveSHA256: digest, Verdict: "ok",
			}},
		})
		require.NoError(t, err)
		require.Len(t, cat.Runs, 3)

		// Non-regular directory entry matching ArchiveName is rejected.
		require.NoError(t, os.MkdirAll(filepath.Join(emptyCache, "dir.tar.gz"), 0o755))
		_, err = openLocalVerifiedArchive(emptyCache, ReleaseSource{ArchiveName: "dir.tar.gz", ArchiveSHA256: digest})
		require.ErrorIs(t, err, ErrIntegrityMismatch)
	})
}

func TestHelpersAndDefaults(t *testing.T) {
	t.Parallel()

	sources := DefaultReleaseSources()
	assert.Len(t, sources, 4)
	assert.Equal(t, 0.0, quantileR7Float64(nil, 0.5))
	assert.Equal(t, 5.0, quantileR7Float64([]float64{5.0}, 0.5))
	assert.Equal(t, 1.0, quantileR7Float64([]float64{3.0, 1.0, 2.0}, 0.0))
	assert.Equal(t, 3.0, quantileR7Float64([]float64{3.0, 1.0, 2.0}, 1.0))
	assert.InDelta(t, 2.0, quantileR7Float64([]float64{3.0, 1.0, 2.0}, 0.5), 1e-9)

	assert.Equal(t, intensityHeavy, classifyIntensity(32))
	assert.Equal(t, intensityStd, classifyIntensity(4))
	assert.Equal(t, emptyCellMarker, formatRunnerImage(nil))
	assert.Equal(t, "ubuntu24", formatRunnerImage(&schema.RunnerInfo{Image: "ubuntu24"}))
	assert.Equal(t, int64(0), resolveNativeArtifactBytes(nil, map[string]int64{}))
	assert.Equal(t, "", extractNoteKV("a=1 b=2", "missing"))

	_, _, _, err := parsePackShardName("invalid")
	require.ErrorIs(t, err, ErrInvalidCatalog)

	resolved, err := resolveOptions(Options{})
	require.NoError(t, err)
	assert.NotEmpty(t, resolved.StaticBenchmarksDir)

	// Bounded reader size limit and malformed TSV coverage.
	tmp := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "big.tsv"), []byte("1234567890"), 0o644))
	_, err = readRegularFileBounded(tmp, "big.tsv", 4)
	require.ErrorIs(t, err, ErrInvalidCatalog)

	require.NoError(t, os.WriteFile(filepath.Join(tmp, "badquote.tsv"), []byte("a\tb\n\"unclosed\t1\n"), 0o644))
	_, _, err = readTSVTable(tmp, "badquote.tsv")
	require.Error(t, err)
	_, err = readTSVRecords(tmp, "badquote.tsv")
	require.Error(t, err)

	// Archive size limit & truncated tar stream & negative startup sample.
	var dst bytes.Buffer
	err = copyAndVerifySHA256(&dst, strings.NewReader("1234567890"), strings.Repeat("0", 64), 4)
	require.ErrorIs(t, err, ErrIntegrityMismatch)
	err = copyAndVerifySHA256(&dst, errReader{}, strings.Repeat("0", 64), 10)
	require.Error(t, err)

	// Negative startup sample fails computeConfigSummaryRow.
	entries := syntheticReleaseEntries(t, testHeadCommit, "9001")
	for i := range entries {
		if entries[i].name == testBundleRaw0 {
			var b rawBundle
			require.NoError(t, json.Unmarshal(entries[i].data, &b))
			b.Trials[0].Metrics[metricStartupNS] = schema.Measured(-5, "ns", "startup", "test")
			out, marshalErr := json.Marshal(&b)
			require.NoError(t, marshalErr)
			entries[i].data = out
			entries[i].size = int64(len(out))
		}
	}
	badData, badDigest := buildTarGz(t, entries)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(badData)
	}))
	defer srv.Close()
	docsDir := filepath.Join(tmp, "docs", "benchmarks")
	writeSyntheticDocsBenchmarks(t, docsDir)
	_, err = Generate(context.Background(), Options{
		DocsBenchmarksDir: docsDir,
		HTTPClient:        srv.Client(),
		ReleaseSources: []ReleaseSource{{
			RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
			Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
			ArchiveName: testArchiveName, URL: srv.URL, ArchiveSHA256: badDigest, Verdict: "ok",
		}},
	})
	require.Error(t, err)

	// GenerateAndWrite fails if StaticBenchmarksDir is an existing regular file.
	okData, okDigest := buildTarGz(t, syntheticReleaseEntries(t, testHeadCommit, "9001"))
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(okData)
	}))
	defer srv2.Close()
	fileStatic := filepath.Join(tmp, "static-is-file")
	require.NoError(t, os.WriteFile(fileStatic, []byte("x"), 0o644))
	_, err = GenerateAndWrite(context.Background(), Options{
		DocsBenchmarksDir:   docsDir,
		StaticBenchmarksDir: fileStatic,
		HTTPClient:          srv2.Client(),
		ReleaseSources: []ReleaseSource{{
			RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
			Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
			ArchiveName: testArchiveName, URL: srv2.URL, ArchiveSHA256: okDigest, Verdict: "ok",
		}},
	})
	require.Error(t, err)

	// Truncated tar member triggers readBoundedTarMember error.
	var truncBuf bytes.Buffer
	gz := gzip.NewWriter(&truncBuf)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: manifestPathInTar, Typeflag: tar.TypeReg, Mode: 0o644, Size: 100}))
	_, _ = tw.Write([]byte("short"))
	require.NoError(t, gz.Close())
	_, _, err = readArchivePayloadMembers(bytes.NewReader(truncBuf.Bytes()))
	require.Error(t, err)

	// Bound listener that closes accepted connections immediately triggers an HTTP client error
	// without releasing the ephemeral port to sibling parallel tests.
	eofLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	eofDone := make(chan struct{})
	go func() {
		defer close(eofDone)
		for {
			conn, acceptErr := eofLn.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, err = Generate(context.Background(), Options{
		DocsBenchmarksDir: docsDir,
		HTTPClient:        http.DefaultClient,
		ReleaseSources: []ReleaseSource{{
			RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
			Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
			ArchiveName: testArchiveName, URL: "http://" + eofLn.Addr().String() + "/archive.tar.gz",
			ArchiveSHA256: strings.Repeat("f", 64), Verdict: "ok",
		}},
	})
	_ = eofLn.Close()
	<-eofDone
	require.Error(t, err)

	// ArchiveDir as regular file fails os.OpenRoot.
	_, err = openLocalVerifiedArchive(fileStatic, ReleaseSource{ArchiveName: testArchiveName, ArchiveSHA256: okDigest})
	require.Error(t, err)

	// writeFileAtomic fails when target is an existing directory.
	dirTarget := filepath.Join(tmp, "existing-dir")
	require.NoError(t, os.MkdirAll(dirTarget, 0o755))
	require.Error(t, writeFileAtomic(dirTarget, []byte("data")))

	// Verify detects missing docs/benchmarks/parallel-pack-43745098495/shards.tsv.
	vOpts, vStatic, vDocs := setupValidCatalog(t)
	require.NoError(t, os.Remove(filepath.Join(vDocs, RunIDParallelPack, "shards.tsv")))
	require.Error(t, Verify(vOpts))

	// Direct parity helpers cover error paths when static/docs files disappear.
	require.Error(t, verifyV050Parity(map[string]Run{RunIDV050Paired: {RunID: RunIDV050Paired}}, vOpts))
	packExpected, _, _, packErr := buildParallelPackRun(docsDir)
	require.NoError(t, packErr)
	packExpected.Files[fileKeySummary] = "runs/missing/summary.tsv"
	require.Error(t, verifyParallelPackParity(map[string]Run{RunIDParallelPack: packExpected},
		Options{DocsBenchmarksDir: docsDir, StaticBenchmarksDir: vStatic}))
	packExpected.Files[fileKeySummary] = "runs/" + RunIDParallelPack + "/summary.tsv"
	packExpected.Files[fileKeyProvenance] = "runs/missing/provenance.tsv"
	require.Error(t, verifyParallelPackParity(map[string]Run{RunIDParallelPack: packExpected},
		Options{DocsBenchmarksDir: docsDir, StaticBenchmarksDir: vStatic}))

	// writeCatalogArtifact fails when a parent subdir path is a regular file, and writeFileAtomic fails on 0o500 dir.
	badStatic := filepath.Join(tmp, "bad-static")
	require.NoError(t, os.MkdirAll(badStatic, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(badStatic, "runs"), []byte("file"), 0o644))
	require.Error(t, writeCatalogArtifact(badStatic, &generatedArtifact{Files: map[string][]byte{"runs/a/summary.tsv": []byte("x")}}))

	roDir := filepath.Join(tmp, "ro-dir")
	require.NoError(t, os.MkdirAll(roDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
	require.Error(t, writeFileAtomic(filepath.Join(roDir, "out.json"), []byte("x")))

	// Missing cells.tsv, sizes.tsv, startup.tsv, shards.tsv & symlinked runs.json.
	require.NoError(t, os.Remove(filepath.Join(docsDir, RunIDParallelPack, "cells.tsv")))
	_, _, _, err = buildParallelPackRun(docsDir)
	require.Error(t, err)
	require.NoError(t, os.Remove(filepath.Join(docsDir, RunIDV050Paired, "arm64", "sizes.tsv")))
	_, err = buildV050PairedRun(docsDir)
	require.Error(t, err)
	writeSyntheticDocsBenchmarks(t, docsDir)
	require.NoError(t, os.Remove(filepath.Join(docsDir, RunIDV050Paired, "arm64", "startup.tsv")))
	_, err = buildV050PairedRun(docsDir)
	require.Error(t, err)
	require.NoError(t, os.Remove(filepath.Join(docsDir, RunIDV050Paired, "shards.tsv")))
	_, err = buildV050PairedRun(docsDir)
	require.Error(t, err)
	require.NoError(t, os.Remove(filepath.Join(vStatic, "runs.json")))
	require.NoError(t, os.Symlink("other.json", filepath.Join(vStatic, "runs.json")))
	require.ErrorIs(t, Verify(vOpts), ErrUnsafeArchiveEntry)

	// Control char in URL fails http.NewRequestWithContext.
	_, _, err = acquireVerifiedArchive(context.Background(), ReleaseSource{
		URL:           "https://example.com/\x7f",
		ArchiveSHA256: okDigest,
	}, Options{HTTPClient: http.DefaultClient})
	require.Error(t, err)

	// TypeRegA entry is accepted in tar archives.
	regAEntries := syntheticReleaseEntries(t, testHeadCommit, "9001")
	regAEntries = append(regAEntries, tarEntry{name: "extra.txt", typeflag: tar.TypeRegA, data: []byte("ok")})
	regAData, regADigest := buildTarGz(t, regAEntries)
	srvRegA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(regAData)
	}))
	defer srvRegA.Close()
	writeSyntheticDocsBenchmarks(t, docsDir)
	_, err = Generate(context.Background(), Options{
		DocsBenchmarksDir: docsDir,
		HTTPClient:        srvRegA.Client(),
		ReleaseSources: []ReleaseSource{{
			RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
			Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
			ArchiveName: testArchiveName, URL: srvRegA.URL, ArchiveSHA256: regADigest, Verdict: "ok",
		}},
	})
	require.NoError(t, err)
}

func TestCoverageEdgeCases(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	docsDir := filepath.Join(tmp, "docs", "benchmarks")
	writeSyntheticDocsBenchmarks(t, docsDir)

	// 1. Tie-breaker in run sorting when two ReleaseSources share the same Order.
	entries := syntheticReleaseEntries(t, testHeadCommit, "9001")
	data, digest := buildTarGz(t, entries)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	cat, err := Generate(context.Background(), Options{
		DocsBenchmarksDir: docsDir,
		HTTPClient:        srv.Client(),
		ReleaseSources: []ReleaseSource{
			{
				RunID: "z-run", Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
				Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
				ArchiveName: testArchiveName, URL: srv.URL, ArchiveSHA256: digest, Verdict: "ok",
			},
			{
				RunID: "a-run", Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
				Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
				ArchiveName: testArchiveName, URL: srv.URL, ArchiveSHA256: digest, Verdict: "ok",
			},
		},
	})
	require.NoError(t, err)
	require.Len(t, cat.Runs, 4)

	// 2. writeCatalogArtifact fails inside writeFileAtomic when target path is an existing directory.
	dirClashStatic := filepath.Join(tmp, "dir-clash-static")
	require.NoError(t, os.MkdirAll(filepath.Join(dirClashStatic, "runs.json"), 0o755))
	_, err = GenerateAndWrite(context.Background(), Options{
		DocsBenchmarksDir:   docsDir,
		StaticBenchmarksDir: dirClashStatic,
		HTTPClient:          srv.Client(),
		ReleaseSources: []ReleaseSource{{
			RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
			Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
			ArchiveName: testArchiveName, URL: srv.URL, ArchiveSHA256: digest, Verdict: "ok",
		}},
	})
	require.Error(t, err)

	// 3. readRegularFileBounded fails root.Open on 0o000 file after ensureNoSymlinks Lstat succeeds.
	unreadable := filepath.Join(tmp, "unreadable.tsv")
	require.NoError(t, os.WriteFile(unreadable, []byte("a\tb\n1\t2\n"), 0o000))
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o644) })
	_, err = readRegularFileBounded(tmp, "unreadable.tsv", maxCatalogFileBytes)
	require.Error(t, err)

	// 4. Invalid tar header inside valid gzip stream.
	var badTarGz bytes.Buffer
	gzBadTar := gzip.NewWriter(&badTarGz)
	_, _ = gzBadTar.Write(bytes.Repeat([]byte("X"), 512))
	require.NoError(t, gzBadTar.Close())
	_, _, err = readArchivePayloadMembers(bytes.NewReader(badTarGz.Bytes()))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading tar header")

	// 5. Truncated bundle raw.json after valid verified-manifest.json.
	var truncRawGz bytes.Buffer
	gzTrunc := gzip.NewWriter(&truncRawGz)
	twTrunc := tar.NewWriter(gzTrunc)
	manifestBytes := []byte(`{"bundles":[{}]}`)
	require.NoError(t, twTrunc.WriteHeader(&tar.Header{
		Name: manifestPathInTar, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(manifestBytes)),
	}))
	_, err = twTrunc.Write(manifestBytes)
	require.NoError(t, err)
	require.NoError(t, twTrunc.WriteHeader(&tar.Header{
		Name: testBundleRaw0, Typeflag: tar.TypeReg, Mode: 0o644, Size: 100,
	}))
	_, _ = twTrunc.Write([]byte("{short"))
	require.NoError(t, gzTrunc.Close())
	_, _, err = readArchivePayloadMembers(bytes.NewReader(truncRawGz.Bytes()))
	require.Error(t, err)

	// 6. readBoundedTarMember size mismatch when stream ends cleanly early.
	_, err = readBoundedTarMember(strings.NewReader("abc"), 10, "x")
	require.ErrorIs(t, err, ErrUnsafeArchiveEntry)

	// 7. quantileR7Float64 high-precision boundary clamping.
	assert.InDelta(t, 4.0, quantileR7Float64([]float64{1, 2, 3, 4}, math.Nextafter(1.0, 0.0)), 1e-12)

	// 8. verifyV050Parity returns error when docs/benchmarks is missing.
	require.Error(t, verifyV050Parity(
		map[string]Run{RunIDV050Paired: {RunID: RunIDV050Paired}},
		Options{DocsBenchmarksDir: filepath.Join(tmp, "missing-docs")},
	))

	// 9. http.NewRequestWithContext error on nil context.
	var nilCtx context.Context
	_, _, err = acquireVerifiedArchive(nilCtx, ReleaseSource{
		URL:           "https://example.com/archive.tar.gz",
		ArchiveSHA256: digest,
	}, Options{HTTPClient: srv.Client()})
	require.Error(t, err)

	// 10. Bounded read detects file that grows/reads beyond Stat().Size() (e.g., /proc/version on Linux).
	if info, statErr := os.Stat("/proc/version"); statErr == nil && info.Mode().IsRegular() && info.Size() == 0 {
		_, err = readRegularFileBounded("/proc", "version", 4)
		require.ErrorIs(t, err, ErrInvalidCatalog)
	}
}

func TestNonParallelOSEnvironmentErrors(t *testing.T) {
	// 1. acquireVerifiedArchive fails os.CreateTemp when TMPDIR points to a non-existent directory.
	tmp := t.TempDir()
	docsDir := filepath.Join(tmp, "docs", "benchmarks")
	writeSyntheticDocsBenchmarks(t, docsDir)

	entries := syntheticReleaseEntries(t, testHeadCommit, "9001")
	data, digest := buildTarGz(t, entries)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	t.Setenv("TMPDIR", filepath.Join(tmp, "nonexistent-tmpdir"))
	_, err := Generate(context.Background(), Options{
		DocsBenchmarksDir: docsDir,
		HTTPClient:        srv.Client(),
		ReleaseSources: []ReleaseSource{{
			RunID: RunIDV041Release, Title: testReleaseTag, ReleaseTag: testReleaseTag, Order: v041Order,
			Commit: testHeadCommit, WorkflowRunID: "9001", Attempt: "1",
			ArchiveName: testArchiveName, URL: srv.URL, ArchiveSHA256: digest, Verdict: "ok",
		}},
	})
	require.Error(t, err)

	// 2. Deleted current working directory triggers resolveOptions / ensureNoSymlinks errors.
	origWD, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	deadDir := filepath.Join(tmp, "dead-wd")
	require.NoError(t, os.MkdirAll(deadDir, 0o755))
	require.NoError(t, os.Chdir(deadDir))
	require.NoError(t, os.Remove(deadDir))

	_, err = resolveOptions(Options{})
	require.Error(t, err)
	_, err = Generate(context.Background(), Options{})
	require.Error(t, err)
	_, err = GenerateAndWrite(context.Background(), Options{})
	require.Error(t, err)
	require.Error(t, Verify(Options{}))
	require.Error(t, ensureNoSymlinks(".", "runs.json"))
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, fmt.Errorf("read boom") }

package benchcatalog

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nodewright/microfat/benchmarks/analysis"
	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/nodewright/microfat/internal/tlsclient"
)

const (
	pctMedian       = 0.50
	heavyIterations = 32
	emptyCellMarker = "-"
	configHeadMemfd = "head-fat-memfd"
	configHeadCold  = "head-fat-cache-cold"
	configHeadWarm  = "head-fat-cache-warm"
	workloadMixed   = "mixed"
	intensityStd    = "standard"
	intensityHeavy  = "heavy"
	metricStartupNS = "startup_ns"
	metricPeakRSS   = "peak_rss_bytes"
	metricArtifact  = "artifact_bytes"
	metricLatP50    = "latency_p50"
	metricLatP99    = "latency_p99"
	metricQPS       = "throughput_qps"
	artifactFatID   = "fat"
	artifactStubID  = "stub"
)

var releaseComparisonMetrics = map[string]bool{
	metricArtifact:          true,
	metricStartupNS:         true,
	metricPeakRSS:           true,
	metricLatP50:            true,
	"latency_p95":           true,
	metricLatP99:            true,
	"latency_p99.9":         true,
	metricQPS:               true,
	"packaging_ratio":       true,
	"extraction_peak_bytes": true,
}

type manifestPayload struct {
	MeasurementRun  string `json:"measurement_run_id"`
	VerificationRun string `json:"verification_run_id"`
	VerificationSHA string `json:"verification_source_sha"`
	Bundles         []struct {
		Bundle           string `json:"bundle"`
		Source           string `json:"source"`
		ChecksumManifest string `json:"checksum_manifest"`
	} `json:"bundles"`
}

type rawBundle struct {
	SchemaVersion   string               `json:"schema_version"`
	ID              string               `json:"id"`
	SourceSHA       string               `json:"source_sha"`
	Complete        bool                 `json:"complete"`
	ReleaseEligible bool                 `json:"release_eligible"`
	Warnings        []string             `json:"warnings"`
	Runner          *schema.RunnerInfo   `json:"runner"`
	Artifacts       []schema.Artifact    `json:"artifacts"`
	Configurations  []rawConfig          `json:"configurations"`
	Trials          []rawTrial           `json:"trials"`
	Comparisons     []rawComparison      `json:"comparisons"`
	Environment     rawEnvironmentHeader `json:"environment"`
	Config          rawBenchConfig       `json:"config"`
}

type rawConfig struct {
	ID         string `json:"id"`
	ArtifactID string `json:"artifact_id"`
	Mode       string `json:"mode"`
	Cache      string `json:"cache"`
	Tuning     string `json:"tuning"`
}

type rawTrial struct {
	ConfigurationID string                        `json:"configuration_id"`
	Outcome         string                        `json:"outcome"`
	Metrics         map[string]schema.Measurement `json:"metrics"`
	Load            *rawLoad                      `json:"load"`
}

type rawLoad struct {
	ActualQPS          float64            `json:"actual_qps"`
	PercentilesSeconds map[string]float64 `json:"percentiles_seconds"`
}

type rawComparison struct {
	Baseline        string   `json:"baseline"`
	Candidate       string   `json:"candidate"`
	Metric          string   `json:"metric"`
	Unit            string   `json:"unit"`
	Pairs           []any    `json:"pairs"`
	Status          string   `json:"status"`
	MedianDiff      float64  `json:"median_difference"`
	RelativePercent *float64 `json:"median_paired_percent"`
	Low             float64  `json:"ci_low"`
	High            float64  `json:"ci_high"`
	Significant     bool     `json:"significant"`
}

type rawEnvironmentHeader struct {
	Host struct {
		Arch          string `json:"arch"`
		KernelRelease string `json:"kernel_release"`
	} `json:"host"`
}

type rawBenchConfig struct {
	Workload   string `json:"workload"`
	Iterations int    `json:"iterations"`
}

type extractedRelease struct {
	Run        Run
	SummaryTSV []byte
	CompTSV    []byte
	ProvTSV    []byte
}

func extractReleaseSource(ctx context.Context, src ReleaseSource, opts Options) (*extractedRelease, error) {
	if !schema.ValidDigest(src.ArchiveSHA256) {
		return nil, fmt.Errorf("%w: invalid pinned archive digest for %s", ErrIntegrityMismatch, src.RunID)
	}
	archiveFile, cleanup, err := acquireVerifiedArchive(ctx, src, opts)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	manifestBytes, bundleBytes, err := readArchivePayloadMembers(archiveFile)
	if err != nil {
		return nil, err
	}

	var manifest manifestPayload
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", manifestPathInTar, err)
	}
	if len(manifest.Bundles) != expectedReleaseBundles {
		return nil, fmt.Errorf("%w: %s expected %d bundles, got %d",
			ErrInvalidCatalog, src.RunID, expectedReleaseBundles, len(manifest.Bundles))
	}

	return buildReleaseTables(src, &manifest, bundleBytes)
}

func acquireVerifiedArchive(ctx context.Context, src ReleaseSource, opts Options) (*os.File, func(), error) {
	if opts.ArchiveDir != "" {
		f, err := openLocalVerifiedArchive(opts.ArchiveDir, src)
		if err == nil {
			return f, func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, func() {}, err
		}
	}

	client := opts.HTTPClient
	requireHTTPS := client == nil
	if client == nil {
		client = &http.Client{
			Transport: tlsclient.NewTransport(),
			Timeout:   defaultDownloadTimeout,
		}
	}
	parsedURL, err := url.Parse(src.URL)
	if err != nil || parsedURL.Host == "" {
		return nil, func() {}, fmt.Errorf("invalid release archive URL %q", src.URL)
	}
	if requireHTTPS && !strings.EqualFold(parsedURL.Scheme, "https") {
		return nil, func() {}, fmt.Errorf("release archive URL %q must use https", src.URL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return nil, func() {}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, func() {}, fmt.Errorf("downloading %s: %w", src.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, func() {}, fmt.Errorf("downloading %s: unexpected HTTP %d", src.URL, resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "benchcatalog-*.tar.gz")
	if err != nil {
		return nil, func() {}, err
	}
	cleanup := func() {
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
	}

	if err := copyAndVerifySHA256(tmp, resp.Body, src.ArchiveSHA256, maxArchiveBytes); err != nil {
		cleanup()
		return nil, func() {}, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, func() {}, err
	}
	return tmp, cleanup, nil
}

func openLocalVerifiedArchive(dir string, src ReleaseSource) (*os.File, error) {
	if !schema.SafeReference(src.ArchiveName) || strings.Contains(src.ArchiveName, "/") {
		return nil, fmt.Errorf("%w: invalid archive filename %q", ErrUnsafeArchiveEntry, src.ArchiveName)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(src.ArchiveName)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxArchiveBytes {
		_ = f.Close()
		return nil, fmt.Errorf("%w: local archive %s is not a bounded regular file", ErrIntegrityMismatch, src.ArchiveName)
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxArchiveBytes+1))
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if n > maxArchiveBytes {
		_ = f.Close()
		return nil, fmt.Errorf("%w: local archive %s exceeds max size", ErrIntegrityMismatch, src.ArchiveName)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != src.ArchiveSHA256 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s sha256=%s want=%s", ErrIntegrityMismatch, src.ArchiveName, got, src.ArchiveSHA256)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func copyAndVerifySHA256(dst io.Writer, src io.Reader, wantSHA256 string, limit int64) error {
	h := sha256.New()
	limited := io.LimitReader(src, limit+1)
	n, err := io.Copy(io.MultiWriter(dst, h), limited)
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("%w: archive exceeds %d byte limit", ErrIntegrityMismatch, limit)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA256 {
		return fmt.Errorf("%w: archive sha256=%s want=%s", ErrIntegrityMismatch, got, wantSHA256)
	}
	return nil
}

func readArchivePayloadMembers(r io.Reader) ([]byte, map[string][]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil, fmt.Errorf("opening gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	seen := make(map[string]bool)
	var manifestBytes []byte
	rawBundles := make(map[string][]byte)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("reading tar header: %w", err)
		}
		name, isDir, err := validateTarHeader(hdr, seen)
		if err != nil {
			return nil, nil, err
		}
		if isDir {
			continue
		}
		if name == manifestPathInTar {
			data, err := readBoundedTarMember(tr, hdr.Size, name)
			if err != nil {
				return nil, nil, err
			}
			manifestBytes = data
			continue
		}
		if bundleID, ok := matchBundleRawJSON(name); ok {
			data, err := readBoundedTarMember(tr, hdr.Size, name)
			if err != nil {
				return nil, nil, err
			}
			rawBundles[bundleID] = data
		}
	}

	if len(manifestBytes) == 0 {
		return nil, nil, fmt.Errorf("%w: missing %s", ErrInvalidCatalog, manifestPathInTar)
	}
	return manifestBytes, rawBundles, nil
}

func validateTarHeader(hdr *tar.Header, seen map[string]bool) (string, bool, error) {
	if hdr.Size < 0 || hdr.Size > maxTarMemberBytes {
		return "", false, fmt.Errorf("%w: tar member %q size %d out of bounds", ErrUnsafeArchiveEntry, hdr.Name, hdr.Size)
	}
	rawName := strings.TrimSuffix(hdr.Name, "/")
	if rawName == "." && hdr.Typeflag == tar.TypeDir {
		return ".", true, nil
	}
	if !schema.SafeReference(rawName) {
		return "", false, fmt.Errorf("%w: unsafe tar path %q", ErrUnsafeArchiveEntry, hdr.Name)
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		return rawName, true, nil
	case tar.TypeReg, tar.TypeRegA:
		if seen[rawName] {
			return "", false, fmt.Errorf("%w: duplicate tar file %q", ErrUnsafeArchiveEntry, rawName)
		}
		seen[rawName] = true
		return rawName, false, nil
	default:
		return "", false, fmt.Errorf("%w: disallowed tar entry type %q for %q",
			ErrUnsafeArchiveEntry, string(hdr.Typeflag), hdr.Name)
	}
}

func matchBundleRawJSON(name string) (string, bool) {
	if !strings.HasPrefix(name, "bundles/") || !strings.HasSuffix(name, "/raw.json") {
		return "", false
	}
	parts := strings.Split(name, "/")
	const bundleRawParts = 3
	if len(parts) != bundleRawParts || parts[1] == "" {
		return "", false
	}
	return path.Join(parts[0], parts[1]), true
}

func readBoundedTarMember(r io.Reader, size int64, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxTarMemberBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading tar member %s: %w", name, err)
	}
	if int64(len(data)) > maxTarMemberBytes || int64(len(data)) != size {
		return nil, fmt.Errorf("%w: tar member %s size mismatch", ErrUnsafeArchiveEntry, name)
	}
	return data, nil
}

func buildReleaseTables(src ReleaseSource, manifest *manifestPayload, rawBundles map[string][]byte) (*extractedRelease, error) {
	bundleKeys := make([]string, 0, len(rawBundles))
	for k := range rawBundles {
		bundleKeys = append(bundleKeys, k)
	}
	sort.Strings(bundleKeys)
	if len(bundleKeys) != expectedReleaseBundles {
		return nil, fmt.Errorf("%w: %s expected %d raw.json bundles, got %d",
			ErrInvalidCatalog, src.RunID, expectedReleaseBundles, len(bundleKeys))
	}

	var summaryRows, compRows, provRows [][]string
	kernels := make(map[string]string)
	archSet := make(map[string]bool)
	runnerClasses := make(map[string]bool)
	protocol := startupProtoV2
	trendByArch := make(map[string]ArchTrendMetrics)

	for idx, bundleID := range bundleKeys {
		var b rawBundle
		if err := json.Unmarshal(rawBundles[bundleID], &b); err != nil {
			return nil, fmt.Errorf("decoding %s/raw.json: %w", bundleID, err)
		}
		if err := validateReleaseBundle(src, bundleID, &b); err != nil {
			return nil, err
		}

		arch := b.Environment.Host.Arch
		workload := b.Config.Workload
		intensity := classifyIntensity(b.Config.Iterations)
		kernel := b.Environment.Host.KernelRelease
		archSet[arch] = true
		if kernels[arch] == "" {
			kernels[arch] = kernel
		}

		runnerImage := formatRunnerImage(b.Runner)
		if b.Runner != nil && b.Runner.Image != "" {
			runnerClasses[b.Runner.Image] = true
		}
		if b.Runner != nil && b.Runner.Protocol != "" {
			protocol = b.Runner.Protocol
		}

		checksumManifest := ""
		if idx < len(manifest.Bundles) {
			checksumManifest = manifest.Bundles[idx].ChecksumManifest
		}
		provRows = append(provRows, []string{
			bundleID, arch, workload, intensity, b.SourceSHA, checksumManifest,
			src.WorkflowRunID, src.Attempt, strconv.FormatBool(b.Complete),
			strconv.FormatBool(b.ReleaseEligible), sanitizeCell(strings.Join(b.Warnings, "; ")),
		})

		sRows, trendMetric, err := summarizeBundleConfigs(bundleID, arch, workload, intensity, runnerImage, kernel, protocol, &b)
		if err != nil {
			return nil, err
		}
		summaryRows = append(summaryRows, sRows...)
		compRows = append(compRows, extractBundleComparisons(bundleID, arch, workload, intensity, &b)...)

		if workload == workloadMixed && intensity == intensityStd {
			trendByArch[arch] = trendMetric
		}
	}

	return assembleReleaseResult(src, kernels, archSet, runnerClasses, protocol, trendByArch, summaryRows, compRows, provRows)
}

func validateReleaseBundle(src ReleaseSource, bundleID string, b *rawBundle) error {
	if b.SchemaVersion != schema.VersionV2 {
		return fmt.Errorf("%w: %s %s schema_version=%q", ErrInvalidCatalog, src.RunID, bundleID, b.SchemaVersion)
	}
	if b.SourceSHA != src.Commit {
		return fmt.Errorf("%w: %s %s source_sha=%s want=%s", ErrIntegrityMismatch, src.RunID, bundleID, b.SourceSHA, src.Commit)
	}
	if b.Runner != nil && b.Runner.RunID != "" && b.Runner.RunID != src.WorkflowRunID {
		return fmt.Errorf("%w: %s %s run_id=%s want=%s",
			ErrIntegrityMismatch, src.RunID, bundleID, b.Runner.RunID, src.WorkflowRunID)
	}
	if b.Environment.Host.Arch == "" || b.Config.Workload == "" {
		return fmt.Errorf("%w: %s %s missing arch or workload", ErrInvalidCatalog, src.RunID, bundleID)
	}
	return nil
}

func summarizeBundleConfigs(
	bundleID, arch, workload, intensity, runnerImage, kernel, protocol string, b *rawBundle,
) ([][]string, ArchTrendMetrics, error) {
	artifactBytes := make(map[string]int64, len(b.Artifacts))
	for _, a := range b.Artifacts {
		artifactBytes[a.ID] = a.Bytes
	}

	trialsByCfg := make(map[string][]rawTrial, len(b.Configurations))
	for _, t := range b.Trials {
		if t.Outcome == schema.OutcomeOK {
			trialsByCfg[t.ConfigurationID] = append(trialsByCfg[t.ConfigurationID], t)
		}
	}

	var rows [][]string
	trend := ArchTrendMetrics{
		ArtifactBytes: artifactBytes[artifactFatID],
		StubBytes:     artifactBytes[artifactStubID],
		NativeBytes:   resolveNativeArtifactBytes(b.Configurations, artifactBytes),
	}

	for _, cfg := range b.Configurations {
		trials := trialsByCfg[cfg.ID]
		artBytes := artifactBytes[cfg.ArtifactID]
		row, metrics, err := computeConfigSummaryRow(
			bundleID, arch, workload, intensity, cfg, artBytes, trials, runnerImage, kernel, protocol,
		)
		if err != nil {
			return nil, ArchTrendMetrics{}, err
		}
		rows = append(rows, row)
		assignTrendConfig(&trend, cfg.ID, metrics)
	}
	return rows, trend, nil
}

type configMetrics struct {
	startupP50 float64
	maxRSSMiB  float64
	httpP50Ms  float64
	httpP99Ms  float64
	httpQPS    float64
}

func computeConfigSummaryRow(
	bundleID, arch, workload, intensity string, cfg rawConfig, artBytes int64,
	trials []rawTrial, runnerImage, kernel, protocol string,
) ([]string, configMetrics, error) {
	var startupNS []int64
	var maxRSSBytes float64
	var httpP50s, httpP99s, httpQPSs []float64

	for _, t := range trials {
		if m, ok := t.Metrics[metricStartupNS]; ok && m.Value != nil {
			startupNS = append(startupNS, int64(math.Round(*m.Value)))
		}
		if m, ok := t.Metrics[metricPeakRSS]; ok && m.Value != nil && *m.Value > maxRSSBytes {
			maxRSSBytes = *m.Value
		}
		if m, ok := t.Metrics[metricLatP50]; ok && m.Value != nil {
			httpP50s = append(httpP50s, *m.Value*msPerSecond)
		} else if t.Load != nil {
			if p50, ok := t.Load.PercentilesSeconds["p50"]; ok {
				httpP50s = append(httpP50s, p50*msPerSecond)
			}
		}
		if m, ok := t.Metrics[metricLatP99]; ok && m.Value != nil {
			httpP99s = append(httpP99s, *m.Value*msPerSecond)
		} else if t.Load != nil {
			if p99, ok := t.Load.PercentilesSeconds["p99"]; ok {
				httpP99s = append(httpP99s, p99*msPerSecond)
			}
		}
		if m, ok := t.Metrics[metricQPS]; ok && m.Value != nil {
			httpQPSs = append(httpQPSs, *m.Value)
		} else if t.Load != nil && t.Load.ActualQPS > 0 {
			httpQPSs = append(httpQPSs, t.Load.ActualQPS)
		}
	}

	var p50Ms, p95Ms, p99Ms float64
	if len(startupNS) > 0 {
		stats, err := analysis.ComputeAnalysis(startupNS, 0, 1)
		if err != nil {
			return nil, configMetrics{}, fmt.Errorf("computing startup quantiles for %s/%s: %w", bundleID, cfg.ID, err)
		}
		p50Ms = stats.PercentilesNs["p50"] / nsPerMillisecond
		p95Ms = stats.PercentilesNs["p95"] / nsPerMillisecond
		p99Ms = stats.PercentilesNs["p99"] / nsPerMillisecond
	}

	maxRSSMiB := maxRSSBytes / bytesPerMiB
	httpP50Ms := quantileR7Float64(httpP50s, pctMedian)
	httpP99Ms := quantileR7Float64(httpP99s, pctMedian)
	httpQPS := quantileR7Float64(httpQPSs, pctMedian)

	cache := cfg.Cache
	if cache == "" {
		cache = emptyCellMarker
	}
	tuning := cfg.Tuning
	if tuning == "" {
		tuning = emptyCellMarker
	}

	row := []string{
		bundleID, arch, workload, intensity, cfg.ID, cfg.Mode, cache, tuning,
		strconv.FormatInt(artBytes, 10), strconv.Itoa(len(trials)),
		fmtFloat3(p50Ms), fmtFloat3(p95Ms), fmtFloat3(p99Ms),
		fmtFloat2(maxRSSMiB), fmtFloat3(httpP50Ms), fmtFloat3(httpP99Ms), fmtFloat2(httpQPS),
		runnerImage, kernel, protocol,
	}
	return row, configMetrics{
		startupP50: round3(p50Ms),
		maxRSSMiB:  round2(maxRSSMiB),
		httpP50Ms:  round3(httpP50Ms),
		httpP99Ms:  round3(httpP99Ms),
		httpQPS:    round2(httpQPS),
	}, nil
}

func assignTrendConfig(trend *ArchTrendMetrics, cfgID string, m configMetrics) {
	switch cfgID {
	case configHeadMemfd:
		trend.ColdMemfdStartupP50Ms = floatPtr(m.startupP50)
		trend.MaxRSSMiB = floatPtr(m.maxRSSMiB)
		trend.HTTPP50Ms = floatPtr(m.httpP50Ms)
		trend.HTTPP99Ms = floatPtr(m.httpP99Ms)
		trend.HTTPQPS = floatPtr(m.httpQPS)
	case configHeadCold:
		trend.ColdCacheStartupP50Ms = floatPtr(m.startupP50)
	case configHeadWarm:
		trend.WarmAutoStartupP50Ms = floatPtr(m.startupP50)
	}
}

func extractBundleComparisons(bundleID, arch, workload, intensity string, b *rawBundle) [][]string {
	var rows [][]string
	for _, c := range b.Comparisons {
		if !releaseComparisonMetrics[c.Metric] {
			continue
		}
		relPct := ""
		if c.RelativePercent != nil && schema.Finite(*c.RelativePercent) {
			relPct = fmtFloat3(*c.RelativePercent)
		}
		rows = append(rows, []string{
			bundleID, arch, workload, intensity, c.Baseline, c.Candidate, c.Metric, c.Unit,
			strconv.Itoa(len(c.Pairs)), fmtFloat3(c.MedianDiff), relPct,
			fmtFloat3(c.Low), fmtFloat3(c.High), strconv.FormatBool(c.Significant), c.Status,
		})
	}
	return rows
}

func assembleReleaseResult(
	src ReleaseSource,
	kernels map[string]string,
	archSet map[string]bool,
	runnerClasses map[string]bool,
	protocol string,
	trendByArch map[string]ArchTrendMetrics,
	summaryRows, compRows, provRows [][]string,
) (*extractedRelease, error) {
	arches := sortedKeys(archSet)
	runners := sortedKeys(runnerClasses)
	runnerDesc := "github-hosted"
	if len(runners) > 0 {
		runnerDesc = "github-hosted (" + strings.Join(runners, ", ") + ")"
	}

	summaryTSV := encodeTSV(ReleaseSummaryHeader, summaryRows)
	compTSV := encodeTSV(ReleaseComparisonsHeader, compRows)
	provTSV := encodeTSV(ReleaseProvenanceHeader, provRows)

	run := Run{
		RunID:            src.RunID,
		Title:            src.Title,
		SuiteKind:        SuiteKindReleaseServerSuite,
		ReleaseTag:       src.ReleaseTag,
		IsPrePublication: false,
		Commit:           src.Commit,
		BaseCommit:       src.BaseCommit,
		WorkflowRunID:    src.WorkflowRunID,
		WorkflowAttempt:  src.Attempt,
		StartupProtocol:  protocol,
		Workload:         "fortio HTTP server (mixed, cpu, memory; standard & heavy)",
		RunnerClass:      runnerDesc,
		Kernels:          kernels,
		Architectures:    arches,
		ArchiveSHA256:    src.ArchiveSHA256,
		Verdict:          src.Verdict,
		Files: map[string]string{
			fileKeySummary:     path.Join("runs", src.RunID, "summary.tsv"),
			fileKeyComparisons: path.Join("runs", src.RunID, "comparisons.tsv"),
			fileKeyProvenance:  path.Join("runs", src.RunID, "provenance.tsv"),
		},
		TrendSummary: TrendSummary{
			Order:        src.Order,
			PayloadScope: "server-fortio-zstd-full-f2",
			ByArch:       trendByArch,
		},
	}

	return &extractedRelease{
		Run:        run,
		SummaryTSV: summaryTSV,
		CompTSV:    compTSV,
		ProvTSV:    provTSV,
	}, nil
}

func encodeTSV(header []string, rows [][]string) []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Comma = '\t'
	_ = w.Write(header)
	for _, r := range rows {
		_ = w.Write(r)
	}
	w.Flush()
	return buf.Bytes()
}

// quantileR7Float64 matches Hyndman & Fan Method 7 (benchmarks/analysis linearInterpolationR7).
func quantileR7Float64(values []float64, p float64) float64 {
	n := len(values)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return values[0]
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	if p <= 0 {
		return sorted[0]
	}
	if p >= 1 {
		return sorted[n-1]
	}
	r := p * float64(n-1)
	i := int(math.Floor(r))
	if i >= n-1 {
		return sorted[n-1]
	}
	f := r - float64(i)
	return sorted[i] + f*(sorted[i+1]-sorted[i])
}

func classifyIntensity(iterations int) string {
	if iterations >= heavyIterations {
		return intensityHeavy
	}
	return intensityStd
}

func formatRunnerImage(r *schema.RunnerInfo) string {
	if r == nil || r.Image == "" {
		return emptyCellMarker
	}
	if r.ImageVersion == "" {
		return r.Image
	}
	return r.Image + "@" + r.ImageVersion
}

func sanitizeCell(s string) string {
	return strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(strings.TrimSpace(s))
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fmtFloat2(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }
func fmtFloat3(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }

func round2(v float64) float64 {
	const scale = 100.0
	return math.Round(v*scale) / scale
}

func round3(v float64) float64 {
	const scale = 1000.0
	return math.Round(v*scale) / scale
}

func floatPtr(v float64) *float64 { return &v }

func resolveNativeArtifactBytes(configs []rawConfig, artifactBytes map[string]int64) int64 {
	for _, wantID := range []string{"head-native-specialized", "head-native-generic"} {
		for _, cfg := range configs {
			if cfg.ID == wantID {
				if b := artifactBytes[cfg.ArtifactID]; b > 0 {
					return b
				}
			}
		}
	}
	return 0
}

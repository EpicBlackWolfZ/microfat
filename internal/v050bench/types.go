// Package v050bench collects paired size, startup latency, peak RSS, memory-envelope,
// and Pack cost measurements comparing v0.5.0 Format v2/v3 Rust stubs against v0.4.1 Go stubs.
package v050bench

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/nodewright/microfat/internal/format"
)

const (
	// SchemaVersion identifies the v050bench JSON report schema.
	SchemaVersion = "v1"
	// ArmIDNative is the identifier of the un-wrapped selected native ELF control arm.
	ArmIDNative = "native-selected"

	// RevisionCurrent identifies the candidate v0.5.0 revision.
	RevisionCurrent = "v0.5.0"
	// RevisionBaseline identifies the v0.4.1 baseline revision.
	RevisionBaseline = "v0.4.1"

	// ProfileFull identifies the full troubleshooting launcher profile.
	ProfileFull = "full"
	// ProfileMinimal identifies the default minimal launcher profile.
	ProfileMinimal = "minimal"
	// ProfileNative identifies the native non-fat control arm.
	ProfileNative = "native"

	// CodecNone selects uncompressed variant payloads or blocks.
	CodecNone = "none"
	// CodecLZ4 selects LZ4 compression.
	CodecLZ4 = "lz4"
	// CodecZstd selects Zstandard compression.
	CodecZstd = "zstd"

	// ModeColdMemfd executes a fat binary with MICROFAT_EXEC_MODE=memfd against an empty cache.
	ModeColdMemfd = "cold_memfd"
	// ModeColdCache executes a fat binary with MICROFAT_EXEC_MODE=cache against an empty cache.
	ModeColdCache = "cold_cache"
	// ModeWarmAuto executes a fat binary with MICROFAT_EXEC_MODE=auto against a pre-warmed cache.
	ModeWarmAuto = "warm_auto"
	// ModeMemfd selects explicit memfd mode inside constrained memory envelopes.
	ModeMemfd = "memfd"
	// ModeCache selects explicit cache mode inside constrained memory envelopes.
	ModeCache = "cache"
	// ModeNative executes the unwrapped selected native ELF control binary.
	ModeNative = "native"

	// FamilyV3VsV2 compares Format v3 against Format v2 within v0.5.0.
	FamilyV3VsV2 = "v3-vs-v2"
	// FamilyV050VsV041 compares v0.5.0 arms against v0.4.1 Format v2 arms.
	FamilyV050VsV041 = "v050-vs-v041"
	// FamilyVsNative compares fat arms against the native selected ELF control.
	FamilyVsNative = "vs-native"

	// DecisionDefaultCandidate indicates Format v3 satisfies ADR-0014 promotion criteria cleanly.
	DecisionDefaultCandidate = "default-candidate"
	// DecisionOptIn indicates Format v2 should remain default while Format v3 ships opt-in.
	DecisionOptIn = "opt-in"
	// DecisionInconclusive indicates paired observations were insufficient for significance.
	DecisionInconclusive = "inconclusive"

	// DefaultStartupBlocks sets the default block count for paired startup measurements.
	DefaultStartupBlocks = 10
	// DefaultPackBlocks sets the default block count for paired Pack measurements.
	DefaultPackBlocks = 5
	// DefaultWorkloadPkg sets the default multi-variant Go CLI payload packaged in benchmarks.
	DefaultWorkloadPkg = "./cmd/microfat"

	// DefaultBudgetLowMiB is the 128 MiB container memory envelope.
	DefaultBudgetLowMiB = 128
	// DefaultBudgetMidMiB is the 256 MiB container memory envelope.
	DefaultBudgetMidMiB = 256
	// DefaultBudgetHighMiB is the 512 MiB container memory envelope.
	DefaultBudgetHighMiB = 512
	// DefaultBudgetUnbounded represents unconstrained memory observation.
	DefaultBudgetUnbounded = 0

	archAMD64     = "amd64"
	archARM64     = "arm64"
	bytesPerMiB   = 1024 * 1024
	nanoPerMS     = 1e6
	percentScale  = 100.0
	quantileP50   = 0.50
	quantileP95   = 0.95
	quantileP99   = 0.99
	dirPerm       = 0o700
	filePerm      = 0o600
	execPerm      = 0o755
	buildTimeout  = 10 * time.Minute
	packTimeout   = 2 * time.Minute
	runTimeout    = 30 * time.Second
	pcgStreamSeed = uint64(0x9e3779b97f4a7c15)

	directionLowerBetter   = "lower_is_better"
	adrSizeWinThreshold    = -5.0
	adrRegressionMaxPct    = 5.0
	cgroupOOMEventMetric   = "memory.events/oom"
	cgroupOOMKillMetric    = "memory.events/oom_kill"
	sourceCgroupPeak       = "cgroup"
	sourceTrampolineRusage = "wait4_trampoline"
)

// Config controls a paired v0.5.0 qualification benchmark campaign.
type Config struct {
	RepoRoot         string    `json:"repo_root"`
	BaseRepo         string    `json:"base_repo,omitempty"`
	OutputDir        string    `json:"output_dir"`
	Arch             string    `json:"arch"`
	Revision         string    `json:"revision"`
	BaseRevision     string    `json:"base_revision,omitempty"`
	CgroupRoot       string    `json:"cgroup_root,omitempty"`
	WorkloadPkg      string    `json:"workload_pkg"`
	WorkloadArgs     []string  `json:"workload_args"`
	Seed             uint64    `json:"seed"`
	StartupBlocks    int       `json:"startup_blocks"`
	PackBlocks       int       `json:"pack_blocks"`
	MemoryBudgetsMiB []int     `json:"memory_budgets_mib"`
	Formats          []int     `json:"formats"`
	Profiles         []string  `json:"profiles"`
	Codecs           []string  `json:"codecs"`
	GoBinary         string    `json:"go_binary,omitempty"`
	CargoBinary      string    `json:"cargo_binary,omitempty"`
	HelperBinary     string    `json:"helper_binary,omitempty"`
	LogWriter        io.Writer `json:"-"`
}

// DefaultConfig returns validated baseline defaults for the active host architecture.
func DefaultConfig() Config {
	return Config{
		Arch:             runtime.GOARCH,
		Revision:         RevisionCurrent,
		WorkloadPkg:      DefaultWorkloadPkg,
		WorkloadArgs:     []string{"detect", "--json"},
		Seed:             1,
		StartupBlocks:    DefaultStartupBlocks,
		PackBlocks:       DefaultPackBlocks,
		MemoryBudgetsMiB: []int{DefaultBudgetLowMiB, DefaultBudgetMidMiB, DefaultBudgetHighMiB, DefaultBudgetUnbounded},
		Formats:          []int{format.FormatVersion2, format.FormatVersion3},
		Profiles:         []string{ProfileFull, ProfileMinimal},
		Codecs:           []string{CodecNone, CodecLZ4, CodecZstd},
		GoBinary:         "go",
		CargoBinary:      "cargo",
		LogWriter:        os.Stderr,
	}
}

// ApplyDefaults populates zero-valued fields from DefaultConfig without clobbering caller choices.
func (c *Config) ApplyDefaults() {
	def := DefaultConfig()
	if c.Arch == "" {
		c.Arch = def.Arch
	}
	if c.Revision == "" {
		c.Revision = def.Revision
	}
	if c.BaseRepo != "" && c.BaseRevision == "" {
		c.BaseRevision = RevisionBaseline
	}
	if c.WorkloadPkg == "" {
		c.WorkloadPkg = def.WorkloadPkg
	}
	if len(c.WorkloadArgs) == 0 {
		c.WorkloadArgs = def.WorkloadArgs
	}
	if c.Seed == 0 {
		c.Seed = def.Seed
	}
	if c.StartupBlocks == 0 {
		c.StartupBlocks = def.StartupBlocks
	}
	if c.PackBlocks == 0 {
		c.PackBlocks = def.PackBlocks
	}
	if c.MemoryBudgetsMiB == nil {
		c.MemoryBudgetsMiB = def.MemoryBudgetsMiB
	}
	if len(c.Formats) == 0 {
		c.Formats = def.Formats
	}
	if len(c.Profiles) == 0 {
		c.Profiles = def.Profiles
	}
	if len(c.Codecs) == 0 {
		c.Codecs = def.Codecs
	}
	if c.GoBinary == "" {
		c.GoBinary = def.GoBinary
	}
	if c.CargoBinary == "" {
		c.CargoBinary = def.CargoBinary
	}
	if c.LogWriter == nil {
		c.LogWriter = def.LogWriter
	}
}

// Validate checks configuration invariants before building or running trials.
func (c Config) Validate() error {
	if strings.TrimSpace(c.RepoRoot) == "" || strings.TrimSpace(c.OutputDir) == "" {
		return errors.New("repo_root and output_dir are required")
	}
	if c.Arch != archAMD64 && c.Arch != archARM64 {
		return fmt.Errorf("unsupported architecture %q", c.Arch)
	}
	if c.StartupBlocks < 1 || c.PackBlocks < 1 {
		return errors.New("startup_blocks and pack_blocks must be positive")
	}
	if len(c.Formats) == 0 || len(c.Profiles) == 0 || len(c.Codecs) == 0 {
		return errors.New("formats, profiles and codecs must be non-empty")
	}
	for _, version := range c.Formats {
		if version != format.FormatVersion2 && version != format.FormatVersion3 {
			return fmt.Errorf("unsupported format version %d", version)
		}
	}
	for _, profile := range c.Profiles {
		if profile != ProfileFull && profile != ProfileMinimal {
			return fmt.Errorf("unsupported profile %q", profile)
		}
	}
	for _, codecName := range c.Codecs {
		if codecName != CodecNone && codecName != CodecLZ4 && codecName != CodecZstd {
			return fmt.Errorf("unsupported codec %q", codecName)
		}
	}
	if slices.ContainsFunc(c.MemoryBudgetsMiB, func(mib int) bool { return mib < 0 }) {
		return errors.New("memory_budgets_mib entries must be nonnegative")
	}
	return nil
}

// Arm identifies a single benchmark configuration cell across revision, format, profile, codec, and dictionary.
type Arm struct {
	ID         string `json:"id"`
	Revision   string `json:"revision"`
	Format     int    `json:"format"`
	Profile    string `json:"profile"`
	Codec      string `json:"codec"`
	Dictionary bool   `json:"dictionary"`
	NativeOnly bool   `json:"native_only,omitempty"`
}

// ArtifactMeta records immutable size and checksum metadata for one packed or native binary.
type ArtifactMeta struct {
	ArmID          string `json:"arm_id"`
	SHA256         string `json:"sha256"`
	Bytes          int64  `json:"bytes"`
	StubBytes      int64  `json:"stub_bytes,omitempty"`
	DictionarySize int64  `json:"dictionary_size,omitempty"`
	VariantCount   int    `json:"variant_count"`
}

// QuantileSummary holds descriptive sample distribution quantiles.
type QuantileSummary struct {
	Count int     `json:"count"`
	Min   float64 `json:"min"`
	Mean  float64 `json:"mean"`
	P50   float64 `json:"p50"`
	P95   float64 `json:"p95"`
	P99   float64 `json:"p99"`
	Max   float64 `json:"max"`
}

// PackObservation records one Pack execution block for a fat arm.
type PackObservation struct {
	ArmID       string `json:"arm_id"`
	Block       int    `json:"block"`
	Order       int    `json:"order"`
	WallNS      int64  `json:"wall_ns"`
	PeakRSSByte int64  `json:"peak_rss_bytes"`
	PeakSource  string `json:"peak_source"`
	OutputBytes int64  `json:"output_bytes"`
	ExitCode    int    `json:"exit_code"`
	OOMEvents   int64  `json:"oom_events"`
	OOMKills    int64  `json:"oom_kills"`
	Error       string `json:"error,omitempty"`
}

// StartupObservation records one startup execution inside a paired block and mode.
type StartupObservation struct {
	ArmID       string `json:"arm_id"`
	Mode        string `json:"mode"`
	Block       int    `json:"block"`
	Order       int    `json:"order"`
	WallNS      int64  `json:"wall_ns"`
	PeakRSSByte int64  `json:"peak_rss_bytes"`
	PeakSource  string `json:"peak_source"`
	ExitCode    int    `json:"exit_code"`
	Error       string `json:"error,omitempty"`
}

// EnvelopeObservation records execution under a constrained memory budget (or unconstrained 0 MiB).
type EnvelopeObservation struct {
	ArmID       string `json:"arm_id"`
	BudgetMiB   int    `json:"budget_mib"`
	Mode        string `json:"mode"`
	Enforced    bool   `json:"enforced"`
	WallNS      int64  `json:"wall_ns"`
	PeakRSSByte int64  `json:"peak_rss_bytes"`
	PeakSource  string `json:"peak_source"`
	ExitCode    int    `json:"exit_code"`
	OOMEvents   int64  `json:"oom_events"`
	OOMKills    int64  `json:"oom_kills"`
	Error       string `json:"error,omitempty"`
}

// ArmSummary aggregates measurements for one arm.
type ArmSummary struct {
	Arm       Arm                        `json:"arm"`
	Artifact  ArtifactMeta               `json:"artifact"`
	SizeRatio float64                    `json:"size_ratio"`
	Startup   map[string]QuantileSummary `json:"startup_ns"`
	PeakRSS   map[string]QuantileSummary `json:"peak_rss_bytes"`
	PackTime  *QuantileSummary           `json:"pack_ns,omitempty"`
	PackRSS   *QuantileSummary           `json:"pack_rss_bytes,omitempty"`
}

// PairedComparison tags a statistical comparison with its family and endpoints.
type PairedComparison struct {
	Family string            `json:"family"`
	Result schema.Comparison `json:"result"`
}

// ADR0014MetricDelta summarizes median v3-vs-v2 shift across v0.5.0 arms for one metric.
type ADR0014MetricDelta struct {
	Metric             string  `json:"metric"`
	Unit               string  `json:"unit"`
	Pairs              int     `json:"pairs"`
	SignificantWin     int     `json:"significant_win"`
	SignificantRegress int     `json:"significant_regress"`
	MedianPercentDelta float64 `json:"median_percent_delta"`
}

// ADR0014Decision records the evidence-based recommendation for Format v3 default status.
type ADR0014Decision struct {
	Recommendation string               `json:"recommendation"`
	Basis          string               `json:"basis"`
	V3OOMKills     int                  `json:"v3_oom_kills"`
	V2OOMKills     int                  `json:"v2_oom_kills"`
	Deltas         []ADR0014MetricDelta `json:"deltas"`
	Rationale      []string             `json:"rationale"`
}

// EnvironmentInfo captures host execution context.
type EnvironmentInfo struct {
	GOOS          string   `json:"goos"`
	GOARCH        string   `json:"goarch"`
	GoVersion     string   `json:"go_version"`
	Kernel        string   `json:"kernel"`
	HostLevel     string   `json:"host_level"`
	SelectedLevel string   `json:"selected_level"`
	VariantLevels []string `json:"variant_levels"`
	PageSize      int      `json:"page_size"`
	CgroupRoot    string   `json:"cgroup_root,omitempty"`
	CgroupActive  bool     `json:"cgroup_active"`
}

// Report is the complete output schema persisted by v050-bench.
type Report struct {
	SchemaVersion string                `json:"schema_version"`
	GeneratedAt   string                `json:"generated_at"`
	Config        Config                `json:"config"`
	Environment   EnvironmentInfo       `json:"environment"`
	HeadCommit    string                `json:"head_commit"`
	BaseCommit    string                `json:"base_commit,omitempty"`
	NativeBytes   int64                 `json:"native_bytes"`
	Arms          []ArmSummary          `json:"arms"`
	Packs         []PackObservation     `json:"pack_observations"`
	Startups      []StartupObservation  `json:"startup_observations"`
	Envelopes     []EnvelopeObservation `json:"envelope_observations"`
	Comparisons   []PairedComparison    `json:"comparisons"`
	ADR0014       ADR0014Decision       `json:"adr0014"`
}

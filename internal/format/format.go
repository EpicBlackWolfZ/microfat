// Package format defines the microfat binary trailer, index structure, integrity verification,
// and serialization logic.
package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/EpicBlackWolfZ/microfat/internal/microarch"
)

// Constants for binary layout and verification.
const (
	// MagicString identifies a microfat-enabled fat executable.
	MagicString = "\x00\xFA\x7FMICRO"

	// TrailerSize is the fixed size of the trailer at EOF:
	// 8 bytes IndexOffset + 8 bytes IndexSize + 32 bytes IndexSHA256 + 8 bytes Magic.
	TrailerSize = 56

	// OffsetLen is length in bytes of uint64 fields in trailer.
	OffsetLen = 8

	// SizeLen is length in bytes of uint64 size fields in trailer.
	SizeLen = 8

	// HashLen is the byte length of SHA-256 checksums.
	HashLen = 32

	// MagicLen is the length of magic string in bytes.
	MagicLen = 8

	// IndexMagicV2 is the 4-byte magic signature at the start of Format v2 binary indices.
	IndexMagicV2 = "\x00\xFAM2"

	// FormatVersion1 identifies the removed legacy JSON manifest format (rejected since v0.4.0).
	FormatVersion1 = 1

	// FormatVersion2 is the reflection-free compact binary index table format.
	FormatVersion2 = 2

	// FormatVersionCurrent is the default format version used for new fat binaries.
	FormatVersionCurrent = FormatVersion2

	// MaxIndexSize is the maximum allowable index table size (1 MB).
	MaxIndexSize = 1024 * 1024

	// Environment variable names for telemetry and control.
	EnvSelectedVariant           = "MICROFAT_SELECTED_VARIANT"
	EnvHostArch                  = "MICROFAT_HOST_ARCH"
	EnvHostLevel                 = "MICROFAT_HOST_LEVEL"
	EnvExecMode                  = "MICROFAT_EXEC_MODE"
	EnvDispatchMode              = "MICROFAT_DISPATCH_MODE"
	EnvSelectedSHA256            = "MICROFAT_SELECTED_SHA256"
	EnvSelectedSize              = "MICROFAT_SELECTED_SIZE"
	EnvCgroupVersion             = "MICROFAT_CGROUP_VERSION"
	EnvCgroupGOMEMLIMIT          = "MICROFAT_CGROUP_GOMEMLIMIT"
	EnvCgroupGOMAXPROCS          = "MICROFAT_CGROUP_GOMAXPROCS"
	EnvCgroupLimitBytes          = "MICROFAT_CGROUP_LIMIT_BYTES"
	EnvCgroupHighBytes           = "MICROFAT_CGROUP_HIGH_BYTES"
	EnvCgroupEffectiveLimitBytes = "MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES"
	EnvCgroupCPUs                = "MICROFAT_CGROUP_CPUS"
	EnvCgroupGOGC                = "MICROFAT_CGROUP_GOGC"
	EnvCgroupGOGCSkippedReason   = "MICROFAT_CGROUP_GOGC_SKIPPED_REASON"
	EnvCgroupGCProfile           = "MICROFAT_CGROUP_GC_PROFILE"
	EnvDebug                     = "MICROFAT_DEBUG"
	EnvLog                       = "MICROFAT_LOG"
	EnvAutotune                  = "MICROFAT_AUTOTUNE"
	EnvCPUPolicy                 = "MICROFAT_CPU_POLICY"
	EnvDryRun                    = "MICROFAT_DRY_RUN"
	EnvMemRatio                  = "MICROFAT_MEM_RATIO"
	EnvGCProfile                 = "MICROFAT_GC_PROFILE"
	EnvLiveHeapEstimate          = "MICROFAT_LIVE_HEAP_ESTIMATE"
	EnvForceLevel                = "MICROFAT_FORCE_LEVEL"
	EnvMaxLevel                  = "MICROFAT_MAX_LEVEL"
	EnvDisableVariants           = "MICROFAT_DISABLE_VARIANTS"
	EnvPolicy                    = "MICROFAT_POLICY"
	EnvAVX512DownclockProtection = "MICROFAT_AVX512_DOWNCLOCK_PROTECTION"
	EnvCacheDir                  = "MICROFAT_CACHE_DIR"
	EnvVerifyCache               = "MICROFAT_VERIFY_CACHE"
	EnvPolicyApplied             = "MICROFAT_POLICY_APPLIED"
	EnvOverrideReason            = "MICROFAT_OVERRIDE_REASON"

	// EnvOriginalExe specifies the informational asset-resolution hint indicating the
	// original fat binary path prior to memfd/cache execution.
	//
	// Security boundary: This variable is strictly an informational asset-resolution hint
	// for locating neighboring filesystem resources (configurations, plugins, static assets,
	// sibling CLI binaries). It is propagated via the process environment and must NOT be used
	// by applications or libraries as a cryptographic identity, access-control token, or
	// trusted binary origin.
	EnvOriginalExe = "MICROFAT_ORIGINAL_EXE"

	// Execution modes.
	ExecModeAuto  = "auto"
	ExecModeMemfd = "memfd"
	ExecModeCache = "cache"

	// Telemetry event types.
	EventDispatch = "dispatch"
	EventError    = "dispatch_error"
	EventPrewarm  = "prewarm"

	// File permissions.
	PrivateCacheDirMode = 0o700
	PrivateExecMode     = 0o700
)

var userHomeDirFunc = os.UserHomeDir

// Standard error definitions for binary format parsing and execution.
var (
	ErrInvalidMagic        = errors.New("invalid microfat magic bytes at EOF")
	ErrTrailerRead         = errors.New("reading binary trailer")
	ErrUnsupportedVersion  = errors.New("unsupported microfat format version")
	ErrIndexCorrupted      = errors.New("index SHA-256 checksum mismatch")
	ErrTruncatedIndex      = errors.New("truncated index data")
	ErrDictionaryCorrupted = errors.New("shared dictionary SHA-256 checksum mismatch")
	ErrPayloadCorrupted    = errors.New("variant payload SHA-256 checksum mismatch")
	ErrInvalidChecksum     = errors.New("invalid sha256 checksum format")
	ErrNoVariantsSpecified = errors.New("at least one microarchitecture variant must be specified")
	ErrDuplicateVariant    = errors.New("duplicate or conflicting variant level in index")
	ErrInvalidVariant      = errors.New("invalid or empty variant level")

	// Launcher execution stage sentinels for typed error diagnostics.
	ErrMemfdCreate        = errors.New("memfd_create failed")
	ErrMemfdSealingFailed = errors.New("memfd sealing failed")
	ErrMemfdExtract       = errors.New("memfd payload extraction failed")
	ErrExecve             = errors.New("execve failed")
	ErrCacheInit          = errors.New("cache directory initialization failed")
	ErrInsecureCacheDir   = errors.New("cache directory has insecure permissions or invalid ownership")
	ErrCacheDirNoExec     = errors.New("cache directory is on a noexec filesystem mount")
	ErrCacheWrite         = errors.New("cache file creation failed")
	ErrCacheExtract       = errors.New("cache decompression failed")
)

// VariantEntry describes an individual compressed microarchitecture variant payload.
type VariantEntry struct {
	Level            string `json:"level"`             // Microarchitecture level (e.g., "v1", "v2", "v3", "v4")
	Offset           int64  `json:"offset"`            // Absolute byte offset in the fat binary
	CompressedSize   int64  `json:"compressed_size"`   // Compressed zstd byte length
	UncompressedSize int64  `json:"uncompressed_size"` // Raw binary byte length
	SHA256           string `json:"sha256,omitempty"`  // Checksum of uncompressed payload
	Compression      string `json:"compression"`       // Compression algorithm (e.g., "zstd")
}

// Index holds the manifest of all embedded variants and target platform metadata.
type Index struct {
	Version          int            `json:"version"`
	AppName          string         `json:"app_name,omitempty"`
	TargetOS         string         `json:"os"`
	TargetArch       string         `json:"arch"`
	CreatedUnix      int64          `json:"created_unix"`
	DictionaryOffset int64          `json:"dictionary_offset,omitempty"`
	DictionarySize   int64          `json:"dictionary_size,omitempty"`
	DictionarySHA256 string         `json:"dictionary_sha256,omitempty"`
	DictionaryID     uint32         `json:"dictionary_id,omitempty"`
	Variants         []VariantEntry `json:"variants"`
	V3               *V3Index       `json:"-"`
}

// DispatchTelemetry records structured runtime execution metadata and performance timings.
type DispatchTelemetry struct {
	Event                   string  `json:"event"`
	TimestampUnixNano       int64   `json:"timestamp_unix_nano"`
	HostArch                string  `json:"host_arch"`
	HostLevel               string  `json:"host_level"`
	SelectedVariant         string  `json:"selected_variant"`
	SelectedSHA256          string  `json:"selected_sha256,omitempty"`
	SelectedSizeBytes       int64   `json:"selected_size_bytes,omitempty"`
	ExecMode                string  `json:"exec_mode"`
	PolicyApplied           string  `json:"policy_applied,omitempty"`
	PolicyReason            string  `json:"policy_reason,omitempty"`
	CgroupVersion           int     `json:"cgroup_version,omitempty"`
	CgroupMemLimitBytes     int64   `json:"cgroup_mem_limit_bytes,omitempty"`
	CgroupCPUQuota          float64 `json:"cgroup_cpu_quota,omitempty"`
	GOMEMLIMIT              string  `json:"gomemlimit,omitempty"`
	GOMAXPROCS              string  `json:"gomaxprocs,omitempty"`
	GOGC                    string  `json:"gogc,omitempty"`
	GCProfile               string  `json:"gc_profile,omitempty"`
	DecompressionDurationUs int64   `json:"decompression_duration_us,omitempty"`
	TotalLauncherUs         int64   `json:"total_launcher_us"`
}

// ExecutionAttempt records the details of an individual dispatch attempt.
type ExecutionAttempt struct {
	Stage         string `json:"stage"`
	RequestedMode string `json:"requested_mode"`
	AttemptedMode string `json:"attempted_mode"`
	Err           error  `json:"-"`
	Error         string `json:"error"`
	Errno         int    `json:"errno,omitempty"`
	ErrnoName     string `json:"errno_name,omitempty"`
}

// DispatchError records the ordered execution attempts that failed during dispatch.
type DispatchError struct {
	PrimarySentinel error
	RequestedMode   string
	Attempts        []ExecutionAttempt
	Summary         string
}

func (e *DispatchError) Error() string {
	if e.Summary != "" {
		return e.Summary
	}
	if len(e.Attempts) == 1 {
		return fmt.Sprintf("%v: %s", e.PrimarySentinel, e.Attempts[0].Error)
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%v: dispatch failed in %s mode (attempts: ", e.PrimarySentinel, e.RequestedMode))
	for i, att := range e.Attempts {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(fmt.Sprintf("[%s/%s: %s]", att.AttemptedMode, att.Stage, att.Error))
	}
	b.WriteString(")")
	return b.String()
}

func (e *DispatchError) Unwrap() error {
	return e.PrimarySentinel
}

func (e *DispatchError) Is(target error) bool {
	if errors.Is(e.PrimarySentinel, target) {
		return true
	}
	for _, att := range e.Attempts {
		if errors.Is(att.Err, target) {
			return true
		}
	}
	return false
}

func (e *DispatchError) As(target any) bool {
	if errors.As(e.PrimarySentinel, target) {
		return true
	}
	for _, att := range e.Attempts {
		if errors.As(att.Err, target) {
			return true
		}
	}
	return false
}

// ExtractErrno inspects an error for a syscall.Errno and returns its numeric value and symbol name.
func ExtractErrno(err error) (int, string) {
	if err == nil {
		return 0, ""
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		name := errnoName(errno)
		return int(errno), name
	}
	return 0, ""
}

func errnoName(errno syscall.Errno) string {
	switch errno {
	case syscall.EPERM:
		return "EPERM"
	case syscall.ENOENT:
		return "ENOENT"
	case syscall.EACCES:
		return "EACCES"
	case syscall.EBADF:
		return "EBADF"
	case syscall.ENOMEM:
		return "ENOMEM"
	case syscall.EEXIST:
		return "EEXIST"
	case syscall.EINVAL:
		return "EINVAL"
	case syscall.ENFILE:
		return "ENFILE"
	case syscall.EMFILE:
		return "EMFILE"
	case syscall.ETXTBSY:
		return "ETXTBSY"
	case syscall.ENOSPC:
		return "ENOSPC"
	case syscall.EROFS:
		return "EROFS"
	case syscall.ENOEXEC:
		return "ENOEXEC"
	case syscall.ENOSYS:
		return "ENOSYS"
	default:
		return fmt.Sprintf("ERRNO_%d", int(errno))
	}
}

// ErrorTelemetry records structured error events during launcher initialization or dispatch.
type ErrorTelemetry struct {
	Event             string             `json:"event"`
	TimestampUnixNano int64              `json:"timestamp_unix_nano"`
	HostArch          string             `json:"host_arch,omitempty"`
	HostLevel         string             `json:"host_level,omitempty"`
	SelectedVariant   string             `json:"selected_variant,omitempty"`
	PolicyApplied     string             `json:"policy_applied,omitempty"`
	PolicyReason      string             `json:"policy_reason,omitempty"`
	Stage             string             `json:"stage"`
	RequestedMode     string             `json:"requested_mode,omitempty"`
	AttemptedMode     string             `json:"attempted_mode,omitempty"`
	Error             string             `json:"error"`
	Errno             int                `json:"errno,omitempty"`
	ErrnoName         string             `json:"errno_name,omitempty"`
	Attempts          []ExecutionAttempt `json:"attempts,omitempty"`
	Details           string             `json:"details,omitempty"`
	Hint              string             `json:"hint,omitempty"`
}

// Prewarm and verify status constants.
const (
	PrewarmStatusExtracted     = "extracted"
	PrewarmStatusAlreadyCached = "already_cached"
	PrewarmStatusValid         = "valid"
	PrewarmStatusMissing       = "missing"
	PrewarmStatusCorrupted     = "corrupted"
)

// PrewarmResult records the cache status for an individual prewarmed or verified variant.
type PrewarmResult struct {
	Level            string `json:"level"`
	SHA256           string `json:"sha256"`
	UncompressedSize int64  `json:"uncompressed_size"`
	CachedPath       string `json:"cached_path"`
	AlreadyCached    bool   `json:"already_cached"`
	DecompressionUs  int64  `json:"decompression_us,omitempty"`
	Valid            bool   `json:"valid"`
	Status           string `json:"status,omitempty"`
	Error            string `json:"error,omitempty"`
}

// PrewarmTelemetry records structured telemetry for a prewarm operation.
type PrewarmTelemetry struct {
	Event             string          `json:"event"`
	TimestampUnixNano int64           `json:"timestamp_unix_nano"`
	AppName           string          `json:"app_name,omitempty"`
	CacheDir          string          `json:"cache_dir"`
	Results           []PrewarmResult `json:"results"`
}

// BinaryInfo represents the structured JSON output for launcher inspection.
type BinaryInfo struct {
	AppName                string         `json:"app_name"`
	TargetOS               string         `json:"target_os"`
	TargetArch             string         `json:"target_arch"`
	FatBinarySize          int64          `json:"fat_binary_size"`
	ContainerFormat        string         `json:"container_format,omitempty"`
	StubEngine             string         `json:"stub_engine,omitempty"`
	TotalBlockCount        int            `json:"total_block_count,omitempty,omitzero"`
	UniqueBlockCount       int            `json:"unique_block_count,omitempty,omitzero"`
	DeduplicatedBlockCount int            `json:"deduplicated_block_count,omitempty,omitzero"`
	ElfFilterVersion       string         `json:"elffilter_version,omitempty"`
	HostOS                 string         `json:"host_os"`
	HostArch               string         `json:"host_arch"`
	HostLevel              string         `json:"host_level"`
	SelectedVariant        string         `json:"selected_variant"`
	SelectedSize           int64          `json:"selected_size"`
	SelectionError         string         `json:"selection_error,omitempty"`
	ExecMode               string         `json:"exec_mode"`
	PolicyApplied          string         `json:"policy_applied,omitempty"`
	PolicyReason           string         `json:"policy_reason,omitempty"`
	DictionaryOffset       int64          `json:"dictionary_offset,omitempty"`
	DictionarySize         int64          `json:"dictionary_size,omitempty"`
	DictionarySHA256       string         `json:"dictionary_sha256,omitempty"`
	DictionaryID           uint32         `json:"dictionary_id,omitempty"`
	Cgroup                 *CgroupInfo    `json:"cgroup,omitempty"`
	Runtime                *RuntimeInfo   `json:"runtime,omitempty"`
	Variants               []VariantEntry `json:"variants"`
	HostFeatures           []string       `json:"host_features"`
}

// CgroupInfo represents container cgroup telemetry and auto-tuning limits.
type CgroupInfo struct {
	Version                    int     `json:"version"`
	Status                     string  `json:"status,omitempty"`
	Error                      string  `json:"error,omitempty"`
	MemoryLimitBytes           int64   `json:"memory_limit_bytes"`
	MemoryLimitStatus          string  `json:"memory_limit_status,omitempty"`
	MemoryHighBytes            int64   `json:"memory_high_bytes,omitempty"`
	MemoryHighStatus           string  `json:"memory_high_status,omitempty"`
	EffectiveMemoryLimitBytes  int64   `json:"effective_memory_limit_bytes,omitempty"`
	EffectiveMemoryLimitStatus string  `json:"effective_memory_limit_status,omitempty"`
	CPUQuota                   float64 `json:"cpu_quota"`
	CPUQuotaStatus             string  `json:"cpu_quota_status,omitempty"`
	GOMEMLIMIT                 string  `json:"gomemlimit,omitempty"`
	GOMAXPROCS                 int     `json:"gomaxprocs,omitempty,omitzero"`
	GOGC                       string  `json:"gogc,omitempty"`
	GCProfile                  string  `json:"gc_profile,omitempty"`
}

// RuntimeInfo describes prospective execution candidates; inspection does not execute a payload.
type RuntimeInfo struct {
	Autotune   string             `json:"autotune"`
	CPUPolicy  string             `json:"cpu_policy"`
	Candidates []RuntimeCandidate `json:"candidates"`
}

// RuntimeCandidate separates computed tuning from the environment a candidate would receive.
type RuntimeCandidate struct {
	ExecMode                string                             `json:"exec_mode"`
	RetainedExecutableBytes int64                              `json:"retained_executable_bytes"`
	Tuning                  RuntimeTuningInfo                  `json:"tuning"`
	EffectiveEnvironment    map[string]RuntimeEnvironmentValue `json:"effective_environment"`
}

// RuntimeTuningInfo is a computed candidate plan, before opt-outs and inherited runtime overrides.
type RuntimeTuningInfo struct {
	Available         bool    `json:"available"`
	GOMEMLIMIT        string  `json:"gomemlimit,omitempty"`
	GOMEMLIMITBytes   int64   `json:"gomemlimit_bytes,omitempty"`
	GOMAXPROCS        int     `json:"gomaxprocs,omitempty"`
	GOMAXPROCSValue   string  `json:"gomaxprocs_value,omitempty"`
	GOGC              string  `json:"gogc,omitempty"`
	GCProfile         string  `json:"gc_profile,omitempty"`
	AppliedRatio      float64 `json:"applied_ratio,omitempty"`
	ConstrainingLimit string  `json:"constraining_limit,omitempty"`
	GOGCSkippedReason string  `json:"gogc_skipped_reason,omitempty"`
}

// RuntimeEnvironmentValue preserves the distinction between an absent and an empty inherited variable.
type RuntimeEnvironmentValue struct {
	Present bool   `json:"present"`
	Value   string `json:"value"`
	Source  string `json:"source"`
}

// NormalizeVariant cleans up and standardizes variant level strings
// (e.g. "amd64_v3" -> "v3", "V3" -> "v3", "v8.0" -> "v8.0", "arm64-v8.2" -> "v8.2").
func NormalizeVariant(level string) string {
	return microarch.Normalize(level)
}

// VariantLevels returns a slice of all variant level strings present in the index.
func (idx *Index) VariantLevels() []string {
	levels := make([]string, len(idx.Variants))
	for i, v := range idx.Variants {
		levels[i] = v.Level
	}
	return levels
}

// FindVariant returns the VariantEntry corresponding to the specified level string, performing normalized matching.
func (idx *Index) FindVariant(level string) (*VariantEntry, bool) {
	norm := NormalizeVariant(level)
	for i := range idx.Variants {
		if NormalizeVariant(idx.Variants[i].Level) == norm {
			return &idx.Variants[i], true
		}
	}
	return nil, false
}

// ValidateBounds verifies that all variants and offsets in the index are within safe boundaries.
func (idx *Index) ValidateBounds(indexOffset int64) error {
	if idx.Version == FormatVersion1 {
		return fmt.Errorf("%w: Format v1 was removed in v0.4.0; use Format v2", ErrUnsupportedVersion)
	}
	if idx.Version == FormatVersion3 {
		if idx.V3 == nil {
			return ErrInvalidV3Index
		}
		return idx.V3.ValidateBounds(indexOffset)
	}
	if idx.Version != FormatVersion2 {
		return fmt.Errorf("%w: got version %d, expected %d or %d", ErrUnsupportedVersion, idx.Version, FormatVersion2, FormatVersion3)
	}

	if indexOffset < 0 {
		return fmt.Errorf("%w: invalid negative index offset %d", ErrOutOfBounds, indexOffset)
	}

	if len(idx.Variants) == 0 {
		return ErrNoVariantsSpecified
	}

	targetArch := strings.ToLower(strings.TrimSpace(idx.TargetArch))
	if targetArch != microarch.ArchAMD64 && targetArch != microarch.ArchARM64 {
		return fmt.Errorf("%w: unrecognized target architecture %q", ErrInvalidVariant, idx.TargetArch)
	}

	lastEnd, err := idx.validateDictionaryBounds(indexOffset)
	if err != nil {
		return err
	}

	return idx.validateVariantBounds(indexOffset, lastEnd)
}

func (idx *Index) validateDictionaryBounds(indexOffset int64) (int64, error) {
	if err := validateZeroSizeDictionaryMetadata(
		idx.DictionaryOffset, idx.DictionarySize, idx.DictionaryID, idx.DictionarySHA256,
	); err != nil {
		return 0, err
	}
	if idx.DictionarySize > 0 && idx.DictionarySize <= MaxDictionarySize &&
		idx.DictionaryOffset >= 0 &&
		(idx.DictionarySHA256 == "" || !ValidateChecksum(idx.DictionarySHA256)) {
		return 0, fmt.Errorf("%w: dictionary missing or invalid sha256 checksum", ErrInvalidChecksum)
	}

	lastEnd, err := checkDictionarySegmentBounds(indexOffset, idx.DictionaryOffset, idx.DictionarySize)
	if err != nil {
		if errors.Is(err, ErrInvalidDictionary) {
			if idx.DictionarySize < 0 || idx.DictionarySize > MaxDictionarySize {
				return 0, fmt.Errorf("%w: invalid dictionary size %d (max allowed %d bytes)",
					ErrInvalidDictionary, idx.DictionarySize, MaxDictionarySize)
			}
			return 0, fmt.Errorf("%w: invalid dictionary offset %d", ErrInvalidDictionary, idx.DictionaryOffset)
		}
		return 0, fmt.Errorf("%w: dictionary payload extends past index offset %d", ErrOutOfBounds, indexOffset)
	}
	return lastEnd, nil
}

func (idx *Index) validateVariantBounds(indexOffset int64, lastEnd int64) error {
	seenLevels := make(map[string]struct{}, len(idx.Variants))
	for i, v := range idx.Variants {
		if strings.TrimSpace(v.Level) == "" {
			return fmt.Errorf("%w: variant at index %d has empty level", ErrInvalidVariant, i)
		}
		normLevel := NormalizeVariant(v.Level)
		if microarch.Rank(idx.TargetArch, normLevel) <= 0 {
			return fmt.Errorf("%w: variant %q is not a valid tier for target arch %q", ErrInvalidVariant, v.Level, idx.TargetArch)
		}
		if _, exists := seenLevels[normLevel]; exists {
			return fmt.Errorf("%w: duplicate normalized variant level %q", ErrDuplicateVariant, normLevel)
		}
		seenLevels[normLevel] = struct{}{}

		nextEnd, err := checkVariantSegmentBounds(
			indexOffset, lastEnd, i > 0 || idx.DictionarySize > 0,
			v.Offset, v.CompressedSize, v.UncompressedSize,
		)
		if err != nil {
			switch {
			case errors.Is(err, ErrPayloadTooLarge):
				return fmt.Errorf("%w: variant %s exceeds 1GB limit (%d bytes)", ErrPayloadTooLarge, v.Level, v.UncompressedSize)
			case errors.Is(err, ErrOverlappingVariant):
				return fmt.Errorf("%w: variant %s offset %d overlaps with previous data ending at %d",
					ErrOverlappingVariant, v.Level, v.Offset, lastEnd)
			default:
				if v.Offset < 0 || v.CompressedSize <= 0 || v.UncompressedSize <= 0 {
					return fmt.Errorf("%w: invalid dimensions for variant %s", ErrOutOfBounds, v.Level)
				}
				return fmt.Errorf("%w: variant %s payload extends past index offset %d", ErrOutOfBounds, v.Level, indexOffset)
			}
		}
		lastEnd = nextEnd

		if v.SHA256 == "" || !ValidateChecksum(v.SHA256) {
			return fmt.Errorf("%w: variant %s missing or invalid sha256 checksum", ErrInvalidChecksum, v.Level)
		}
	}
	return nil
}

const (
	maxSHA256HexLen             = 64
	defaultCompressionAlgorithm = "zstd"
	minBinaryHeaderSize         = 34
	binaryHeaderFixedSize       = 34
	asciiControlCutoff          = 0x20
	uint16LenPrefixSize         = 2
	uint64FieldSize             = 8
)

// ValidateChecksum verifies that a SHA-256 hex string contains exactly 64 valid hex characters.
// An empty string is treated as valid to support optional dictionary or unchecksummed fields.
func ValidateChecksum(s string) bool {
	if s == "" {
		return true
	}
	if len(s) != maxSHA256HexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func validateZeroSizeDictionaryMetadata(dictOffset, dictSize int64, dictID uint32, dictSHA string) error {
	if dictSize == 0 && (dictOffset != 0 || dictID != 0 || dictSHA != "") {
		return fmt.Errorf("%w: zero-size dictionary must not carry offset, ID, or SHA-256 metadata", ErrInvalidDictionary)
	}
	return nil
}

// MarshalBinaryIndex serializes an Index struct into a compact Format v2 binary representation.
func MarshalBinaryIndex(idx *Index) ([]byte, error) {
	if len(idx.TargetOS) > 255 || len(idx.TargetArch) > 255 || len(idx.AppName) > 65535 ||
		len(idx.Variants) > 65535 || len(idx.DictionarySHA256) > 255 {
		return nil, errors.New("index metadata field exceeds binary format limits")
	}

	if idx.DictionaryOffset < 0 || idx.DictionarySize < 0 {
		return nil, fmt.Errorf("%w: dictionary offset and size must be non-negative", ErrInvalidDictionary)
	}
	if err := validateZeroSizeDictionaryMetadata(
		idx.DictionaryOffset, idx.DictionarySize, idx.DictionaryID, idx.DictionarySHA256,
	); err != nil {
		return nil, err
	}
	if idx.DictionarySize > 0 && (idx.DictionarySHA256 == "" || !ValidateChecksum(idx.DictionarySHA256)) {
		return nil, fmt.Errorf("%w: dictionary missing required SHA-256 digest in Format v2", ErrInvalidChecksum)
	}

	totalSize := binaryHeaderFixedSize + 1 + len(idx.DictionarySHA256) +
		1 + len(idx.TargetOS) + 1 + len(idx.TargetArch) + uint16LenPrefixSize + len(idx.AppName) + uint16LenPrefixSize
	for _, v := range idx.Variants {
		comp := v.Compression
		if comp == "" {
			comp = defaultCompressionAlgorithm
		}
		if v.Offset < 0 || v.CompressedSize < 0 || v.UncompressedSize < 0 {
			return nil, fmt.Errorf("%w: variant %s offset and sizes must be non-negative", ErrOutOfBounds, v.Level)
		}
		if v.SHA256 == "" || !ValidateChecksum(v.SHA256) {
			return nil, fmt.Errorf("%w: variant %s missing required SHA-256 digest in Format v2", ErrInvalidChecksum, v.Level)
		}
		if len(v.Level) > 255 || len(v.SHA256) > 255 || len(comp) > 255 {
			return nil, fmt.Errorf("variant %s field length exceeds binary format limits", v.Level)
		}
		totalSize += 1 + len(v.Level) + uint64FieldSize + uint64FieldSize + uint64FieldSize + 1 + len(v.SHA256) + 1 + len(comp)
	}

	buf := make([]byte, totalSize)
	copy(buf[0:4], []byte(IndexMagicV2))
	binary.LittleEndian.PutUint16(buf[4:6], uint16(FormatVersion2))
	// #nosec G115 -- timestamps and counts fit in respective integer types
	binary.LittleEndian.PutUint64(buf[6:14], uint64(idx.CreatedUnix))
	// #nosec G115 -- offset fits uint64
	binary.LittleEndian.PutUint64(buf[14:22], uint64(idx.DictionaryOffset))
	// #nosec G115 -- size fits uint64
	binary.LittleEndian.PutUint64(buf[22:30], uint64(idx.DictionarySize))
	binary.LittleEndian.PutUint32(buf[30:34], idx.DictionaryID)

	offset := 34

	// #nosec G115 -- length checked <= 255 above
	buf[offset] = byte(len(idx.DictionarySHA256))
	offset++
	copy(buf[offset:], idx.DictionarySHA256)
	offset += len(idx.DictionarySHA256)

	// #nosec G115 -- length checked <= 255 above
	buf[offset] = byte(len(idx.TargetOS))
	offset++
	copy(buf[offset:], idx.TargetOS)
	offset += len(idx.TargetOS)

	// #nosec G115 -- length checked <= 255 above
	buf[offset] = byte(len(idx.TargetArch))
	offset++
	copy(buf[offset:], idx.TargetArch)
	offset += len(idx.TargetArch)

	// #nosec G115 -- length checked <= 65535 above
	binary.LittleEndian.PutUint16(buf[offset:offset+2], uint16(len(idx.AppName)))
	offset += 2
	copy(buf[offset:], idx.AppName)
	offset += len(idx.AppName)

	// #nosec G115 -- length checked <= 65535 above
	binary.LittleEndian.PutUint16(buf[offset:offset+2], uint16(len(idx.Variants)))
	offset += 2

	for _, v := range idx.Variants {
		// #nosec G115 -- length checked <= 255 above
		buf[offset] = byte(len(v.Level))
		offset++
		copy(buf[offset:], v.Level)
		offset += len(v.Level)

		// #nosec G115 -- offset fits uint64
		binary.LittleEndian.PutUint64(buf[offset:offset+8], uint64(v.Offset))
		offset += 8

		// #nosec G115 -- size fits uint64
		binary.LittleEndian.PutUint64(buf[offset:offset+8], uint64(v.CompressedSize))
		offset += 8

		// #nosec G115 -- size fits uint64
		binary.LittleEndian.PutUint64(buf[offset:offset+8], uint64(v.UncompressedSize))
		offset += 8

		// #nosec G115 -- length checked <= 255 above
		buf[offset] = byte(len(v.SHA256))
		offset++
		copy(buf[offset:], v.SHA256)
		offset += len(v.SHA256)

		comp := v.Compression
		if comp == "" {
			comp = defaultCompressionAlgorithm
		}
		// #nosec G115 -- length checked <= 255 above
		buf[offset] = byte(len(comp))
		offset++
		copy(buf[offset:], comp)
		offset += len(comp)
	}

	return buf, nil
}

// UnmarshalBinaryIndex deserializes a Format v2 compact binary index buffer with lowercase SHA-256 digests.
func UnmarshalBinaryIndex(data []byte) (*Index, error) {
	if len(data) < minBinaryHeaderSize {
		return nil, fmt.Errorf("%w: binary index too short (%d bytes)", ErrTruncatedIndex, len(data))
	}

	if string(data[0:4]) != IndexMagicV2 {
		return nil, fmt.Errorf("%w: expected binary index magic %q, got %q", ErrInvalidMagic, IndexMagicV2, string(data[0:4]))
	}

	version := int(binary.LittleEndian.Uint16(data[4:6]))
	if version != FormatVersion2 {
		return nil, fmt.Errorf("%w: expected binary index version %d, got %d", ErrUnsupportedVersion, FormatVersion2, version)
	}

	// #nosec G115 -- timestamps may be negative pre-1970 values (reproducible SOURCE_DATE_EPOCH)
	createdUnix := int64(binary.LittleEndian.Uint64(data[6:14]))
	dictOffset, err := decodeNonNegativeInt64(data[14:22], ErrInvalidDictionary, "dictionary offset")
	if err != nil {
		return nil, err
	}
	dictSize, err := decodeNonNegativeInt64(data[22:30], ErrInvalidDictionary, "dictionary size")
	if err != nil {
		return nil, err
	}
	dictID := binary.LittleEndian.Uint32(data[30:34])

	offset := binaryHeaderFixedSize

	dictSHA, offset, err := decodeUint8String(data, offset, "dictionary sha")
	if err != nil {
		return nil, err
	}
	if err := validateZeroSizeDictionaryMetadata(dictOffset, dictSize, dictID, dictSHA); err != nil {
		return nil, err
	}
	if dictSize > 0 && (dictSHA == "" || !ValidateChecksum(dictSHA)) {
		return nil, fmt.Errorf("%w: dictionary missing or invalid sha256 checksum in Format v2", ErrInvalidChecksum)
	}

	targetOS, offset, err := decodeUint8String(data, offset, "os")
	if err != nil {
		return nil, err
	}
	targetArch, offset, err := decodeUint8String(data, offset, "arch")
	if err != nil {
		return nil, err
	}

	if offset+uint16LenPrefixSize > len(data) {
		return nil, fmt.Errorf("%w: truncated app name length", ErrTruncatedIndex)
	}
	appLen := int(binary.LittleEndian.Uint16(data[offset : offset+uint16LenPrefixSize]))
	offset += uint16LenPrefixSize
	if offset+appLen > len(data) {
		return nil, fmt.Errorf("%w: truncated app name string", ErrTruncatedIndex)
	}
	appName := string(data[offset : offset+appLen])
	offset += appLen

	if offset+uint16LenPrefixSize > len(data) {
		return nil, fmt.Errorf("%w: truncated variant count", ErrTruncatedIndex)
	}
	variantCount := int(binary.LittleEndian.Uint16(data[offset : offset+uint16LenPrefixSize]))
	offset += uint16LenPrefixSize

	variants := make([]VariantEntry, 0, variantCount)
	for i := range variantCount {
		entry, newOffset, err := decodeBinaryVariant(data, offset, i)
		if err != nil {
			return nil, err
		}
		offset = newOffset
		variants = append(variants, entry)
	}

	if offset != len(data) {
		return nil, fmt.Errorf("%w: unexpected trailing bytes (%d remaining)", ErrInvalidIndexSize, len(data)-offset)
	}

	return &Index{
		Version:          version,
		AppName:          appName,
		TargetOS:         targetOS,
		TargetArch:       targetArch,
		CreatedUnix:      createdUnix,
		DictionaryOffset: dictOffset,
		DictionarySize:   dictSize,
		DictionarySHA256: strings.ToLower(dictSHA),
		DictionaryID:     dictID,
		Variants:         variants,
	}, nil
}

func decodeNonNegativeInt64(raw []byte, sentinel error, label string) (int64, error) {
	v := binary.LittleEndian.Uint64(raw)
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("%w: %s %d exceeds int64 range", sentinel, label, v)
	}
	// #nosec G115 -- checked v <= math.MaxInt64 above
	return int64(v), nil
}

func decodeUint8String(data []byte, offset int, field string) (string, int, error) {
	if offset >= len(data) {
		return "", offset, fmt.Errorf("%w: truncated %s length", ErrTruncatedIndex, field)
	}
	n := int(data[offset])
	offset++
	if offset+n > len(data) {
		return "", offset, fmt.Errorf("%w: truncated %s string", ErrTruncatedIndex, field)
	}
	return string(data[offset : offset+n]), offset + n, nil
}

func decodeBinaryVariant(data []byte, offset int, i int) (VariantEntry, int, error) {
	level, offset, err := decodeUint8String(data, offset, fmt.Sprintf("variant %d level", i))
	if err != nil {
		return VariantEntry{}, offset, err
	}

	const variantNumericFieldsSize = 3 * uint64FieldSize
	if offset+variantNumericFieldsSize > len(data) {
		return VariantEntry{}, offset, fmt.Errorf("%w: truncated variant %d numeric fields", ErrTruncatedIndex, i)
	}
	vOffset, err := decodeNonNegativeInt64(data[offset:offset+uint64FieldSize], ErrOutOfBounds, "variant offset")
	if err != nil {
		return VariantEntry{}, offset, err
	}
	offset += uint64FieldSize
	compSize, err := decodeNonNegativeInt64(data[offset:offset+uint64FieldSize], ErrOutOfBounds, "variant compressed size")
	if err != nil {
		return VariantEntry{}, offset, err
	}
	offset += uint64FieldSize
	uncompSize, err := decodeNonNegativeInt64(data[offset:offset+uint64FieldSize], ErrOutOfBounds, "variant uncompressed size")
	if err != nil {
		return VariantEntry{}, offset, err
	}
	offset += uint64FieldSize

	shaStr, offset, err := decodeUint8String(data, offset, fmt.Sprintf("variant %d sha", i))
	if err != nil {
		return VariantEntry{}, offset, err
	}
	if shaStr == "" || !ValidateChecksum(shaStr) {
		return VariantEntry{}, offset, fmt.Errorf("%w: variant %d missing or invalid sha256 checksum in Format v2", ErrInvalidChecksum, i)
	}

	compStr, offset, err := decodeUint8String(data, offset, fmt.Sprintf("variant %d compression", i))
	if err != nil {
		return VariantEntry{}, offset, err
	}
	if compStr == "" {
		compStr = defaultCompressionAlgorithm
	}

	return VariantEntry{
		Level:            level,
		Offset:           vOffset,
		CompressedSize:   compSize,
		UncompressedSize: uncompSize,
		SHA256:           strings.ToLower(shaStr),
		Compression:      compStr,
	}, offset, nil
}

func looksLikeLegacyJSONIndex(data []byte) bool {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	return len(trimmed) > 0 && trimmed[0] == '{'
}

// ReadTrailerAndIndex reads the trailing 56 bytes of the binary, verifies magic and index SHA-256 hash,
// deserializes the Format v2 compact binary index table, and enforces bounds checks.
func ReadTrailerAndIndex(r io.ReaderAt, totalSize int64) (*Index, error) {
	if totalSize < TrailerSize {
		return nil, fmt.Errorf("%w: file size %d bytes is smaller than trailer size %d bytes",
			ErrBinaryTooSmall, totalSize, TrailerSize)
	}

	var trailerBuf [TrailerSize]byte
	if _, err := r.ReadAt(trailerBuf[:], totalSize-TrailerSize); err != nil {
		return nil, fmt.Errorf("%w: reading trailer from file: %w", ErrTrailerRead, err)
	}

	offset := OffsetLen + SizeLen
	hashOffset := offset + HashLen
	if string(trailerBuf[hashOffset:hashOffset+MagicLen]) != MagicString {
		return nil, ErrInvalidMagic
	}

	// #nosec G115 -- trailer format offset and size
	indexOffset := int64(binary.LittleEndian.Uint64(trailerBuf[0:OffsetLen]))
	// #nosec G115 -- trailer format offset and size
	indexSize := int64(binary.LittleEndian.Uint64(trailerBuf[OffsetLen:offset]))

	_, err := checkTrailerAndIndexBounds(totalSize, indexOffset, indexSize, TrailerSize, V3MaxIndexSize)
	if err != nil {
		if errors.Is(err, ErrInvalidIndexOffset) {
			return nil, fmt.Errorf("%w: offset %d beyond trailer %d",
				ErrInvalidIndexOffset, indexOffset, totalSize-TrailerSize)
		}
		return nil, fmt.Errorf("%w: index size %d with offset %d does not match trailer boundary %d",
			ErrInvalidIndexSize, indexSize, indexOffset, totalSize-TrailerSize)
	}

	expectedHash := trailerBuf[offset : offset+HashLen]
	idxBytes := make([]byte, indexSize)
	if _, err := r.ReadAt(idxBytes, indexOffset); err != nil {
		return nil, fmt.Errorf("reading index payload at offset %d: %w", indexOffset, err)
	}

	actualHash := sha256.Sum256(idxBytes)
	if !bytes.Equal(actualHash[:], expectedHash) {
		return nil, fmt.Errorf("%w: expected %x, got %x", ErrIndexCorrupted, expectedHash, actualHash)
	}

	if bytes.HasPrefix(idxBytes, []byte(IndexMagicV3)) {
		if _, v3Err := checkV3TrailerAndIndexBounds(totalSize, indexOffset, indexSize, TrailerSize); v3Err != nil {
			return nil, fmt.Errorf("validating format v3 trailer boundaries: %w", v3Err)
		}
		v3Idx, v3Err := UnmarshalV3Index(idxBytes)
		if v3Err != nil {
			return nil, fmt.Errorf("deserializing format v3 index: %w", v3Err)
		}
		if bErr := v3Idx.ValidateBounds(indexOffset); bErr != nil {
			return nil, fmt.Errorf("validating format v3 boundaries: %w", bErr)
		}
		return v3Idx.ToIndex(), nil
	}

	if indexSize > MaxIndexSize {
		return nil, fmt.Errorf("%w: index size %d exceeds maximum %d", ErrInvalidIndexSize, indexSize, MaxIndexSize)
	}

	if looksLikeLegacyJSONIndex(idxBytes) {
		return nil, fmt.Errorf(
			"deserializing index: %w: legacy Format v1 JSON manifests were removed in v0.4.0; re-package with Format v2 using 'microfat pack'",
			ErrUnsupportedVersion,
		)
	}
	idx, err := UnmarshalBinaryIndex(idxBytes)
	if err != nil {
		return nil, fmt.Errorf("deserializing index: %w", err)
	}

	if err := idx.ValidateBounds(indexOffset); err != nil {
		return nil, fmt.Errorf("validating variant boundaries: %w", err)
	}

	return idx, nil
}

// WriteIndexAndTrailer serializes the index in Format v2 (binary) and writes it followed by the 56-byte trailer.
func WriteIndexAndTrailer(w io.Writer, idx *Index, currentOffset int64) (int64, error) {
	version := idx.Version
	if version == 0 {
		version = FormatVersionCurrent
	}
	return WriteIndexAndTrailerWithVersion(w, idx, currentOffset, version)
}

// EscapeJSONString escapes JSON string content without adding quotes or using reflection.
// Launcher telemetry uses this byte-preserving encoder.
func EscapeJSONString(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		case '\b':
			sb.WriteString(`\b`)
		case '\f':
			sb.WriteString(`\f`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		default:
			if c < asciiControlCutoff {
				fmt.Fprintf(&sb, `\u%04x`, c)
			} else {
				sb.WriteByte(c)
			}
		}
	}
	return sb.String()
}

// WriteIndexAndTrailerWithVersion writes the serialized Format v2 or Format v3 binary index followed by the 56-byte trailer.
func WriteIndexAndTrailerWithVersion(w io.Writer, idx *Index, currentOffset int64, version int) (int64, error) {
	if currentOffset < 0 {
		return 0, fmt.Errorf("invalid negative offset %d", currentOffset)
	}
	if version == FormatVersion1 {
		return 0, fmt.Errorf("%w: Format v1 was removed in v0.4.0; use Format v2", ErrUnsupportedVersion)
	}
	if version == FormatVersion3 {
		if idx == nil || idx.V3 == nil {
			return 0, ErrInvalidV3Index
		}
		idx.Version = FormatVersion3
		idx.V3.Version = FormatVersion3
		return WriteV3IndexAndTrailer(w, idx.V3, currentOffset)
	}
	if version != FormatVersion2 {
		return 0, fmt.Errorf("%w: %d", ErrUnsupportedVersion, version)
	}

	idx.Version = FormatVersion2
	idxBytes, err := MarshalBinaryIndex(idx)
	if err != nil {
		return 0, fmt.Errorf("marshaling binary index: %w", err)
	}

	indexSize := int64(len(idxBytes))
	if indexSize > MaxIndexSize {
		return 0, fmt.Errorf("index size %d exceeds maximum %d", indexSize, MaxIndexSize)
	}

	n, err := w.Write(idxBytes)
	if err != nil {
		return 0, fmt.Errorf("writing index: %w", err)
	}

	indexHash := sha256.Sum256(idxBytes)

	trailer := make([]byte, TrailerSize)
	binary.LittleEndian.PutUint64(trailer[0:OffsetLen], uint64(currentOffset))
	binary.LittleEndian.PutUint64(trailer[OffsetLen:OffsetLen*2], uint64(indexSize))
	copy(trailer[OffsetLen*2:OffsetLen*2+HashLen], indexHash[:])
	copy(trailer[OffsetLen*2+HashLen:], []byte(MagicString))

	tn, err := w.Write(trailer)
	if err != nil {
		return 0, fmt.Errorf("writing trailer: %w", err)
	}

	return int64(n + tn), nil
}

// IsFatBinary returns true if the reader contains valid microfat magic bytes at EOF.
func IsFatBinary(r io.ReaderAt, totalSize int64) bool {
	if totalSize < TrailerSize {
		return false
	}
	var buf [MagicLen]byte
	if _, err := r.ReadAt(buf[:], totalSize-MagicLen); err != nil {
		return false
	}
	return string(buf[:]) == MagicString
}

// IsMissingTrailerError reports whether err from ReadTrailerAndIndex indicates an absent
// or non-fat trailer (size smaller than TrailerSize or missing EOF magic bytes).
func IsMissingTrailerError(err error) bool {
	return errors.Is(err, ErrBinaryTooSmall) || errors.Is(err, ErrInvalidMagic)
}

// ResolveCacheDirFD resolves, creates, and securely validates the microfat cache directory,
// returning an open file descriptor pinned to the directory alongside its absolute path.
//
// On Unix systems, the returned directory descriptor allows callers to anchor subsequent operations
// using *at syscalls (openat, unlinkat, renameat) relative to dirFD, eliminating pathname TOCTOU
// vulnerabilities between directory validation and payload extraction or execution.
// On non-Unix platforms, dirFD is -1.
// If dirFD >= 0, the caller is responsible for closing dirFD when finished.
//
// Cache ownership follows the effective UID of an ordinary, non-elevated process.
// The launcher rejects setuid/setgid and secure execution before cache access.
//
// Precedence:
//  1. customDir argument (if non-empty)
//  2. MICROFAT_CACHE_DIR environment variable (if set)
//  3. $XDG_CACHE_HOME/microfat (or ~/.cache/microfat)
//  4. Fallback: /tmp/.microfat-<euid>
//
// Security Invariants:
//   - Explicit paths (customDir or MICROFAT_CACHE_DIR) must be regular directories (not symlinks),
//     owned by the current process effective UID, and without group or other write permissions (mode & 0o022 == 0).
//     Insecure configurations fail fast with an error wrapping ErrInsecureCacheDir without attempting remediation.
//   - For the automatic discovery cascade (XDG_CACHE_HOME, ~/.cache, /tmp/.microfat-<euid>), candidate directories
//     owned by the current process effective UID with permissive write bits are tightened directly on the open descriptor
//     via fchmod to 0700. Foreign-owned directories, symlinks, or candidates where chmod fails are rejected,
//     falling through to the next candidate in the cascade.
func ResolveCacheDirFD(customDir string) (int, string, error) {
	return resolveCacheDirFD(customDir, true)
}

// ResolveExistingCacheDirFD discovers and opens a secure existing cache directory.
// It never creates directories or repairs permissions. Explicit paths fail directly;
// automatic discovery tries the same candidates as ResolveCacheDirFD, without changes.
// The caller owns the returned descriptor and must close it when it is nonnegative.
func ResolveExistingCacheDirFD(customDir string) (int, string, error) {
	return resolveCacheDirFD(customDir, false)
}

func wrapExplicitCacheDirErr(sourceDesc string, err error) error {
	if errors.Is(err, ErrCacheDirNoExec) {
		return fmt.Errorf("%s cannot execute binaries: %w", sourceDesc, err)
	}
	return fmt.Errorf("%s is insecure: %w", sourceDesc, err)
}

func resolveCacheDirFD(customDir string, materialize bool) (int, string, error) {
	if customDir != "" {
		cleanDir := filepath.Clean(customDir)
		if err := prepareCacheDir(cleanDir, materialize); err != nil {
			return -1, "", fmt.Errorf("creating custom cache directory %s: %w", cleanDir, err)
		}
		fd, err := OpenAndValidateCacheDirFD(cleanDir, false)
		if err != nil {
			return -1, "", wrapExplicitCacheDirErr(fmt.Sprintf("custom cache directory %s", cleanDir), err)
		}
		return fd, cleanDir, nil
	}

	if envDir := os.Getenv(EnvCacheDir); envDir != "" {
		cleanDir := filepath.Clean(envDir)
		if err := prepareCacheDir(cleanDir, materialize); err != nil {
			return -1, "", fmt.Errorf("creating cache directory from %s (%s): %w", EnvCacheDir, cleanDir, err)
		}
		fd, err := OpenAndValidateCacheDirFD(cleanDir, false)
		if err != nil {
			return -1, "", wrapExplicitCacheDirErr(fmt.Sprintf("cache directory from %s (%s)", EnvCacheDir, cleanDir), err)
		}
		return fd, cleanDir, nil
	}

	var candidates []string
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "microfat"))
	} else if userHomeDirFunc != nil {
		if home, err := userHomeDirFunc(); err == nil && home != "" {
			candidates = append(candidates, filepath.Join(home, ".cache", "microfat"))
		}
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), fmt.Sprintf(".microfat-%d", geteuidFunc())))

	var attempted []string
	seen := make(map[string]bool, len(candidates))
	sawNoExec := false
	allNoExec := true

	for _, cand := range candidates {
		cleanDir := filepath.Clean(cand)
		if seen[cleanDir] {
			continue
		}
		seen[cleanDir] = true
		attempted = append(attempted, cleanDir)

		if err := prepareCacheDir(cleanDir, materialize); err != nil {
			allNoExec = false
			continue
		}

		fd, err := OpenAndValidateCacheDirFD(cleanDir, materialize)
		if err == nil {
			return fd, cleanDir, nil
		}
		if errors.Is(err, ErrCacheDirNoExec) {
			sawNoExec = true
		} else {
			allNoExec = false
		}
	}

	if len(attempted) > 0 && sawNoExec && allNoExec {
		return -1, "", fmt.Errorf("%w: %w (tried %s)",
			ErrCacheInit, ErrCacheDirNoExec, strings.Join(attempted, ", "))
	}

	return -1, "", fmt.Errorf("%w: unable to resolve secure microfat cache directories (tried %s)",
		ErrCacheInit, strings.Join(attempted, ", "))
}

func prepareCacheDir(dir string, materialize bool) error {
	if !materialize {
		return nil
	}
	// Cache paths intentionally come from the caller or environment of the non-elevated process.
	// On Unix, callers validate the no-follow directory descriptor, ownership and permissions before cache use.
	// #nosec G703 -- caller-selected cache location; private creation followed by descriptor validation.
	return os.MkdirAll(dir, PrivateCacheDirMode)
}

// ResolveExistingCacheDir is the read-only counterpart of ResolveCacheDir.
func ResolveExistingCacheDir(customDir string) (string, error) {
	return resolveCacheDir(customDir, false)
}

// ResolveCacheDir resolves and creates the microfat cache directory with 0700 permissions.
// On Unix systems, it validates security invariants using descriptor-based pinning to prevent TOCTOU races.
func ResolveCacheDir(customDir string) (string, error) {
	return resolveCacheDir(customDir, true)
}

func resolveCacheDir(customDir string, materialize bool) (string, error) {
	fd, dir, err := resolveCacheDirFD(customDir, materialize)
	if err != nil {
		return "", err
	}
	if fd >= 0 {
		_ = closeDirFunc(fd)
	}
	return dir, nil
}

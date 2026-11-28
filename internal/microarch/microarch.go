// Package microarch provides runtime CPU microarchitecture level detection,
// feature probing, and variant resolution compatible with Go's GOAMD64 and GOARM64
// architecture levels.
package microarch

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"

	"golang.org/x/sys/cpu"
)

// Environment variable names recognized for runtime microarchitecture policy and tuning.
const (
	EnvForceLevel                = "MICROFAT_FORCE_LEVEL"
	EnvMaxLevel                  = "MICROFAT_MAX_LEVEL"
	EnvDisableVariants           = "MICROFAT_DISABLE_VARIANTS"
	EnvPolicy                    = "MICROFAT_POLICY"
	EnvAVX512DownclockProtection = "MICROFAT_AVX512_DOWNCLOCK_PROTECTION"
)

// Standard error definitions for microarch operations.
var (
	ErrNoMatchingVariant         = errors.New("no compatible microarchitecture variant found for host CPU")
	ErrEmptyVariants             = errors.New("available variants list is empty")
	ErrIncompatibleForcedVariant = errors.New("forced variant is incompatible with host CPU hardware")
	ErrVariantNotEmbedded        = errors.New("requested variant is not embedded in the fat binary")
)

// Standard policy preset names.
const (
	PolicyDefault     = "default"
	PolicySafeAVX512  = "safe_avx512"
	PolicyNoDownclock = "no_downclock"
)

// Policy defines CPU variant selection and dispatch rules.
type Policy struct {
	Name                      string   `json:"name,omitempty"`
	ForceLevel                string   `json:"force_level,omitempty"`
	MaxLevel                  string   `json:"max_level,omitempty"`
	DisabledVariants          []string `json:"disabled_variants,omitempty"`
	AVX512DownclockProtection bool     `json:"avx512_downclock_protection,omitempty"`
}

// PolicyResult contains the variant selection outcome along with telemetry metadata.
type PolicyResult struct {
	SelectedVariant string `json:"selected_variant"`
	PolicyApplied   string `json:"policy_applied,omitempty"`
	OverrideReason  string `json:"override_reason,omitempty"`
}

// Supported CPU architecture identifiers.
const (
	ArchAMD64 = "amd64"
	ArchARM64 = "arm64"
)

// AMD64 microarchitecture levels.
const (
	AMD64v1 = "v1"
	AMD64v2 = "v2"
	AMD64v3 = "v3"
	AMD64v4 = "v4"
)

// ARM64 microarchitecture levels.
const (
	ARM64v8_0 = "v8.0"
	ARM64v8_1 = "v8.1"
	ARM64v8_2 = "v8.2"
	ARM64v8_3 = "v8.3"
	ARM64v8_4 = "v8.4"
	ARM64v8_5 = "v8.5"
	ARM64v8_6 = "v8.6"
	ARM64v8_7 = "v8.7"
	ARM64v8_8 = "v8.8"
	ARM64v8_9 = "v8.9"
	ARM64v9_0 = "v9.0"
	ARM64v9_1 = "v9.1"
	ARM64v9_2 = "v9.2"
	ARM64v9_3 = "v9.3"
	ARM64v9_4 = "v9.4"
	ARM64v9_5 = "v9.5"
)

// Internal ranks for level comparisons.
const (
	rankUnknown  = -1
	rankBaseline = 1

	rankAMD64v1 = 1
	rankAMD64v2 = 2
	rankAMD64v3 = 3
	rankAMD64v4 = 4

	rankARM64v8_0 = 80
	rankARM64v8_1 = 81
	rankARM64v8_2 = 82
	rankARM64v8_3 = 83
	rankARM64v8_4 = 84
	rankARM64v8_5 = 85
	rankARM64v8_6 = 86
	rankARM64v8_7 = 87
	rankARM64v8_8 = 88
	rankARM64v8_9 = 89
	rankARM64v9_0 = 90
	rankARM64v9_1 = 91
	rankARM64v9_2 = 92
	rankARM64v9_3 = 93
	rankARM64v9_4 = 94
	rankARM64v9_5 = 95

	maxX86Features   = 21
	maxARM64Features = 40

	cpuInfoSplitParts = 2

	cpuidBasicLeafInfo     = 0x0
	cpuidBasicLeafFeatures = 0x1
	cpuidExtLeafInfo       = 0x80000000
	cpuidExtLeafFeatures   = 0x80000001

	cpuidLeaf1ECXMOVBEBit   = 22
	cpuidLeaf1ECXF16CBit    = 29
	cpuidLeafExt1ECXABMBit  = 5
	cpuidLeafExt1ECXLAHFBit = 0

	// Linux arm64 UAPI: arch/arm64/include/uapi/asm/hwcap.h (Linux v6.19).
	auxvAT_HWCAP  = 16
	auxvAT_HWCAP2 = 26
	hwcapGCS      = uint64(1) << 32
	hwcap2BF16    = uint64(1) << 14
	hwcap2SME     = uint64(1) << 23
	hwcap2WFXT    = uint64(1) << 31
	hwcap2SME2    = uint64(1) << 37
	hwcap2MOPS    = uint64(1) << 43
	hwcap2HBC     = uint64(1) << 44
)

var readLinuxAuxvARM64Func = readLinuxAuxvARM64

// LevelRequirement defines the prerequisite levels, required CPU instruction features,
// and official specification reference for a microarchitecture tier.
type LevelRequirement struct {
	Level            string                   `json:"level"`
	Prereqs          []string                 `json:"prereqs,omitempty"`
	RequiredFeatures []string                 `json:"required_features,omitempty"`
	CheckFeatures    func(ARM64Features) bool `json:"-"`
	SourceDoc        string                   `json:"source_doc"`
}

// ARM64LevelStatus represents the evaluation outcome and prerequisite diagnostic details for an ARM64 level.
type ARM64LevelStatus struct {
	Level            string   `json:"level"`
	Satisfied        bool     `json:"satisfied"`
	Prereqs          []string `json:"prereqs,omitempty"`
	MissingPrereqs   []string `json:"missing_prereqs,omitempty"`
	RequiredFeatures []string `json:"required_features,omitempty"`
	MissingFeatures  []string `json:"missing_features,omitempty"`
	SourceDoc        string   `json:"source_doc"`
}

// Info describes the host's operating system, architecture, highest microarchitecture
// level, and detected CPU instruction feature flags.
type Info struct {
	OS       string             `json:"os"`
	Arch     string             `json:"arch"`
	Level    string             `json:"level"`
	Features []string           `json:"features"`
	Levels   []ARM64LevelStatus `json:"levels,omitempty"`
}

// X86Features represents an inspectable set of x86/amd64 CPU feature flags.
type X86Features struct {
	HasLAHFSAHF bool
	HasCX16     bool
	HasPOPCNT   bool
	HasSSE3     bool
	HasSSSE3    bool
	HasSSE41    bool
	HasSSE42    bool
	HasAVX      bool
	HasAVX2     bool
	HasBMI1     bool
	HasBMI2     bool
	HasFMA      bool
	HasOSXSAVE  bool
	HasF16C     bool
	HasLZCNT    bool
	HasMOVBE    bool
	HasAVX512F  bool
	HasAVX512BW bool
	HasAVX512CD bool
	HasAVX512DQ bool
	HasAVX512VL bool
}

// ARM64Features represents an inspectable set of arm64 CPU feature flags.
type ARM64Features struct {
	HasFP       bool
	HasASIMD    bool
	HasATOMICS  bool
	HasCRC32    bool
	HasFPHP     bool
	HasASIMDHP  bool
	HasJSCVT    bool
	HasFCMA     bool
	HasLRCPC    bool
	HasDCPOP    bool
	HasASIMDDP  bool
	HasDIT      bool
	HasSVE      bool
	HasSVE2     bool
	HasI8MM     bool
	HasBF16     bool
	HasWFxT     bool
	HasSME      bool
	HasSME2     bool
	HasMOPS     bool
	HasNMI      bool
	HasHBC      bool
	HasGCS      bool
	HasTHE      bool
	HasAES      bool
	HasPMULL    bool
	HasSHA1     bool
	HasSHA2     bool
	HasSHA3     bool
	HasSHA512   bool
	HasSM3      bool
	HasSM4      bool
	HasASIMDFHM bool
	HasASIMDRDM bool
}

// Detect inspects the current host CPU and returns detailed Info.
func Detect() Info {
	return detectForArch(runtime.GOOS, runtime.GOARCH, currentX86Features(), currentARM64Features())
}

func detectForArch(goos, goarch string, x86Feat X86Features, armFeat ARM64Features) Info {
	info := Info{
		OS:   goos,
		Arch: goarch,
	}

	switch goarch {
	case ArchAMD64:
		info.Level = EvaluateAMD64(x86Feat)
		info.Features = extractX86FeatureList(x86Feat)
	case ArchARM64:
		var statuses []ARM64LevelStatus
		info.Level, statuses = EvaluateARM64Detailed(armFeat)
		info.Levels = statuses
		info.Features = extractARM64FeatureList(armFeat)
	default:
		info.Level = "v1"
	}

	return info
}

// CurrentLevel returns the host's highest supported Go microarchitecture level string
// (e.g., "v3" for AMD64 or "v8.2" for ARM64).
func CurrentLevel() string {
	return Detect().Level
}

// ReadPolicyFromEnv reads policy settings from ambient MICROFAT_* environment variables.
func ReadPolicyFromEnv() Policy {
	var p Policy
	p.ForceLevel = strings.TrimSpace(os.Getenv(EnvForceLevel))
	p.MaxLevel = strings.TrimSpace(os.Getenv(EnvMaxLevel))

	if dis := strings.TrimSpace(os.Getenv(EnvDisableVariants)); dis != "" {
		parts := strings.Split(dis, ",")
		p.DisabledVariants = make([]string, 0, len(parts))
		for _, v := range parts {
			v = strings.TrimSpace(v)
			if v != "" {
				p.DisabledVariants = append(p.DisabledVariants, v)
			}
		}
	}

	p.Name = strings.ToLower(strings.TrimSpace(os.Getenv(EnvPolicy)))

	avxVal := strings.ToLower(strings.TrimSpace(os.Getenv(EnvAVX512DownclockProtection)))
	if avxVal == "1" || avxVal == "true" || avxVal == "yes" || avxVal == "on" ||
		p.Name == PolicySafeAVX512 || p.Name == PolicyNoDownclock {
		p.AVX512DownclockProtection = true
	}

	return p
}

// BestMatchingVariant selects the highest microarchitecture variant from availableLevels
// that the current host CPU can execute. Returns an error if no compatible variant exists.
func BestMatchingVariant(availableLevels []string) (string, error) {
	if len(availableLevels) == 0 {
		return "", ErrEmptyVariants
	}

	info := Detect()
	res, err := SelectVariantForHost(info.Arch, info, availableLevels, Policy{})
	return res.SelectedVariant, err
}

// BestMatchingVariantFor evaluates availableLevels against a target arch and host level.
func BestMatchingVariantFor(arch, hostLevel string, availableLevels []string) (string, error) {
	res, err := SelectVariantWithPolicy(arch, hostLevel, availableLevels, Policy{})
	if err != nil {
		return "", err
	}
	return res.SelectedVariant, nil
}

// SelectVariantWithPolicy selects the optimal variant from availableLevels considering host CPU capabilities,
// explicit overrides, max level caps, denylisted variants, and CPU downclocking protection rules.
func SelectVariantWithPolicy(arch, hostLevel string, availableLevels []string, policy Policy) (PolicyResult, error) {
	host := Info{Arch: arch, Level: hostLevel}
	if strings.EqualFold(arch, ArchARM64) || strings.EqualFold(arch, "aarch64") {
		features := make(map[string]bool)
		collectARM64Requirements(Normalize(hostLevel), features)
		for feature := range features {
			host.Features = append(host.Features, feature)
		}
	}
	return SelectVariantForHost(arch, host, availableLevels, policy)
}

// SelectVariantForHost preserves detected feature information through compatibility filtering.
// A level-only caller should use SelectVariantWithPolicy for conservative guaranteed features.
func SelectVariantForHost(arch string, host Info, availableLevels []string, policy Policy) (PolicyResult, error) {
	if canonicalArch(arch) != canonicalArch(host.Arch) {
		return PolicyResult{}, fmt.Errorf("%w: host %s cannot execute %s", ErrNoMatchingVariant, host.Arch, arch)
	}
	if Rank(arch, host.Level) < 0 {
		return PolicyResult{}, fmt.Errorf("%w: unknown host level %q", ErrNoMatchingVariant, host.Level)
	}
	compatible := make([]string, 0, len(availableLevels))
	for _, level := range availableLevels {
		if hostSupports(host, level) {
			compatible = append(compatible, level)
		}
	}
	if policy.ForceLevel != "" && !hostSupports(host, policy.ForceLevel) {
		return PolicyResult{}, ErrIncompatibleForcedVariant
	}
	if len(availableLevels) > 0 && len(compatible) == 0 {
		return PolicyResult{}, ErrNoMatchingVariant
	}
	return selectCompatibleVariant(arch, host.Level, compatible, policy)
}

func canonicalArch(arch string) string {
	switch strings.ToLower(arch) {
	case "aarch64":
		return ArchARM64
	case "x86_64", "x86-64":
		return ArchAMD64
	default:
		return strings.ToLower(arch)
	}
}

func collectARM64Requirements(level string, features map[string]bool) bool {
	req, ok := arm64RequirementsMap[level]
	if !ok {
		return false
	}
	for _, prerequisite := range req.Prereqs {
		if !collectARM64Requirements(prerequisite, features) {
			return false
		}
	}
	for _, feature := range req.RequiredFeatures {
		features[feature] = true
	}
	return true
}

func hostSupports(host Info, level string) bool {
	if canonicalArch(host.Arch) != ArchARM64 {
		rank := Rank(host.Arch, level)
		return rank >= 0 && rank <= Rank(host.Arch, host.Level)
	}
	required := make(map[string]bool)
	if !collectARM64Requirements(Normalize(level), required) {
		return false
	}
	for _, feature := range host.Features {
		delete(required, feature)
	}
	return len(required) == 0
}

// TierSatisfies reports whether every CPU capable of executing targetTier is guaranteed
// to support all baseline features required by requiredTier.
// On amd64 this follows the linear v1..v4 chain; on arm64 this follows the prerequisite DAG
// (for example, v8.5 satisfies both v8.6 and v9.0, whereas v8.6 and v9.0 are mutually incomparable).
func TierSatisfies(arch, requiredTier, targetTier string) bool {
	arch = canonicalArch(arch)
	if arch != ArchAMD64 && arch != ArchARM64 {
		return false
	}
	reqNorm := Normalize(requiredTier)
	tgtNorm := Normalize(targetTier)
	reqRank := Rank(arch, reqNorm)
	tgtRank := Rank(arch, tgtNorm)
	if reqRank < 0 || tgtRank < 0 {
		return false
	}
	if arch == ArchAMD64 {
		return reqRank <= tgtRank
	}
	reqFeatures := make(map[string]bool)
	tgtFeatures := make(map[string]bool)
	_ = collectARM64Requirements(reqNorm, reqFeatures)
	_ = collectARM64Requirements(tgtNorm, tgtFeatures)
	for feat := range reqFeatures {
		if !tgtFeatures[feat] {
			return false
		}
	}
	return true
}

func selectCompatibleVariant(arch, hostLevel string, availableLevels []string, policy Policy) (PolicyResult, error) {
	if len(availableLevels) == 0 {
		return PolicyResult{}, ErrEmptyVariants
	}

	hostRank := Rank(arch, hostLevel)

	if policy.ForceLevel != "" {
		return resolveForcedVariant(arch, hostRank, hostLevel, availableLevels, policy.ForceLevel)
	}

	if hostRank < 0 {
		return PolicyResult{}, fmt.Errorf("unknown host level %q for target architecture %s", hostLevel, arch)
	}

	effectiveMaxRank, policyApplied, overrideReason := computeEffectiveMaxRank(arch, hostRank, policy)
	disabledSet := buildDisabledSet(policy.DisabledVariants)
	if len(disabledSet) > 0 && policyApplied == "" {
		policyApplied = "disable_variants"
		overrideReason = fmt.Sprintf("MICROFAT_DISABLE_VARIANTS=%s", strings.Join(policy.DisabledVariants, ","))
	}

	candidates := filterAndRankCandidates(arch, hostRank, effectiveMaxRank, availableLevels, disabledSet)
	if len(candidates) == 0 {
		return PolicyResult{}, fmt.Errorf("%w (host: %s %s, available: %v)", ErrNoMatchingVariant, arch, hostLevel, availableLevels)
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].rank > candidates[j].rank
	})

	return PolicyResult{
		SelectedVariant: candidates[0].original,
		PolicyApplied:   policyApplied,
		OverrideReason:  overrideReason,
	}, nil
}

func resolveForcedVariant(arch string, hostRank int, hostLevel string, availableLevels []string, forceLevel string) (PolicyResult, error) {
	normForced := Normalize(forceLevel)
	forcedRank := Rank(arch, normForced)
	if forcedRank < 0 {
		return PolicyResult{}, fmt.Errorf("%w: unknown variant level %q", ErrIncompatibleForcedVariant, forceLevel)
	}
	if hostRank >= 0 && forcedRank > hostRank {
		return PolicyResult{}, fmt.Errorf("%w: forced variant %s (rank %d) exceeds host CPU %s %s (rank %d)",
			ErrIncompatibleForcedVariant, normForced, forcedRank, arch, hostLevel, hostRank)
	}

	for _, lvl := range availableLevels {
		if Normalize(lvl) == normForced {
			return PolicyResult{
				SelectedVariant: lvl,
				PolicyApplied:   "force_level",
				OverrideReason:  fmt.Sprintf("MICROFAT_FORCE_LEVEL=%s", forceLevel),
			}, nil
		}
	}
	return PolicyResult{}, fmt.Errorf("%w: %s (available: %v)", ErrVariantNotEmbedded, forceLevel, availableLevels)
}

func computeEffectiveMaxRank(arch string, hostRank int, policy Policy) (int, string, string) {
	explicitMaxRank := -1
	hasExplicitMax := false
	if policy.MaxLevel != "" {
		explicitMaxRank = Rank(arch, Normalize(policy.MaxLevel))
		hasExplicitMax = explicitMaxRank >= 0
	}

	isSafeAVX512 := policy.AVX512DownclockProtection || policy.Name == PolicySafeAVX512 || policy.Name == PolicyNoDownclock
	applyAVX512Cap := isSafeAVX512 && canonicalArch(arch) == ArchAMD64 && hostRank >= rankAMD64v4 && isSkylakeXOrCascadeLakeFunc()

	effectiveMaxRank, reasonCode := effectivePolicyMaxRank(hostRank, explicitMaxRank, hasExplicitMax, applyAVX512Cap, rankAMD64v3)
	switch reasonCode {
	case policyReasonMaxLevel:
		return effectiveMaxRank, "max_level", fmt.Sprintf("MICROFAT_MAX_LEVEL=%s", policy.MaxLevel)
	case policyReasonAVX512Cap:
		return effectiveMaxRank, "avx512_downclock_protection",
			"Intel Skylake-X/Cascade Lake AVX-512 downclocking protection applied (capped at v3)"
	default:
		return effectiveMaxRank, "", ""
	}
}

func buildDisabledSet(disabled []string) map[string]struct{} {
	disabledSet := make(map[string]struct{}, len(disabled))
	for _, d := range disabled {
		disabledSet[Normalize(d)] = struct{}{}
	}
	return disabledSet
}

type variantCandidate struct {
	original string
	norm     string
	rank     int
}

func filterAndRankCandidates(
	arch string,
	hostRank int,
	effectiveMaxRank int,
	availableLevels []string,
	disabledSet map[string]struct{},
) []variantCandidate {
	candidates := make([]variantCandidate, 0, len(availableLevels))
	for _, lvl := range availableLevels {
		norm := Normalize(lvl)
		r := Rank(arch, norm)
		_, disabled := disabledSet[norm]
		if !candidateAllowedByPolicy(r, hostRank, effectiveMaxRank, disabled) {
			continue
		}
		candidates = append(candidates, variantCandidate{
			original: lvl,
			norm:     norm,
			rank:     r,
		})
	}
	return candidates
}

// IsSupported checks if the specified microarchitecture level can run on the current host.
func IsSupported(level string) bool {
	info := Detect()
	return hostSupports(info, level)
}

// Normalize cleans up variant strings (e.g. "amd64_v3" -> "v3", "V3" -> "v3", "v8.0" -> "v8.0", "arm64-v8.2" -> "v8.2").
func Normalize(level string) string {
	l := strings.ToLower(strings.TrimSpace(level))
	l = strings.TrimPrefix(l, "linux_")
	l = strings.TrimPrefix(l, "darwin_")
	l = strings.TrimPrefix(l, "windows_")
	l = strings.TrimPrefix(l, "amd64_")
	l = strings.TrimPrefix(l, "amd64-")
	l = strings.TrimPrefix(l, "arm64_")
	l = strings.TrimPrefix(l, "arm64-")
	l = strings.TrimPrefix(l, "x86_64_")
	l = strings.TrimPrefix(l, "x86_64-")
	l = strings.TrimPrefix(l, "x86-64_")
	l = strings.TrimPrefix(l, "x86-64-")
	l = strings.TrimPrefix(l, "aarch64_")
	l = strings.TrimPrefix(l, "aarch64-")

	if l == "" {
		return "v1"
	}
	if !strings.HasPrefix(l, "v") {
		l = "v" + l
	}
	return l
}

// Rank maps a normalized level string to an integer rank for comparison.
// Returns -1 if the level is unknown.
//
//revive:disable-next-line:cyclomatic Keep the static architecture rank mapping explicit; Revive counts default arms unlike gocyclo.
func Rank(arch, level string) int {
	norm := Normalize(level)
	switch strings.ToLower(arch) {
	case ArchAMD64, "x86_64", "x86-64":
		switch norm {
		case AMD64v1:
			return rankAMD64v1
		case AMD64v2:
			return rankAMD64v2
		case AMD64v3:
			return rankAMD64v3
		case AMD64v4:
			return rankAMD64v4
		default:
			return rankUnknown
		}
	case ArchARM64, "aarch64":
		switch norm {
		case ARM64v8_0:
			return rankARM64v8_0
		case ARM64v8_1:
			return rankARM64v8_1
		case ARM64v8_2:
			return rankARM64v8_2
		case ARM64v8_3:
			return rankARM64v8_3
		case ARM64v8_4:
			return rankARM64v8_4
		case ARM64v8_5:
			return rankARM64v8_5
		case ARM64v8_6:
			return rankARM64v8_6
		case ARM64v8_7:
			return rankARM64v8_7
		case ARM64v8_8:
			return rankARM64v8_8
		case ARM64v8_9:
			return rankARM64v8_9
		case ARM64v9_0:
			return rankARM64v9_0
		case ARM64v9_1:
			return rankARM64v9_1
		case ARM64v9_2:
			return rankARM64v9_2
		case ARM64v9_3:
			return rankARM64v9_3
		case ARM64v9_4:
			return rankARM64v9_4
		case ARM64v9_5:
			return rankARM64v9_5
		default:
			return rankUnknown
		}
	default:
		if norm == "v1" {
			return rankBaseline
		}
		return rankUnknown
	}
}

// Compare compares two microarchitecture levels for the given architecture.
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func Compare(arch, a, b string) int {
	ra := Rank(arch, a)
	rb := Rank(arch, b)
	if ra > rb {
		return 1
	}
	if ra < rb {
		return -1
	}
	return 0
}

// EvaluateAMD64 computes the highest AMD64 level supported by the given feature set.
func EvaluateAMD64(f X86Features) string {
	// v2: LAHF/SAHF (64-bit mode), CMPXCHG16B, POPCNT, SSE3, SSSE3, SSE4.1, SSE4.2
	hasV2 := f.HasLAHFSAHF && f.HasCX16 && f.HasPOPCNT && f.HasSSE3 && f.HasSSSE3 && f.HasSSE41 && f.HasSSE42
	if !hasV2 {
		return AMD64v1
	}

	// v3: v2 + AVX, AVX2, BMI1, BMI2, FMA, OSXSAVE, F16C, LZCNT, MOVBE
	hasV3 := hasV2 && f.HasAVX && f.HasAVX2 && f.HasBMI1 && f.HasBMI2 && f.HasFMA && f.HasOSXSAVE &&
		f.HasF16C && f.HasLZCNT && f.HasMOVBE
	if !hasV3 {
		return AMD64v2
	}

	// v4: v3 + AVX512F, AVX512BW, AVX512CD, AVX512DQ, AVX512VL
	hasV4 := hasV3 && f.HasAVX512F && f.HasAVX512BW && f.HasAVX512CD && f.HasAVX512DQ && f.HasAVX512VL
	if !hasV4 {
		return AMD64v3
	}

	return AMD64v4
}

// arm64LevelRequirements declares the feature requirements and prerequisite hierarchy for ARM64 levels.
//
// Source of Truth & Compatibility Model:
// Microfat models ARM64 capabilities based on the Arm Architecture Reference Manual (ARM DDI 0487)
// ISA specifications and Linux auxiliary vector feature bits (AT_HWCAP / AT_HWCAP2), aligned with
// the Go toolchain's GOARM64 level hierarchy (v8.0 through v9.5).
// While the Go compiler (src/internal/buildcfg/cfg.go) accepts GOARM64 target levels and emits specific
// instructions (such as mandatory LSE atomics starting at v8.1), Microfat establishes a granular, forward-compatible
// hardware capability contract for every ISA milestone (including v8.8 MOPS/NMI/HBC and v8.9 GCS/THE)
// to select only levels whose requirements have been observed. NMI and THE have no safe probe in
// the published Linux userspace ABI, so native automatic selection cannot satisfy v8.8 or v8.9.
// Packing/ranking these levels remains supported; the separate v9.x prerequisite branch is unchanged.
var arm64LevelRequirements = []LevelRequirement{
	{
		Level:            ARM64v8_0,
		Prereqs:          nil,
		RequiredFeatures: []string{"fp", "asimd"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasFP && f.HasASIMD
		},
		SourceDoc: "Go compiler GOARM64=v8.0: Base 64-bit ARM architecture with floating-point and Advanced SIMD (NEON)",
	},
	{
		Level:            ARM64v8_1,
		Prereqs:          []string{ARM64v8_0},
		RequiredFeatures: []string{"atomics", "crc32"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasATOMICS && f.HasCRC32
		},
		SourceDoc: "Go compiler GOARM64=v8.1: v8.0 + Large System Extensions (LSE/ATOMICS) and CRC32 instructions",
	},
	{
		Level:            ARM64v8_2,
		Prereqs:          []string{ARM64v8_1},
		RequiredFeatures: []string{"fphp", "asimdhp"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasFPHP && f.HasASIMDHP
		},
		SourceDoc: "Go compiler GOARM64=v8.2: v8.1 + Half-precision floating-point (FPHP) and Advanced SIMD half-precision (ASIMDHP)",
	},
	{
		Level:            ARM64v8_3,
		Prereqs:          []string{ARM64v8_2},
		RequiredFeatures: []string{"jscvt", "fcma", "lrcpc"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasJSCVT && f.HasFCMA && f.HasLRCPC
		},
		SourceDoc: "Go compiler GOARM64=v8.3: v8.2 + JSCVT, FCMA, and LRCPC instructions",
	},
	{
		Level:            ARM64v8_4,
		Prereqs:          []string{ARM64v8_3},
		RequiredFeatures: []string{"dcpop", "asimddp"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasDCPOP && f.HasASIMDDP
		},
		SourceDoc: "Go compiler GOARM64=v8.4: v8.3 + DCPOP and ASIMDDP instructions",
	},
	{
		Level:            ARM64v8_5,
		Prereqs:          []string{ARM64v8_4},
		RequiredFeatures: []string{"dit"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasDIT
		},
		SourceDoc: "Go compiler GOARM64=v8.5: v8.4 + Data Independent Timing (DIT)",
	},
	{
		Level:            ARM64v8_6,
		Prereqs:          []string{ARM64v8_5},
		RequiredFeatures: []string{"i8mm", "bf16"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasI8MM && f.HasBF16
		},
		SourceDoc: "Go compiler GOARM64=v8.6: v8.5 + Int8 matrix multiplication (I8MM) and BFloat16 instructions (BF16)",
	},
	{
		Level:            ARM64v8_7,
		Prereqs:          []string{ARM64v8_6},
		RequiredFeatures: []string{"wfxt"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasWFxT
		},
		SourceDoc: "Go compiler GOARM64=v8.7: v8.6 + Wait For Event/Interrupt with Timeout instructions (WFxT / WFIT / WFIS)",
	},
	{
		Level:            ARM64v8_8,
		Prereqs:          []string{ARM64v8_7},
		RequiredFeatures: []string{"mops", "nmi", "hbc"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasMOPS && f.HasNMI && f.HasHBC
		},
		SourceDoc: "Microfat v8.8 contract: v8.7 + MOPS, NMI and HBC; native NMI detection is unavailable",
	},
	{
		Level:            ARM64v8_9,
		Prereqs:          []string{ARM64v8_8},
		RequiredFeatures: []string{"gcs", "the"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasGCS && f.HasTHE
		},
		SourceDoc: "Microfat v8.9 contract: v8.8 + GCS and THE; native THE detection is unavailable",
	},
	{
		Level:            ARM64v9_0,
		Prereqs:          []string{ARM64v8_5},
		RequiredFeatures: []string{"sve"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasSVE
		},
		SourceDoc: "Go compiler GOARM64=v9.0: v8.5 + Scalable Vector Extension (SVE)",
	},
	{
		Level:            ARM64v9_1,
		Prereqs:          []string{ARM64v9_0, ARM64v8_6},
		RequiredFeatures: nil,
		CheckFeatures: func(f ARM64Features) bool {
			return true
		},
		SourceDoc: "Go compiler GOARM64=v9.1: v9.0 + v8.6 (includes SVE, I8MM, BF16, and DIT)",
	},
	{
		Level:            ARM64v9_2,
		Prereqs:          []string{ARM64v9_1},
		RequiredFeatures: []string{"sve2"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasSVE2
		},
		SourceDoc: "Go compiler GOARM64=v9.2: v9.1 + Scalable Vector Extension 2 (SVE2)",
	},
	{
		Level:            ARM64v9_3,
		Prereqs:          []string{ARM64v9_2},
		RequiredFeatures: []string{"sme"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasSME
		},
		SourceDoc: "Go compiler GOARM64=v9.3: v9.2 + Scalable Matrix Extension (SME)",
	},
	{
		Level:            ARM64v9_4,
		Prereqs:          []string{ARM64v9_3},
		RequiredFeatures: nil,
		CheckFeatures: func(f ARM64Features) bool {
			return true
		},
		SourceDoc: "Go compiler GOARM64=v9.4: v9.3 baseline architecture level",
	},
	{
		Level:            ARM64v9_5,
		Prereqs:          []string{ARM64v9_4},
		RequiredFeatures: []string{"sme2"},
		CheckFeatures: func(f ARM64Features) bool {
			return f.HasSME2
		},
		SourceDoc: "Go compiler GOARM64=v9.5: v9.4 + Scalable Matrix Extension 2 (SME2)",
	},
}

var arm64RequirementsMap = func() map[string]LevelRequirement {
	m := make(map[string]LevelRequirement, len(arm64LevelRequirements))
	for _, req := range arm64LevelRequirements {
		m[req.Level] = req
	}
	return m
}()

var arm64OrderedLevels = []string{
	ARM64v9_5,
	ARM64v9_4,
	ARM64v9_3,
	ARM64v9_2,
	ARM64v9_1,
	ARM64v9_0,
	ARM64v8_9,
	ARM64v8_8,
	ARM64v8_7,
	ARM64v8_6,
	ARM64v8_5,
	ARM64v8_4,
	ARM64v8_3,
	ARM64v8_2,
	ARM64v8_1,
	ARM64v8_0,
}

// ARM64Requirements returns a copy of the declarative list of ARM64 microarchitecture level requirements.
func ARM64Requirements() []LevelRequirement {
	reqs := make([]LevelRequirement, len(arm64LevelRequirements))
	copy(reqs, arm64LevelRequirements)
	return reqs
}

// EvaluateARM64 computes the highest ARM64 level supported by the given feature set.
func EvaluateARM64(f ARM64Features) string {
	satisfiedCache := make(map[string]bool, len(arm64LevelRequirements))
	for _, lvl := range arm64OrderedLevels {
		if checkARM64LevelSatisfied(lvl, f, satisfiedCache, make(map[string]bool)) {
			return lvl
		}
	}
	return ARM64v8_0
}

func checkARM64LevelSatisfied(level string, f ARM64Features, cache map[string]bool, visiting map[string]bool) bool {
	if sat, ok := cache[level]; ok {
		return sat
	}
	if visiting[level] {
		return false
	}
	visiting[level] = true
	defer delete(visiting, level)

	req, exists := arm64RequirementsMap[level]
	if !exists {
		cache[level] = false
		return false
	}

	if req.CheckFeatures != nil && !req.CheckFeatures(f) {
		cache[level] = false
		return false
	}

	for _, prereq := range req.Prereqs {
		if !checkARM64LevelSatisfied(prereq, f, cache, visiting) {
			cache[level] = false
			return false
		}
	}

	cache[level] = true
	return true
}

// EvaluateARM64Detailed evaluates f against all ARM64 level requirements and returns the highest satisfied level
// along with a detailed status list for every level (in descending rank order).
func EvaluateARM64Detailed(f ARM64Features) (string, []ARM64LevelStatus) {
	satisfiedCache := make(map[string]bool, len(arm64LevelRequirements))
	statuses := make([]ARM64LevelStatus, 0, len(arm64OrderedLevels))
	highestLevel := ARM64v8_0

	for _, lvl := range arm64OrderedLevels {
		req := arm64RequirementsMap[lvl]
		status := ARM64LevelStatus{
			Level:            lvl,
			Prereqs:          req.Prereqs,
			RequiredFeatures: req.RequiredFeatures,
			SourceDoc:        req.SourceDoc,
		}

		if req.CheckFeatures != nil && !req.CheckFeatures(f) {
			status.MissingFeatures = findMissingARM64Features(req.RequiredFeatures, f)
		}

		for _, prereq := range req.Prereqs {
			if !checkARM64LevelSatisfied(prereq, f, satisfiedCache, make(map[string]bool)) {
				status.MissingPrereqs = append(status.MissingPrereqs, prereq)
			}
		}

		isSat := len(status.MissingFeatures) == 0 && len(status.MissingPrereqs) == 0
		status.Satisfied = isSat
		satisfiedCache[lvl] = isSat

		if isSat && highestLevel == ARM64v8_0 && lvl != ARM64v8_0 {
			highestLevel = lvl
		}

		statuses = append(statuses, status)
	}

	if highestLevel == ARM64v8_0 {
		if checkARM64LevelSatisfied(ARM64v8_0, f, satisfiedCache, make(map[string]bool)) {
			highestLevel = ARM64v8_0
		}
	}

	return highestLevel, statuses
}

func findMissingARM64Features(required []string, f ARM64Features) []string {
	var missing []string
	for _, feat := range required {
		if !hasARM64NamedFeature(feat, f) {
			missing = append(missing, feat)
		}
	}
	return missing
}

//revive:disable-next-line:cyclomatic Keep the static feature mapping explicit without reflection or runtime dispatch tables.
func hasARM64NamedFeature(name string, f ARM64Features) bool {
	switch name {
	case "fp":
		return f.HasFP
	case "asimd":
		return f.HasASIMD
	case "atomics":
		return f.HasATOMICS
	case "crc32":
		return f.HasCRC32
	case "fphp":
		return f.HasFPHP
	case "asimdhp":
		return f.HasASIMDHP
	case "jscvt":
		return f.HasJSCVT
	case "fcma":
		return f.HasFCMA
	case "lrcpc":
		return f.HasLRCPC
	case "dcpop":
		return f.HasDCPOP
	case "asimddp":
		return f.HasASIMDDP
	case "dit":
		return f.HasDIT
	case "i8mm":
		return f.HasI8MM
	case "bf16":
		return f.HasBF16
	case "wfxt":
		return f.HasWFxT
	case "sve":
		return f.HasSVE
	case "sve2":
		return f.HasSVE2
	case "sme":
		return f.HasSME
	case "sme2":
		return f.HasSME2
	case "mops":
		return f.HasMOPS
	case "nmi":
		return f.HasNMI
	case "hbc":
		return f.HasHBC
	case "gcs":
		return f.HasGCS
	case "the":
		return f.HasTHE
	default:
		return false
	}
}

func currentX86Features() X86Features {
	// CPUID is the exclusive authoritative source of truth for AMD64 instruction feature flags.
	// We query golang.org/x/sys/cpu alongside native assembly CPUID leaf probing for extra features.
	hasF16C, hasLZCNT, hasMOVBE, hasLAHFSAHF := probeX86ExtraFeaturesFunc()

	return X86Features{
		HasLAHFSAHF: hasLAHFSAHF, HasCX16: cpu.X86.HasCX16,
		HasPOPCNT:   cpu.X86.HasPOPCNT,
		HasSSE3:     cpu.X86.HasSSE3,
		HasSSSE3:    cpu.X86.HasSSSE3,
		HasSSE41:    cpu.X86.HasSSE41,
		HasSSE42:    cpu.X86.HasSSE42,
		HasAVX:      cpu.X86.HasAVX,
		HasAVX2:     cpu.X86.HasAVX2,
		HasBMI1:     cpu.X86.HasBMI1,
		HasBMI2:     cpu.X86.HasBMI2,
		HasFMA:      cpu.X86.HasFMA,
		HasOSXSAVE:  cpu.X86.HasOSXSAVE,
		HasF16C:     hasF16C,
		HasLZCNT:    hasLZCNT,
		HasMOVBE:    hasMOVBE,
		HasAVX512F:  cpu.X86.HasAVX512F,
		HasAVX512BW: cpu.X86.HasAVX512BW,
		HasAVX512CD: cpu.X86.HasAVX512CD,
		HasAVX512DQ: cpu.X86.HasAVX512DQ,
		HasAVX512VL: cpu.X86.HasAVX512VL,
	}
}

func currentARM64Features() ARM64Features {
	feat := ARM64Features{
		HasFP:       cpu.ARM64.HasFP,
		HasASIMD:    cpu.ARM64.HasASIMD,
		HasATOMICS:  cpu.ARM64.HasATOMICS,
		HasCRC32:    cpu.ARM64.HasCRC32,
		HasFPHP:     cpu.ARM64.HasFPHP,
		HasASIMDHP:  cpu.ARM64.HasASIMDHP,
		HasJSCVT:    cpu.ARM64.HasJSCVT,
		HasFCMA:     cpu.ARM64.HasFCMA,
		HasLRCPC:    cpu.ARM64.HasLRCPC,
		HasDCPOP:    cpu.ARM64.HasDCPOP,
		HasASIMDDP:  cpu.ARM64.HasASIMDDP,
		HasDIT:      cpu.ARM64.HasDIT,
		HasSVE:      cpu.ARM64.HasSVE,
		HasSVE2:     cpu.ARM64.HasSVE2,
		HasI8MM:     cpu.ARM64.HasI8MM,
		HasAES:      cpu.ARM64.HasAES,
		HasPMULL:    cpu.ARM64.HasPMULL,
		HasSHA1:     cpu.ARM64.HasSHA1,
		HasSHA2:     cpu.ARM64.HasSHA2,
		HasSHA3:     cpu.ARM64.HasSHA3,
		HasSHA512:   cpu.ARM64.HasSHA512,
		HasSM3:      cpu.ARM64.HasSM3,
		HasSM4:      cpu.ARM64.HasSM4,
		HasASIMDFHM: cpu.ARM64.HasASIMDFHM,
		HasASIMDRDM: cpu.ARM64.HasASIMDRDM,
	}

	if runtime.GOOS == "linux" && readLinuxAuxvARM64Func != nil {
		auxv := readLinuxAuxvARM64Func()
		feat.HasBF16 = auxv.HasBF16
		feat.HasWFxT = auxv.HasWFxT
		feat.HasSME = auxv.HasSME
		feat.HasSME2 = auxv.HasSME2
		feat.HasMOPS = auxv.HasMOPS
		feat.HasHBC = auxv.HasHBC
		feat.HasGCS = auxv.HasGCS
	}
	// Do not infer NMI/THE from other feature bits, CPU names or compiler target levels.

	return feat
}

type x86CPUModelInfo struct {
	Vendor   string
	Family   int
	Model    int
	Stepping int
}

var (
	readCPUInfoX86Func          = readLinuxCPUInfoX86
	probeX86ExtraFeaturesFunc   = probeX86ExtraFeatures
	isSkylakeXOrCascadeLakeFunc = isHostSkylakeXOrCascadeLake
)

func probeX86ExtraFeatures() (hasF16C, hasLZCNT, hasMOVBE, hasLAHFSAHF bool) {
	if runtime.GOARCH != ArchAMD64 {
		return false, false, false, false
	}

	return probeX86ExtraFeaturesWithCPUID(cpuid)
}

func probeX86ExtraFeaturesWithCPUID(query func(uint32, uint32) (uint32, uint32, uint32, uint32)) (
	hasF16C, hasLZCNT, hasMOVBE, hasLAHFSAHF bool,
) {
	maxBasic, _, _, _ := query(cpuidBasicLeafInfo, 0)
	if maxBasic >= cpuidBasicLeafFeatures {
		_, _, ecx, _ := query(cpuidBasicLeafFeatures, 0)
		hasMOVBE = (ecx & (1 << cpuidLeaf1ECXMOVBEBit)) != 0
		hasF16C = (ecx & (1 << cpuidLeaf1ECXF16CBit)) != 0
	}

	maxExt, _, _, _ := query(cpuidExtLeafInfo, 0)
	if maxExt >= cpuidExtLeafFeatures {
		_, _, ecx, _ := query(cpuidExtLeafFeatures, 0)
		hasLZCNT = (ecx & (1 << cpuidLeafExt1ECXABMBit)) != 0
		hasLAHFSAHF = (ecx & (1 << cpuidLeafExt1ECXLAHFBit)) != 0
	}

	return hasF16C, hasLZCNT, hasMOVBE, hasLAHFSAHF
}

// IsAVX512DownclockingRisk reports whether the host CPU is an AMD64 processor subject to
// AVX-512 frequency downclocking (such as Intel Skylake-X or Cascade Lake Xeon).
func IsAVX512DownclockingRisk() bool {
	return isSkylakeXOrCascadeLakeFunc()
}

func isHostSkylakeXOrCascadeLake() bool {
	if runtime.GOARCH != ArchAMD64 {
		return false
	}
	info := readCPUInfoX86Func()
	// Intel Family 6, Model 85 (0x55) is Skylake-X / Cascade Lake / Cooper Lake Xeon
	const (
		intelFamily6    = 6
		skylakeXModel85 = 85
	)
	return (info.Vendor == "GenuineIntel" || info.Vendor == "") && info.Family == intelFamily6 && info.Model == skylakeXModel85
}

func readLinuxCPUInfoX86() x86CPUModelInfo {
	// #nosec G304 -- reading linux system cpuinfo
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return x86CPUModelInfo{}
	}
	defer func() { _ = f.Close() }()
	return parseLinuxCPUInfoX86(f)
}

func parseLinuxCPUInfoX86(r io.Reader) x86CPUModelInfo {
	var info x86CPUModelInfo
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		parts := strings.SplitN(line, ":", cpuInfoSplitParts)
		if len(parts) < cpuInfoSplitParts {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch key {
		case "vendor_id":
			if info.Vendor == "" {
				info.Vendor = val
			}
		case "cpu family":
			if info.Family == 0 {
				var fam int
				if _, err := fmt.Sscanf(val, "%d", &fam); err == nil {
					info.Family = fam
				}
			}
		case "model":
			if info.Model == 0 {
				var mod int
				if _, err := fmt.Sscanf(val, "%d", &mod); err == nil {
					info.Model = mod
				}
			}
		case "stepping":
			if info.Stepping == 0 {
				var step int
				if _, err := fmt.Sscanf(val, "%d", &step); err == nil {
					info.Stepping = step
				}
			}
		}
		if info.Vendor != "" && info.Family != 0 && info.Model != 0 && info.Stepping != 0 {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return info
	}
	return info
}

func parseLinuxAuxvARM64(data []byte) ARM64Features {
	const (
		entrySize    = 16
		tagOffset    = 0
		valOffset    = 8
		valEndOffset = 16
	)
	var features ARM64Features
	for i := 0; i+entrySize <= len(data); i += entrySize {
		tag := binary.LittleEndian.Uint64(data[i+tagOffset : i+valOffset])
		val := binary.LittleEndian.Uint64(data[i+valOffset : i+valEndOffset])
		if tag == 0 {
			break
		}
		switch tag {
		case auxvAT_HWCAP:
			features.HasGCS = (val & hwcapGCS) != 0
		case auxvAT_HWCAP2:
			features.HasBF16 = (val & hwcap2BF16) != 0
			features.HasWFxT = (val & hwcap2WFXT) != 0
			features.HasSME = (val & hwcap2SME) != 0
			features.HasSME2 = (val & hwcap2SME2) != 0
			features.HasMOPS = (val & hwcap2MOPS) != 0
			features.HasHBC = (val & hwcap2HBC) != 0
		}
	}
	return features
}

func readLinuxAuxvARM64() ARM64Features {
	return readLinuxAuxvARM64FromPath("/proc/self/auxv")
}

func readLinuxAuxvARM64FromPath(path string) ARM64Features {
	// #nosec G304 -- called with the fixed Linux auxiliary vector path or controlled test fixtures
	data, err := os.ReadFile(path)
	if err != nil {
		return ARM64Features{}
	}
	return parseLinuxAuxvARM64(data)
}

func extractX86FeatureList(f X86Features) []string {
	list := make([]string, 0, maxX86Features)
	if f.HasLAHFSAHF {
		list = append(list, "lahf_lm")
	}
	if f.HasCX16 {
		list = append(list, "cx16")
	}
	if f.HasPOPCNT {
		list = append(list, "popcnt")
	}
	if f.HasSSE3 {
		list = append(list, "sse3")
	}
	if f.HasSSSE3 {
		list = append(list, "ssse3")
	}
	if f.HasSSE41 {
		list = append(list, "sse4.1")
	}
	if f.HasSSE42 {
		list = append(list, "sse4.2")
	}
	if f.HasAVX {
		list = append(list, "avx")
	}
	if f.HasAVX2 {
		list = append(list, "avx2")
	}
	if f.HasBMI1 {
		list = append(list, "bmi1")
	}
	if f.HasBMI2 {
		list = append(list, "bmi2")
	}
	if f.HasFMA {
		list = append(list, "fma")
	}
	if f.HasOSXSAVE {
		list = append(list, "osxsave")
	}
	if f.HasF16C {
		list = append(list, "f16c")
	}
	if f.HasLZCNT {
		list = append(list, "lzcnt")
	}
	if f.HasMOVBE {
		list = append(list, "movbe")
	}
	if f.HasAVX512F {
		list = append(list, "avx512f")
	}
	if f.HasAVX512BW {
		list = append(list, "avx512bw")
	}
	if f.HasAVX512CD {
		list = append(list, "avx512cd")
	}
	if f.HasAVX512DQ {
		list = append(list, "avx512dq")
	}
	if f.HasAVX512VL {
		list = append(list, "avx512vl")
	}
	return list
}

func extractARM64FeatureList(f ARM64Features) []string {
	list := make([]string, 0, maxARM64Features)
	list = appendSIMDFeatureList(list, f)
	list = appendCryptoFeatureList(list, f)
	list = appendCoreFeatureList(list, f)
	return list
}

func appendSIMDFeatureList(list []string, f ARM64Features) []string {
	if f.HasFP {
		list = append(list, "fp")
	}
	if f.HasASIMD {
		list = append(list, "asimd")
	}
	if f.HasFPHP {
		list = append(list, "fphp")
	}
	if f.HasASIMDHP {
		list = append(list, "asimdhp")
	}
	if f.HasASIMDDP {
		list = append(list, "asimddp")
	}
	if f.HasSVE {
		list = append(list, "sve")
	}
	if f.HasSVE2 {
		list = append(list, "sve2")
	}
	if f.HasI8MM {
		list = append(list, "i8mm")
	}
	if f.HasBF16 {
		list = append(list, "bf16")
	}
	if f.HasSME {
		list = append(list, "sme")
	}
	if f.HasSME2 {
		list = append(list, "sme2")
	}
	if f.HasASIMDFHM {
		list = append(list, "asimdfhm")
	}
	if f.HasASIMDRDM {
		list = append(list, "asimdrdm")
	}
	return list
}

func appendCryptoFeatureList(list []string, f ARM64Features) []string {
	if f.HasAES {
		list = append(list, "aes")
	}
	if f.HasPMULL {
		list = append(list, "pmull")
	}
	if f.HasSHA1 {
		list = append(list, "sha1")
	}
	if f.HasSHA2 {
		list = append(list, "sha2")
	}
	if f.HasSHA3 {
		list = append(list, "sha3")
	}
	if f.HasSHA512 {
		list = append(list, "sha512")
	}
	if f.HasSM3 {
		list = append(list, "sm3")
	}
	if f.HasSM4 {
		list = append(list, "sm4")
	}
	return list
}

func appendCoreFeatureList(list []string, f ARM64Features) []string {
	if f.HasATOMICS {
		list = append(list, "atomics")
	}
	if f.HasCRC32 {
		list = append(list, "crc32")
	}
	if f.HasJSCVT {
		list = append(list, "jscvt")
	}
	if f.HasFCMA {
		list = append(list, "fcma")
	}
	if f.HasLRCPC {
		list = append(list, "lrcpc")
	}
	if f.HasDCPOP {
		list = append(list, "dcpop")
	}
	if f.HasDIT {
		list = append(list, "dit")
	}
	if f.HasWFxT {
		list = append(list, "wfxt")
	}
	if f.HasMOPS {
		list = append(list, "mops")
	}
	if f.HasNMI {
		list = append(list, "nmi")
	}
	if f.HasHBC {
		list = append(list, "hbc")
	}
	if f.HasGCS {
		list = append(list, "gcs")
	}
	if f.HasTHE {
		list = append(list, "the")
	}
	return list
}

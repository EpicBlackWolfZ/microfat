package v050bench

import (
	"fmt"
	"math/rand/v2"
	"slices"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
)

// ArmID formats the stable arm identifier for one configuration point.
func ArmID(revision string, formatVersion int, profile, codecName string, dict bool) string {
	id := fmt.Sprintf("%s-f%d-%s-%s", revision, formatVersion, profile, codecName)
	if dict {
		id += "-dict"
	}
	return id
}

// BuildArms enumerates the control arm, v0.5.0 Format v2/v3 matrix, and optional v0.4.1 baseline matrix.
func BuildArms(cfg Config) []Arm {
	arms := []Arm{{
		ID:         ArmIDNative,
		Revision:   cfg.Revision,
		Profile:    ProfileNative,
		Codec:      CodecNone,
		NativeOnly: true,
	}}
	for _, version := range cfg.Formats {
		arms = appendRevisionArms(arms, cfg.Revision, version, cfg.Profiles, cfg.Codecs)
	}
	if cfg.BaseRepo != "" || cfg.BaseRevision != "" {
		baseRev := cfg.BaseRevision
		if baseRev == "" {
			baseRev = RevisionBaseline
		}
		// v0.4.1 supports Format v2 only; Format v3 debuted in v0.5.0.
		arms = appendRevisionArms(arms, baseRev, format.FormatVersion2, cfg.Profiles, cfg.Codecs)
	}
	return arms
}

func appendRevisionArms(arms []Arm, revision string, formatVersion int, profiles, codecs []string) []Arm {
	for _, profile := range profiles {
		for _, codecName := range codecs {
			arms = append(arms, Arm{
				ID:       ArmID(revision, formatVersion, profile, codecName, false),
				Revision: revision,
				Format:   formatVersion,
				Profile:  profile,
				Codec:    codecName,
			})
			if codecName == CodecZstd {
				arms = append(arms, Arm{
					ID:         ArmID(revision, formatVersion, profile, codecName, true),
					Revision:   revision,
					Format:     formatVersion,
					Profile:    profile,
					Codec:      codecName,
					Dictionary: true,
				})
			}
		}
	}
	return arms
}

// VariantLevelsForArch returns the multi-variant tiers packaged per architecture.
func VariantLevelsForArch(arch string) ([]string, error) {
	switch arch {
	case archAMD64:
		return []string{"v1", "v2", "v3"}, nil
	case archARM64:
		return []string{"v8.0", "v8.1", "v8.2"}, nil
	default:
		return nil, fmt.Errorf("unsupported architecture %q", arch)
	}
}

// SelectedLevelForHost resolves the highest compatible tier from VariantLevelsForArch.
func SelectedLevelForHost(arch string, host microarch.Info, levels []string) (string, error) {
	res, err := microarch.SelectVariantForHost(arch, host, levels, microarch.Policy{})
	if err != nil {
		return "", err
	}
	return res.SelectedVariant, nil
}

// PermutedOrder returns a deterministic counterbalanced permutation of [0..n-1] for block.
func PermutedOrder(n int, seed uint64, block int) []int {
	order := make([]int, n)
	for i := range n {
		order[i] = i
	}
	if n <= 1 {
		return order
	}
	if block < 0 {
		block = 0
	}
	// #nosec G404,G115 -- deterministic experiment permutation over nonnegative block index, not crypto.
	rng := rand.New(rand.NewPCG(seed^uint64(block+1), pcgStreamSeed))
	rng.Shuffle(len(order), func(i, j int) {
		order[i], order[j] = order[j], order[i]
	})
	return order
}

// startupModesForArm returns the startup benchmark modes applicable to arm.
func startupModesForArm(arm Arm) []string {
	if arm.NativeOnly {
		return []string{ModeNative}
	}
	return []string{ModeColdMemfd, ModeColdCache, ModeWarmAuto}
}

// envelopeModesForArm returns the memory envelope modes applicable to arm.
func envelopeModesForArm(arm Arm) []string {
	if arm.NativeOnly {
		return []string{ModeNative}
	}
	return []string{ModeMemfd, ModeCache}
}

// matchingArm finds an arm matching (revision, format, profile, codec, dictionary).
func matchingArm(arms []Arm, revision string, formatVersion int, profile, codecName string, dict bool) (Arm, bool) {
	idx := slices.IndexFunc(arms, func(a Arm) bool {
		return !a.NativeOnly &&
			a.Revision == revision &&
			a.Format == formatVersion &&
			a.Profile == profile &&
			a.Codec == codecName &&
			a.Dictionary == dict
	})
	if idx < 0 {
		return Arm{}, false
	}
	return arms[idx], true
}

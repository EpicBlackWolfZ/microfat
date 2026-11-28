package pack

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"runtime/debug"
	"strings"
	"unicode/utf8"

	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/EpicBlackWolfZ/microfat/internal/microarch"
)

const (
	goBuildInfoTargetArchKey = "GOARCH"
	goBuildInfoAMD64Key      = "GOAMD64"
	goBuildInfoARM64Key      = "GOARM64"
	defaultAMD64BuildTier    = "v1"
	defaultARM64BuildTier    = "v8.0"

	microfatStubNoteName    = "MICROFAT"
	microfatStubNoteType    = uint32(1)
	maxStubNoteSegmentBytes = 4 * 1024
	elfNoteHeaderSize       = 12
	elfNoteAlign            = 4
	elfNoteKVParts          = 2
)

var validARM64BuildTiers = map[string]struct{}{
	"v8.0": {}, "v8.1": {}, "v8.2": {}, "v8.3": {}, "v8.4": {},
	"v8.5": {}, "v8.6": {}, "v8.7": {}, "v8.8": {}, "v8.9": {},
	"v9.0": {}, "v9.1": {}, "v9.2": {}, "v9.3": {}, "v9.4": {}, "v9.5": {},
}

func validateInputMicroarchTiers(opts *Options, levels []string) error {
	for _, lvl := range levels {
		if err := validateVariantMicroarchTier(lvl, opts.Variants[lvl], opts.TargetArch); err != nil {
			return err
		}
	}
	return validateStubMicroarchTier(opts.StubPath, opts.TargetArch, levels)
}

func validateVariantMicroarchTier(declaredLevel, path, targetArch string) error {
	f, size, err := openBoundedReaderAt(path, format.MaxPayloadSize)
	if err != nil {
		return fmt.Errorf("%w: reading variant %s: %w", ErrInvalidELF, declaredLevel, err)
	}
	defer func() { _ = f.Close() }()

	unsignedSize := uint64(size) // #nosec G115 -- openBoundedReaderAt guarantees 0 < size <= MaxPayloadSize.
	elfFile, err := readExecutableELFReaderAt(f, unsignedSize)
	if err != nil {
		return fmt.Errorf("%w: reading variant %s ELF: %w", ErrInvalidELF, declaredLevel, err)
	}
	info, err := extractGoBuildInfoReaderAt(f, unsignedSize, elfFile)
	if err != nil {
		return fmt.Errorf("%w: inspecting variant %s buildinfo: %w", ErrInvalidELF, declaredLevel, err)
	}
	if info == nil {
		return nil
	}
	actualTier, extraLSE, extraCrypto, err := extractGoTierFromBuildInfo(info, targetArch)
	if err != nil {
		return fmt.Errorf("%w: variant %s: %w", ErrInvalidELF, declaredLevel, err)
	}
	expectedTier := format.NormalizeVariant(declaredLevel)
	if actualTier != expectedTier || extraLSE || extraCrypto {
		return fmt.Errorf("%w: variant %s declared as %s was compiled for %s (extra_lse=%t, extra_crypto=%t)",
			ErrInvalidELF, declaredLevel, expectedTier, actualTier, extraLSE, extraCrypto)
	}
	return nil
}

func validateStubMicroarchTier(stubPath, targetArch string, levels []string) error {
	f, size, err := openBoundedReaderAt(stubPath, format.MaxPayloadSize)
	if err != nil {
		return fmt.Errorf("%w: reading stub %s: %w", ErrInvalidELF, stubPath, err)
	}
	defer func() { _ = f.Close() }()

	unsignedSize := uint64(size) // #nosec G115 -- openBoundedReaderAt guarantees 0 < size <= MaxPayloadSize.
	elfFile, err := readExecutableELFReaderAt(f, unsignedSize)
	if err != nil {
		return fmt.Errorf("%w: reading stub ELF: %w", ErrInvalidELF, err)
	}
	info, err := extractGoBuildInfoReaderAt(f, unsignedSize, elfFile)
	if err != nil {
		return fmt.Errorf("%w: inspecting stub buildinfo: %w", ErrInvalidELF, err)
	}
	if info != nil {
		return validateGoStubBuildInfoTier(info, targetArch, levels)
	}

	kv, found, err := extractMicrofatStubNoteReaderAt(f, unsignedSize, elfFile)
	if err != nil {
		return fmt.Errorf("%w: inspecting stub provenance note: %w", ErrInvalidELF, err)
	}
	if !found {
		return nil
	}
	return validateStubNoteCompatibility(kv, targetArch, levels)
}

func validateGoStubBuildInfoTier(info *debug.BuildInfo, targetArch string, levels []string) error {
	stubTier, extraLSE, extraCrypto, err := extractGoTierFromBuildInfo(info, targetArch)
	if err != nil {
		return fmt.Errorf("%w: launcher stub: %w", ErrInvalidELF, err)
	}
	if extraCrypto {
		return fmt.Errorf("%w: launcher stub compiled with optional crypto feature is not guaranteed by standard %s tiers",
			ErrInvalidELF, targetArch)
	}
	effectiveReq := stubTier
	if extraLSE && stubTier == microarch.ARM64v8_0 {
		// v8.0+lse requires hardware LSE atomics, which v8.0 does not guarantee; v8.1+ and v9.x all require LSE.
		effectiveReq = microarch.ARM64v8_1
	}
	for _, lvl := range levels {
		if !microarch.TierSatisfies(targetArch, effectiveReq, lvl) {
			return fmt.Errorf("%w: launcher stub compiled for %s is incompatible with embedded variant %s (must be <= every variant tier)",
				ErrInvalidELF, stubTier, lvl)
		}
	}
	return nil
}

func extractGoTierFromBuildInfo(info *debug.BuildInfo, targetArch string) (tier string, extraLSE, extraCrypto bool, err error) {
	settings := make(map[string]string)
	for _, s := range info.Settings {
		switch s.Key {
		case goBuildInfoAMD64Key, goBuildInfoARM64Key:
			if prev, seen := settings[s.Key]; seen && prev != s.Value {
				return "", false, false, fmt.Errorf("duplicate conflicting buildinfo setting %s (%q vs %q)", s.Key, prev, s.Value)
			}
			settings[s.Key] = s.Value
		}
	}

	arch := canonicalArch(targetArch)
	switch arch {
	case microarch.ArchAMD64:
		if val := settings[goBuildInfoARM64Key]; val != "" {
			return "", false, false, fmt.Errorf("architecture-inapplicable GOARM64=%q in %s binary", val, arch)
		}
		raw := settings[goBuildInfoAMD64Key]
		if raw == "" {
			raw = defaultAMD64BuildTier
		}
		norm := format.NormalizeVariant(raw)
		if microarch.Rank(arch, norm) < 0 {
			return "", false, false, fmt.Errorf("invalid GOAMD64 setting %q", raw)
		}
		return norm, false, false, nil
	case microarch.ArchARM64:
		if val := settings[goBuildInfoAMD64Key]; val != "" {
			return "", false, false, fmt.Errorf("architecture-inapplicable GOAMD64=%q in %s binary", val, arch)
		}
		raw := settings[goBuildInfoARM64Key]
		if raw == "" {
			raw = defaultARM64BuildTier
		}
		return parseARM64BuildSetting(raw)
	default:
		return "", false, false, fmt.Errorf("unsupported target architecture %q", targetArch)
	}
}

func canonicalArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "aarch64":
		return microarch.ArchARM64
	case "x86_64", "x86-64":
		return microarch.ArchAMD64
	default:
		return strings.ToLower(strings.TrimSpace(arch))
	}
}

func parseARM64BuildSetting(raw string) (tier string, extraLSE, extraCrypto bool, err error) {
	parts := strings.Split(raw, ",")
	base := parts[0]
	if _, ok := validARM64BuildTiers[base]; !ok {
		return "", false, false, fmt.Errorf("invalid GOARM64 setting %q", raw)
	}
	seenSuffix := make(map[string]struct{}, len(parts)-1)
	for _, suffix := range parts[1:] {
		if suffix == "" {
			return "", false, false, fmt.Errorf("empty GOARM64 feature suffix in %q", raw)
		}
		if _, dup := seenSuffix[suffix]; dup {
			return "", false, false, fmt.Errorf("duplicate GOARM64 feature suffix %q in %q", suffix, raw)
		}
		seenSuffix[suffix] = struct{}{}
		switch suffix {
		case "lse":
			if base == "v8.0" {
				extraLSE = true
			}
		case "crypto":
			extraCrypto = true
		default:
			return "", false, false, fmt.Errorf("unknown GOARM64 feature suffix %q in %q", suffix, raw)
		}
	}
	return format.NormalizeVariant(base), extraLSE, extraCrypto, nil
}

func extractMicrofatStubNoteReaderAt(r readAtSizer, fileSize uint64, f *elf.File) (map[string]string, bool, error) {
	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE || p.Filesz == 0 {
			continue
		}
		if p.Filesz > maxStubNoteSegmentBytes {
			return nil, false, fmt.Errorf("PT_NOTE segment size %d exceeds budget %d", p.Filesz, maxStubNoteSegmentBytes)
		}
		if p.Off > fileSize || p.Filesz > fileSize-p.Off {
			return nil, false, fmt.Errorf("PT_NOTE segment (%d+%d) extends beyond file size %d", p.Off, p.Filesz, fileSize)
		}
		data, err := readExactAt(r, p.Off, p.Filesz)
		if err != nil {
			return nil, false, err
		}
		kv, found, err := parseMicrofatNoteSegment(data, f.ByteOrder)
		if err != nil || found {
			return kv, found, err
		}
	}
	return nil, false, nil
}

type readAtSizer interface {
	ReadAt(p []byte, off int64) (n int, err error)
}

func alignUp4(n uint64) uint64 {
	return (n + elfNoteAlign - 1) &^ (elfNoteAlign - 1)
}

func parseMicrofatNoteSegment(data []byte, order binary.ByteOrder) (map[string]string, bool, error) {
	pos := uint64(0)
	total := uint64(len(data))
	for pos < total {
		if total-pos < elfNoteHeaderSize {
			return nil, false, fmt.Errorf("truncated ELF note header at offset %d", pos)
		}
		hdr := data[pos : pos+elfNoteHeaderSize]
		namesz := order.Uint32(hdr[0:4])
		descsz := order.Uint32(hdr[4:8])
		noteType := order.Uint32(hdr[8:12])
		pos += elfNoteHeaderSize

		nameAligned := alignUp4(uint64(namesz))
		descAligned := alignUp4(uint64(descsz))
		if nameAligned > total-pos {
			return nil, false, fmt.Errorf("truncated ELF note name (%d bytes)", namesz)
		}
		nameBytes := data[pos : pos+uint64(namesz)]
		pos += nameAligned

		if descAligned > total-pos {
			return nil, false, fmt.Errorf("truncated ELF note descriptor (%d bytes)", descsz)
		}
		descBytes := data[pos : pos+uint64(descsz)]
		pos += descAligned

		trimmedName := string(bytes.TrimRight(nameBytes, "\x00"))
		if trimmedName == microfatStubNoteName && noteType == microfatStubNoteType {
			kv, err := parseMicrofatStubNoteDesc(descBytes)
			if err != nil {
				return nil, false, err
			}
			return kv, true, nil
		}
	}
	return nil, false, nil
}

func parseMicrofatStubNoteDesc(desc []byte) (map[string]string, error) {
	trimmed := bytes.TrimRight(desc, "\x00")
	if !utf8.Valid(trimmed) {
		return nil, fmt.Errorf("invalid UTF-8 in %s stub provenance note", microfatStubNoteName)
	}
	kv := make(map[string]string)
	for _, rawLine := range strings.Split(string(trimmed), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || len(strings.SplitN(line, "=", elfNoteKVParts+1)) != elfNoteKVParts {
			return nil, fmt.Errorf("malformed key=value line %q in stub provenance note", line)
		}
		if prev, dup := kv[k]; dup && prev != v {
			return nil, fmt.Errorf("duplicate conflicting key %q in stub provenance note", k)
		}
		kv[k] = v
	}
	return kv, nil
}

func validateStubNoteCompatibility(kv map[string]string, targetArch string, levels []string) error {
	arch := canonicalArch(targetArch)
	if triple := kv["target_triple"]; triple != "" {
		wantPrefix := "x86_64-"
		if arch == microarch.ArchARM64 {
			wantPrefix = "aarch64-"
		}
		if !strings.HasPrefix(triple, wantPrefix) {
			return fmt.Errorf("%w: stub provenance note target_triple %q conflicts with target arch %s", ErrInvalidELF, triple, arch)
		}
	}
	if baseTier := kv["baseline_tier"]; baseTier != "" {
		norm := format.NormalizeVariant(baseTier)
		if microarch.Rank(arch, norm) < 0 {
			return fmt.Errorf("%w: stub provenance note invalid baseline_tier %q for %s", ErrInvalidELF, baseTier, arch)
		}
		for _, lvl := range levels {
			if !microarch.TierSatisfies(arch, norm, lvl) {
				return fmt.Errorf("%w: stub provenance baseline_tier %s is incompatible with embedded variant %s", ErrInvalidELF, norm, lvl)
			}
		}
	}
	return nil
}

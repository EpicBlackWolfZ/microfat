package pack

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/EpicBlackWolfZ/microfat/internal/format"
)

const absentModuleCoordinate = "<absent>"

// ModuleDep represents a linked Go module dependency and any replacement recorded in buildinfo.
type ModuleDep struct {
	Path        string `json:"path"`
	Version     string `json:"version"`
	Sum         string `json:"sum,omitempty"`
	ReplacePath string `json:"replace_path,omitempty"`
	ReplaceVer  string `json:"replace_version,omitempty"`
	ReplaceSum  string `json:"replace_sum,omitempty"`
}

// CrateDep represents a Rust Cargo crate dependency extracted from a stub ELF provenance note.
type CrateDep struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// StubBuildInfo captures provenance metadata for the outer launcher stub ELF.
type StubBuildInfo struct {
	Engine       string            `json:"engine"`
	SHA256       string            `json:"sha256"`
	Impl         string            `json:"impl,omitempty"`
	Profile      string            `json:"profile,omitempty"`
	Toolchain    string            `json:"toolchain,omitempty"`
	TargetTriple string            `json:"target_triple,omitempty"`
	BaselineTier string            `json:"baseline_tier,omitempty"`
	CrateVersion string            `json:"crate_version,omitempty"`
	Commit       string            `json:"commit,omitempty"`
	MainPath     string            `json:"main_path,omitempty"`
	MainModule   string            `json:"main_module,omitempty"`
	MainVersion  string            `json:"main_version,omitempty"`
	Settings     map[string]string `json:"settings,omitempty"`
	GoDeps       []ModuleDep       `json:"go_deps,omitempty"`
	RustDeps     []CrateDep        `json:"rust_deps,omitempty"`
}

// VariantBuildInfo captures Go buildinfo provenance extracted from a verified embedded variant payload.
type VariantBuildInfo struct {
	Level            string            `json:"level"`
	SHA256           string            `json:"sha256"`
	UncompressedSize int64             `json:"uncompressed_size"`
	HasBuildInfo     bool              `json:"has_buildinfo"`
	BuildInfoError   string            `json:"buildinfo_error,omitempty"`
	GoVersion        string            `json:"go_version,omitempty"`
	MainPath         string            `json:"main_path,omitempty"`
	MainModule       string            `json:"main_module,omitempty"`
	MainVersion      string            `json:"main_version,omitempty"`
	GOOS             string            `json:"goos,omitempty"`
	GOARCH           string            `json:"goarch,omitempty"`
	GOAMD64          string            `json:"goamd64,omitempty"`
	GOARM64          string            `json:"goarm64,omitempty"`
	Settings         map[string]string `json:"settings,omitempty"`
	Deps             []ModuleDep       `json:"deps,omitempty"`
}

// DependencyDrift reports a Go dependency whose resolved coordinate differs across embedded Go variants.
type DependencyDrift struct {
	Path     string            `json:"path"`
	Variants map[string]string `json:"variants"`
}

// BinaryBuildInfo summarizes outer launcher provenance and per-variant Go buildinfo for a fat binary.
type BinaryBuildInfo struct {
	BinarySHA256    string             `json:"binary_sha256"`
	Stub            StubBuildInfo      `json:"stub"`
	Variants        []VariantBuildInfo `json:"variants"`
	DependencyDrift []DependencyDrift  `json:"dependency_drift,omitempty"`
	HasDrift        bool               `json:"has_drift"`
}

// InspectBuildInfo verifies and decompresses every embedded variant in r, extracts outer stub
// provenance (Rust ELF PT_NOTE or legacy Go BuildInfo) and per-variant Go debug/buildinfo,
// and detects module dependency drift across embedded Go variants.
func InspectBuildInfo(r io.ReaderAt, totalSize int64) (*format.Index, *BinaryBuildInfo, error) {
	idx, err := format.ReadTrailerAndIndex(r, totalSize)
	if err != nil {
		return nil, nil, fmt.Errorf("reading binary manifest: %w", err)
	}
	info, err := inspectBuildInfoFromIndex(r, totalSize, idx)
	if err != nil {
		return nil, nil, err
	}
	return idx, info, nil
}

func inspectBuildInfoFromIndex(r io.ReaderAt, totalSize int64, idx *format.Index) (*BinaryBuildInfo, error) {
	stubEnd, err := stubEndOffset(idx, totalSize)
	if err != nil {
		return nil, err
	}

	binarySHA256, stubSHA256, err := hashBinaryAndStub(r, stubEnd, totalSize)
	if err != nil {
		return nil, err
	}

	dictBytes, err := readVerifiedDictionary(r, idx)
	if err != nil {
		return nil, err
	}

	stubInfo := extractStubBuildInfo(r, stubSHA256)
	variants := make([]VariantBuildInfo, 0, len(idx.Variants))
	var payloadBuf bytes.Buffer
	for _, entry := range idx.Variants {
		payloadBuf.Reset()
		if err := extractVariantWithDict(r, idx, entry, dictBytes, &payloadBuf); err != nil {
			return nil, err
		}
		variants = append(variants, inspectVariantPayloadBuildInfo(entry, payloadBuf.Bytes()))
	}

	drift := computeDependencyDrift(variants)
	return &BinaryBuildInfo{
		BinarySHA256:    binarySHA256,
		Stub:            stubInfo,
		Variants:        variants,
		DependencyDrift: drift,
		HasDrift:        len(drift) > 0,
	}, nil
}

func stubEndOffset(idx *format.Index, totalSize int64) (int64, error) {
	if idx.Version == format.FormatVersion3 && idx.V3 != nil {
		stubEnd, err := idx.V3.StubEndOffset()
		if err != nil || stubEnd <= 0 || stubEnd > totalSize {
			return 0, fmt.Errorf("%w: invalid stub offset in format v3 index", format.ErrInvalidV3Index)
		}
		return stubEnd, nil
	}

	stubEnd := totalSize
	if idx.DictionarySize > 0 && idx.DictionaryOffset < stubEnd {
		stubEnd = idx.DictionaryOffset
	}
	for _, v := range idx.Variants {
		if v.Offset < stubEnd {
			stubEnd = v.Offset
		}
	}
	if stubEnd <= 0 || stubEnd > totalSize {
		return 0, errors.New("invalid stub offset in binary index")
	}
	return stubEnd, nil
}

func hashBinaryAndStub(r io.ReaderAt, stubEnd, totalSize int64) (string, string, error) {
	binaryHasher := sha256.New()
	stubHasher := sha256.New()

	nStub, err := io.Copy(io.MultiWriter(binaryHasher, stubHasher), io.NewSectionReader(r, 0, stubEnd))
	if err != nil {
		return "", "", fmt.Errorf("hashing fat binary stub prefix: %w", err)
	}
	if nStub != stubEnd {
		return "", "", fmt.Errorf("short read hashing fat binary stub prefix: got %d of %d bytes", nStub, stubEnd)
	}

	rem := totalSize - stubEnd
	nRem, err := io.Copy(binaryHasher, io.NewSectionReader(r, stubEnd, rem))
	if err != nil {
		return "", "", fmt.Errorf("hashing fat binary body: %w", err)
	}
	if nRem != rem {
		return "", "", fmt.Errorf("short read hashing fat binary body: got %d of %d bytes", nRem, rem)
	}

	return hex.EncodeToString(binaryHasher.Sum(nil)), hex.EncodeToString(stubHasher.Sum(nil)), nil
}

func extractStubBuildInfo(r io.ReaderAt, stubSHA256 string) StubBuildInfo {
	if prov, err := format.ReadStubProvenanceFromReader(r); err == nil && prov != nil {
		info := StubBuildInfo{
			Engine:       prov.Engine(),
			SHA256:       stubSHA256,
			Impl:         prov.StubImpl,
			Profile:      prov.Profile,
			TargetTriple: prov.TargetTriple,
			BaselineTier: prov.BaselineTier,
			CrateVersion: prov.CrateVersion,
		}
		if prov.RustcVersion != "" {
			info.Toolchain = "rustc" + prov.RustcVersion
		}
		if prov.Commit != "" && prov.Commit != "unknown" {
			info.Commit = prov.Commit
		}
		if len(prov.Dependencies) > 0 {
			crates := make([]CrateDep, 0, len(prov.Dependencies))
			for name, ver := range prov.Dependencies {
				crates = append(crates, CrateDep{Name: name, Version: ver})
			}
			slices.SortFunc(crates, func(a, b CrateDep) int {
				return cmp.Compare(a.Name, b.Name)
			})
			info.RustDeps = crates
		}
		return info
	}

	if bi, err := buildinfo.Read(r); err == nil && bi != nil {
		engine := format.DetectStubEngineFromReader(r)
		settings := settingsFromBuildInfo(bi)
		return StubBuildInfo{
			Engine:      engine,
			SHA256:      stubSHA256,
			Impl:        "go",
			Profile:     goStubProfile(engine),
			Toolchain:   bi.GoVersion,
			MainPath:    bi.Path,
			MainModule:  bi.Main.Path,
			MainVersion: bi.Main.Version,
			Commit:      settings["vcs.revision"],
			Settings:    settings,
			GoDeps:      moduleDepsFromBuildInfo(bi),
		}
	}

	return StubBuildInfo{
		Engine: format.StubEngineUnknown,
		SHA256: stubSHA256,
	}
}

func goStubProfile(engine string) string {
	switch engine {
	case format.StubEngineGoMinimal:
		return "minimal"
	case format.StubEngineGoFull:
		return "full"
	default:
		return ""
	}
}

func inspectVariantPayloadBuildInfo(entry format.VariantEntry, payload []byte) VariantBuildInfo {
	v := VariantBuildInfo{
		Level:            entry.Level,
		SHA256:           strings.ToLower(entry.SHA256),
		UncompressedSize: entry.UncompressedSize,
	}

	bi, err := buildinfo.Read(bytes.NewReader(payload))
	if err != nil {
		v.BuildInfoError = err.Error()
		return v
	}

	settings := settingsFromBuildInfo(bi)
	v.HasBuildInfo = true
	v.GoVersion = bi.GoVersion
	v.MainPath = bi.Path
	v.MainModule = bi.Main.Path
	v.MainVersion = bi.Main.Version
	v.GOOS = settings["GOOS"]
	v.GOARCH = settings["GOARCH"]
	v.GOAMD64 = settings["GOAMD64"]
	v.GOARM64 = settings["GOARM64"]
	v.Settings = settings
	v.Deps = moduleDepsFromBuildInfo(bi)
	return v
}

func settingsFromBuildInfo(bi *buildinfo.BuildInfo) map[string]string {
	if len(bi.Settings) == 0 {
		return nil
	}
	settings := make(map[string]string, len(bi.Settings))
	for _, s := range bi.Settings {
		settings[s.Key] = s.Value
	}
	return settings
}

func moduleDepsFromBuildInfo(bi *buildinfo.BuildInfo) []ModuleDep {
	if len(bi.Deps) == 0 {
		return nil
	}
	deps := make([]ModuleDep, 0, len(bi.Deps))
	for _, d := range bi.Deps {
		dep := ModuleDep{
			Path:    d.Path,
			Version: d.Version,
			Sum:     d.Sum,
		}
		if d.Replace != nil {
			dep.ReplacePath = d.Replace.Path
			dep.ReplaceVer = d.Replace.Version
			dep.ReplaceSum = d.Replace.Sum
		}
		deps = append(deps, dep)
	}
	slices.SortFunc(deps, func(a, b ModuleDep) int {
		if c := cmp.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Version, b.Version); c != 0 {
			return c
		}
		return cmp.Compare(a.ReplacePath, b.ReplacePath)
	})
	return deps
}

func computeDependencyDrift(variants []VariantBuildInfo) []DependencyDrift {
	type indexedDeps struct {
		level string
		deps  map[string]string
	}

	var goVariants []indexedDeps
	allPaths := make(map[string]struct{})
	for _, v := range variants {
		if !v.HasBuildInfo {
			continue
		}
		m := make(map[string]string, len(v.Deps))
		for _, dep := range v.Deps {
			m[dep.Path] = formatModuleCoordinate(dep)
			allPaths[dep.Path] = struct{}{}
		}
		goVariants = append(goVariants, indexedDeps{level: v.Level, deps: m})
	}

	const minGoVariantsForDrift = 2
	if len(goVariants) < minGoVariantsForDrift {
		return nil
	}

	paths := make([]string, 0, len(allPaths))
	for p := range allPaths {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	var drift []DependencyDrift
	for _, p := range paths {
		perVariant := make(map[string]string, len(goVariants))
		first := ""
		differs := false
		for i, gv := range goVariants {
			coord, ok := gv.deps[p]
			if !ok {
				coord = absentModuleCoordinate
			}
			perVariant[gv.level] = coord
			if i == 0 {
				first = coord
			} else if coord != first {
				differs = true
			}
		}
		if differs {
			drift = append(drift, DependencyDrift{
				Path:     p,
				Variants: perVariant,
			})
		}
	}
	return drift
}

func formatModuleCoordinate(dep ModuleDep) string {
	coord := dep.Version
	if dep.Sum != "" {
		coord += " (" + dep.Sum + ")"
	}
	if dep.ReplacePath != "" {
		coord += " => " + dep.ReplacePath
		if dep.ReplaceVer != "" {
			coord += "@" + dep.ReplaceVer
		}
		if dep.ReplaceSum != "" {
			coord += " (" + dep.ReplaceSum + ")"
		}
	}
	return coord
}

package releasecheck

import (
	"debug/buildinfo"
	"fmt"
	"maps"
	"slices"

	"github.com/EpicBlackWolfZ/microfat/internal/format"
)

// ModuleDep represents a linked Go dependency module and any replacement.
type ModuleDep struct {
	Path        string `json:"path"`
	Version     string `json:"version"`
	Sum         string `json:"sum,omitempty"`
	ReplacePath string `json:"replace_path,omitempty"`
	ReplaceVer  string `json:"replace_ver,omitempty"`
	ReplaceSum  string `json:"replace_sum,omitempty"`
}

// CrateDep represents a Rust Cargo crate dependency recorded in stub provenance.
type CrateDep struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// BinaryInventory contains the linked module inventory extracted directly from a binary's buildinfo.
type BinaryInventory struct {
	Identifier        string               `json:"identifier"`
	BinaryName        string               `json:"binary_name"`
	VariantTier       string               `json:"variant_tier,omitempty"`
	MainPath          string               `json:"main_path"`
	MainModule        string               `json:"main_module"`
	MainVersion       string               `json:"main_version"`
	GoVersion         string               `json:"go_version"`
	Settings          map[string]string    `json:"settings,omitempty"`
	Dependencies      map[string]ModuleDep `json:"dependencies"`
	CrateDependencies map[string]CrateDep  `json:"crate_dependencies,omitempty"`
}

// ArchiveInventory represents the combined independent inventory extracted from all binaries in an archive.
type ArchiveInventory struct {
	ArchiveName          string                      `json:"archive_name"`
	TargetArch           string                      `json:"target_arch"`
	Binaries             map[string]*BinaryInventory `json:"binaries"`
	AllDependencies      map[string]ModuleDep        `json:"all_dependencies"`
	AllCrateDependencies map[string]CrateDep         `json:"all_crate_dependencies,omitempty"`
}

func extractBinaryInventory(identifier, binName, tier string, bi *buildinfo.BuildInfo) *BinaryInventory {
	binInv := &BinaryInventory{
		Identifier:   identifier,
		BinaryName:   binName,
		VariantTier:  tier,
		MainPath:     bi.Path,
		MainModule:   bi.Main.Path,
		MainVersion:  bi.Main.Version,
		GoVersion:    bi.GoVersion,
		Settings:     make(map[string]string),
		Dependencies: make(map[string]ModuleDep),
	}

	for _, s := range bi.Settings {
		binInv.Settings[s.Key] = s.Value
	}

	for _, d := range bi.Deps {
		if d == nil {
			continue
		}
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
		binInv.Dependencies[d.Path] = dep
	}

	return binInv
}

func extractRustStubInventory(exeName string, prov *format.StubProvenance) *BinaryInventory {
	settings := map[string]string{
		"stub_impl":     prov.StubImpl,
		"profile":       prov.Profile,
		"target_triple": prov.TargetTriple,
		"baseline_tier": prov.BaselineTier,
		"rustc_version": prov.RustcVersion,
	}
	if prov.Commit != "" && prov.Commit != "unknown" {
		settings["vcs.revision"] = prov.Commit
	}
	crates := make(map[string]CrateDep, len(prov.Dependencies))
	for name, version := range prov.Dependencies {
		crates[name] = CrateDep{Name: name, Version: version}
	}
	return &BinaryInventory{
		Identifier:        exeName,
		BinaryName:        exeName,
		MainPath:          "rust/crates/microfat-stub-" + prov.Profile,
		MainModule:        "github.com/EpicBlackWolfZ/microfat",
		MainVersion:       prov.CrateVersion,
		GoVersion:         "rustc" + prov.RustcVersion,
		Settings:          settings,
		Dependencies:      make(map[string]ModuleDep),
		CrateDependencies: crates,
	}
}

// ExtractArchiveInventory extracts linked module and toolchain inventory directly from binary buildinfo or Rust provenance.
func ExtractArchiveInventory(facts *ArchiveFacts) (*ArchiveInventory, error) {
	if facts == nil {
		return nil, fmt.Errorf("archive facts cannot be nil")
	}

	inv := &ArchiveInventory{
		ArchiveName:          facts.ArchiveName,
		TargetArch:           facts.TargetArch,
		Binaries:             make(map[string]*BinaryInventory),
		AllDependencies:      make(map[string]ModuleDep),
		AllCrateDependencies: make(map[string]CrateDep),
	}

	// 1. Process root executables
	for exeName, exe := range facts.Executables {
		if exe == nil {
			return nil, fmt.Errorf("missing buildinfo for root executable %s", exeName)
		}
		var binInv *BinaryInventory
		switch {
		case exe.BuildInfo != nil:
			binInv = extractBinaryInventory(exeName, exeName, "", exe.BuildInfo)
		case exeName != ReleaseInstaller && exe.StubProvenance != nil && exe.StubProvenance.StubImpl == "rust":
			binInv = extractRustStubInventory(exeName, exe.StubProvenance)
		default:
			return nil, fmt.Errorf("missing buildinfo for root executable %s", exeName)
		}
		inv.Binaries[exeName] = binInv
		maps.Copy(inv.AllDependencies, binInv.Dependencies)
		maps.Copy(inv.AllCrateDependencies, binInv.CrateDependencies)
	}

	// 2. Process embedded variants
	for tier, vf := range facts.EmbeddedVariants {
		if vf == nil || vf.BuildInfo == nil {
			return nil, fmt.Errorf("missing buildinfo for embedded variant %s", tier)
		}
		id := "variant:" + tier
		binInv := extractBinaryInventory(id, ReleaseProjectName, tier, vf.BuildInfo)
		inv.Binaries[id] = binInv
		maps.Copy(inv.AllDependencies, binInv.Dependencies)
	}

	return inv, nil
}

// ValidatePinnedToolchains checks that every Go binary matches go<expectedGoVersion>
// and every Rust stub binary matches rustc<expectedRustVersion>.
func ValidatePinnedToolchains(inv *ArchiveInventory, expectedGoVersion, expectedRustVersion string) error {
	if inv == nil {
		return fmt.Errorf("archive inventory cannot be nil")
	}
	for _, id := range slices.Sorted(maps.Keys(inv.Binaries)) {
		bin := inv.Binaries[id]
		if bin == nil {
			return fmt.Errorf("binary inventory entry %s is nil", id)
		}
		if bin.Settings["stub_impl"] == "rust" {
			wantCompiler := "rustc" + expectedRustVersion
			if bin.GoVersion != wantCompiler || bin.Settings["rustc_version"] != expectedRustVersion {
				return fmt.Errorf("%s %s compiler %q must match pinned RUST_VERSION %s",
					inv.ArchiveName, id, bin.GoVersion, expectedRustVersion)
			}
			continue
		}
		wantGo := "go" + expectedGoVersion
		if bin.GoVersion != wantGo {
			return fmt.Errorf("%s %s compiler %q must match pinned Go %s",
				inv.ArchiveName, id, bin.GoVersion, expectedGoVersion)
		}
	}
	return nil
}

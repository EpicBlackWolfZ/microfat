package releaseaudit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/EpicBlackWolfZ/microfat/internal/releasecheck"
)

const advisoryManifestFile = "advisory-manifest.json"
const advisoryRustLockFile = "published-rust.lock"

type AdvisoryGoBinary struct {
	Arch      string `json:"arch"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Toolchain string `json:"toolchain"`
}

type AdvisoryRustBinary struct {
	Arch      string            `json:"arch"`
	Name      string            `json:"name"`
	Path      string            `json:"path"`
	Toolchain string            `json:"toolchain"`
	Profile   string            `json:"profile"`
	Crates    map[string]string `json:"crates,omitempty"`
}

type AdvisoryManifest struct {
	Version      string               `json:"version"`
	GoBinaries   []AdvisoryGoBinary   `json:"go_binaries"`
	RustBinaries []AdvisoryRustBinary `json:"rust_binaries"`
	RustLockfile string               `json:"rust_lockfile,omitempty"`
}

// PrepareAdvisory authenticates the release before preparing its binaries for
// static inspection. It supports both release architectures without executing them.
func PrepareAdvisory(ctx context.Context, options Options, environment []string, execute Execute) error {
	options.Arch = runtime.GOARCH
	if err := options.Validate(runtime.GOOS, runtime.GOARCH); err != nil {
		return err
	}
	if err := os.Mkdir(options.Output, directoryMode); err != nil {
		return err
	}
	runner := Runner{Context: ctx, Output: options.Output, Environment: CleanEnvironment(environment), Execute: execute}
	verified, err := Authenticate(options, runner)
	if err != nil {
		return fmt.Errorf("authenticating published assets: %w", err)
	}
	contract, err := releasecheck.NewReleaseContract(options.Version)
	if err != nil {
		return err
	}
	manifest := &AdvisoryManifest{
		Version:      options.Version,
		GoBinaries:   []AdvisoryGoBinary{},
		RustBinaries: []AdvisoryRustBinary{},
	}
	for _, arch := range []string{releasecheck.ArchAMD64, releasecheck.ArchARM64} {
		if err := prepareAdvisoryArch(options, contract, arch, manifest); err != nil {
			return fmt.Errorf("preparing %s published binaries: %w", arch, err)
		}
	}
	sortAdvisoryManifest(manifest)
	if err := writeAdvisoryRustLockfile(options.Output, manifest); err != nil {
		return fmt.Errorf("writing %s: %w", advisoryRustLockFile, err)
	}
	if err := writeJSON(filepath.Join(options.Output, advisoryManifestFile), manifest); err != nil {
		return err
	}
	return writeJSON(filepath.Join(options.Output, "verification.json"), map[string]any{
		"version": options.Version,
		"source":  options.Source,
		"assets":  verified,
	})
}

func prepareAdvisoryArch(
	options Options,
	contract *releasecheck.ReleaseContract,
	arch string,
	manifest *AdvisoryManifest,
) error {
	archive, err := releasecheck.ValidateArtifact(filepath.Join(options.Dist, contract.ExpectedArchives[arch]))
	if err != nil {
		return err
	}
	prepareErr := copyAdvisoryBinaries(options, contract, archive, arch, manifest)
	return errors.Join(prepareErr, archive.Cleanup())
}

func copyAdvisoryBinaries(
	options Options,
	contract *releasecheck.ReleaseContract,
	archive *releasecheck.ArchiveFacts,
	arch string,
	manifest *AdvisoryManifest,
) error {
	helper := filepath.Join(options.Dist, contract.ExpectedHelpers[arch])
	helperFacts, err := releasecheck.ValidateArtifact(helper)
	if err != nil {
		return err
	}
	defer func() { _ = helperFacts.Cleanup() }()
	archiveInv, err := releasecheck.ExtractArchiveInventory(archive)
	if err != nil {
		return err
	}
	helperInv, err := releasecheck.ExtractArchiveInventory(helperFacts)
	if err != nil {
		return err
	}
	output := filepath.Join(options.Output, arch)
	if err := os.Mkdir(output, directoryMode); err != nil {
		return err
	}
	for _, name := range contract.RequiredExecutables {
		if err := copyAdvisoryBinary(filepath.Join(archive.ExtractedDir, name), filepath.Join(output, name)); err != nil {
			return err
		}
		recordAdvisoryInventoryEntry(manifest, arch, name, archiveInv.Binaries[name])
	}
	for _, tier := range contract.ExpectedTiers[arch] {
		name := releasecheck.ReleaseProjectName + "-payload-" + tier
		if err := os.WriteFile(filepath.Join(output, name), archive.EmbeddedVariants[tier].Data, fileMode); err != nil {
			return err
		}
		recordAdvisoryInventoryEntry(manifest, arch, name, archiveInv.Binaries["variant:"+tier])
	}
	if err := copyAdvisoryBinary(helper, filepath.Join(output, releasecheck.ReleaseInstaller)); err != nil {
		return err
	}
	recordAdvisoryInventoryEntry(manifest, arch, releasecheck.ReleaseInstaller, helperInv.Binaries[releasecheck.ReleaseInstaller])
	return nil
}

func recordAdvisoryInventoryEntry(manifest *AdvisoryManifest, arch, name string, bin *releasecheck.BinaryInventory) {
	relPath := filepath.ToSlash(filepath.Join(arch, name))
	if bin.Settings["stub_impl"] == "rust" {
		crates := make(map[string]string, len(bin.CrateDependencies))
		for crateName, dep := range bin.CrateDependencies {
			crates[crateName] = dep.Version
		}
		manifest.RustBinaries = append(manifest.RustBinaries, AdvisoryRustBinary{
			Arch:      arch,
			Name:      name,
			Path:      relPath,
			Toolchain: bin.GoVersion,
			Profile:   bin.Settings["profile"],
			Crates:    crates,
		})
		return
	}
	manifest.GoBinaries = append(manifest.GoBinaries, AdvisoryGoBinary{
		Arch:      arch,
		Name:      name,
		Path:      relPath,
		Toolchain: bin.GoVersion,
	})
}

func sortAdvisoryManifest(manifest *AdvisoryManifest) {
	slices.SortFunc(manifest.GoBinaries, func(a, b AdvisoryGoBinary) int {
		if c := cmp.Compare(a.Arch, b.Arch); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	slices.SortFunc(manifest.RustBinaries, func(a, b AdvisoryRustBinary) int {
		if c := cmp.Compare(a.Arch, b.Arch); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
}

func writeAdvisoryRustLockfile(outputDir string, manifest *AdvisoryManifest) error {
	type crateCoord struct{ name, version string }
	unique := make(map[crateCoord]struct{})
	for _, bin := range manifest.RustBinaries {
		for name, version := range bin.Crates {
			unique[crateCoord{name: name, version: version}] = struct{}{}
		}
	}
	if len(unique) == 0 {
		return nil
	}
	coords := make([]crateCoord, 0, len(unique))
	for coord := range unique {
		coords = append(coords, coord)
	}
	slices.SortFunc(coords, func(a, b crateCoord) int {
		if c := cmp.Compare(a.name, b.name); c != 0 {
			return c
		}
		return cmp.Compare(a.version, b.version)
	})
	var b strings.Builder
	b.WriteString("# This file is automatically @generated by microfat release-audit.\nversion = 3\n\n[[package]]\n")
	fmt.Fprintf(&b, "name = %q\nversion = %q\ndependencies = [\n", "microfat-published-stubs", manifest.Version)
	for _, coord := range coords {
		fmt.Fprintf(&b, " %q,\n", coord.name)
	}
	b.WriteString("]\n")
	for _, coord := range coords {
		fmt.Fprintf(&b,
			"\n[[package]]\nname = %q\nversion = %q\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
			coord.name, coord.version)
	}
	if err := os.WriteFile(filepath.Join(outputDir, advisoryRustLockFile), []byte(b.String()), fileMode); err != nil {
		return err
	}
	manifest.RustLockfile = advisoryRustLockFile
	return nil
}

func copyAdvisoryBinary(source, destination string) error {
	// #nosec G304 -- source is an authenticated and validated release binary.
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(destination, data, fileMode) // #nosec G703 -- fixed artifact name under the caller's private staging directory.
}

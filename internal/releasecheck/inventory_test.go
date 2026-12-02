package releasecheck

import (
	"debug/buildinfo"
	"runtime/debug"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testPkgSys       = "golang.org/x/sys"
	testPkgCobra     = "github.com/spf13/cobra"
	testPkgCompress  = "github.com/klauspost/compress"
	testInventoryTar = "test.tar.gz"
	testRustcVer     = "1.100.1"
)

func TestExtractArchiveInventory(t *testing.T) {
	t.Parallel()

	t.Run("NilFacts", func(t *testing.T) {
		t.Parallel()
		inv, err := ExtractArchiveInventory(nil)
		require.Error(t, err)
		assert.Nil(t, inv)
		assert.Contains(t, err.Error(), "archive facts cannot be nil")
	})

	t.Run("MissingRootExecutableBuildInfo", func(t *testing.T) {
		t.Parallel()
		facts := &ArchiveFacts{
			ArchiveName: "test.tar.gz",
			TargetArch:  ArchAMD64,
			Executables: map[string]*ExecutableFacts{
				ReleaseProjectName: {
					Name:      ReleaseProjectName,
					BuildInfo: nil, // missing
				},
			},
			EmbeddedVariants: make(map[string]*VariantFacts),
		}
		inv, err := ExtractArchiveInventory(facts)
		require.Error(t, err)
		assert.Nil(t, inv)
		assert.Contains(t, err.Error(), "missing buildinfo for root executable microfat")
	})

	t.Run("MissingVariantBuildInfo", func(t *testing.T) {
		t.Parallel()
		facts := &ArchiveFacts{
			ArchiveName: "test.tar.gz",
			TargetArch:  ArchAMD64,
			Executables: map[string]*ExecutableFacts{
				ReleaseProjectName: {
					Name: ReleaseProjectName,
					BuildInfo: &buildinfo.BuildInfo{
						GoVersion: "go1.27.1",
						Path:      "main",
					},
				},
			},
			EmbeddedVariants: map[string]*VariantFacts{
				"v1": {
					Level:     "v1",
					BuildInfo: nil, // missing
				},
			},
		}
		inv, err := ExtractArchiveInventory(facts)
		require.Error(t, err)
		assert.Nil(t, inv)
		assert.Contains(t, err.Error(), "missing buildinfo for embedded variant v1")
	})

	t.Run("ValidExtractionWithReplacementsAndSettings", func(t *testing.T) {
		t.Parallel()
		stubBI := &buildinfo.BuildInfo{
			GoVersion: "go1.27.1",
			Path:      "github.com/EpicBlackWolfZ/microfat/cmd/microfat-stub",
			Main: debug.Module{
				Path:    "github.com/EpicBlackWolfZ/microfat",
				Version: "v0.2.3",
			},
			Deps: []*debug.Module{
				{
					Path:    testPkgSys,
					Version: "v0.48.0",
				},
				nil, // test nil safety
			},
			Settings: []debug.BuildSetting{
				{Key: "-trimpath", Value: "true"},
			},
		}

		variantBI := &buildinfo.BuildInfo{
			GoVersion: "go1.27.1",
			Path:      "github.com/EpicBlackWolfZ/microfat/cmd/microfat",
			Main: debug.Module{
				Path:    "github.com/EpicBlackWolfZ/microfat",
				Version: "v0.2.3",
			},
			Deps: []*debug.Module{
				{
					Path:    testPkgCobra,
					Version: "v1.10.2",
					Replace: &debug.Module{
						Path:    "github.com/custom/cobra",
						Version: "v1.10.3",
					},
				},
				{
					Path:    testPkgCompress,
					Version: "v1.20.0",
				},
			},
			Settings: []debug.BuildSetting{
				{Key: "GOAMD64", Value: "v3"},
			},
		}

		facts := &ArchiveFacts{
			ArchiveName: "microfat_0.2.3_linux_amd64.tar.gz",
			TargetArch:  ArchAMD64,
			Executables: map[string]*ExecutableFacts{
				ReleaseFullStub: {
					Name:      ReleaseFullStub,
					BuildInfo: stubBI,
				},
			},
			EmbeddedVariants: map[string]*VariantFacts{
				"v3": {
					Level:     "v3",
					BuildInfo: variantBI,
				},
			},
		}

		inv, err := ExtractArchiveInventory(facts)
		require.NoError(t, err)
		require.NotNil(t, inv)

		assert.Equal(t, "microfat_0.2.3_linux_amd64.tar.gz", inv.ArchiveName)
		assert.Equal(t, ArchAMD64, inv.TargetArch)

		// Check stub inventory
		stubInv, ok := inv.Binaries[ReleaseFullStub]
		require.True(t, ok)
		assert.Equal(t, "go1.27.1", stubInv.GoVersion)
		assert.Equal(t, "true", stubInv.Settings["-trimpath"])
		assert.Equal(t, "v0.48.0", stubInv.Dependencies[testPkgSys].Version)

		// Check variant inventory
		varInv, ok := inv.Binaries["variant:v3"]
		require.True(t, ok)
		assert.Equal(t, "v3", varInv.VariantTier)
		assert.Equal(t, "v3", varInv.Settings["GOAMD64"])
		cobraDep := varInv.Dependencies[testPkgCobra]
		assert.Equal(t, "v1.10.2", cobraDep.Version)
		assert.Equal(t, "github.com/custom/cobra", cobraDep.ReplacePath)
		assert.Equal(t, "v1.10.3", cobraDep.ReplaceVer)

		// Check union
		assert.Contains(t, inv.AllDependencies, testPkgSys)
		assert.Contains(t, inv.AllDependencies, testPkgCobra)
		assert.Contains(t, inv.AllDependencies, testPkgCompress)
	})

	t.Run("RustStubProvenanceExtraction", func(t *testing.T) {
		t.Parallel()
		facts := &ArchiveFacts{
			ArchiveName: "microfat_0.5.0_linux_amd64.tar.gz",
			TargetArch:  ArchAMD64,
			Executables: map[string]*ExecutableFacts{
				ReleaseMinStub: {
					Name: ReleaseMinStub,
					StubProvenance: &format.StubProvenance{
						StubImpl:     "rust",
						Profile:      "minimal",
						RustcVersion: "1.100.1",
						TargetTriple: "x86_64-unknown-linux-musl",
						BaselineTier: "v1",
						CrateVersion: "0.5.0",
						Commit:       "deadbeef",
						Dependencies: map[string]string{
							"libc":      "0.2.191",
							"zrip-core": "0.14.5",
						},
					},
				},
			},
			EmbeddedVariants: map[string]*VariantFacts{},
		}
		inv, err := ExtractArchiveInventory(facts)
		require.NoError(t, err)
		minInv, ok := inv.Binaries[ReleaseMinStub]
		require.True(t, ok)
		assert.Equal(t, "rustc1.100.1", minInv.GoVersion)
		assert.Equal(t, "rust/crates/microfat-stub-minimal", minInv.MainPath)
		assert.Equal(t, "0.5.0", minInv.MainVersion)
		assert.Equal(t, "rust", minInv.Settings["stub_impl"])
		assert.Equal(t, "deadbeef", minInv.Settings["vcs.revision"])
		assert.Empty(t, minInv.Dependencies)
		assert.Equal(t, map[string]CrateDep{
			"libc":      {Name: "libc", Version: "0.2.191"},
			"zrip-core": {Name: "zrip-core", Version: "0.14.5"},
		}, minInv.CrateDependencies)
		assert.Equal(t, minInv.CrateDependencies, inv.AllCrateDependencies)
		require.NoError(t, ValidatePinnedToolchains(inv, "1.27.1", "1.100.1"))
		require.ErrorContains(t, ValidatePinnedToolchains(inv, "1.27.1", "1.99.0"), "RUST_VERSION")
	})

	t.Run("ValidatePinnedToolchains", func(t *testing.T) {
		t.Parallel()
		require.ErrorContains(t, ValidatePinnedToolchains(nil, "1.27.1", testRustcVer), "nil")
		nilEntry := &ArchiveInventory{
			ArchiveName: testInventoryTar,
			Binaries:    map[string]*BinaryInventory{"microfat": nil},
		}
		require.ErrorContains(t, ValidatePinnedToolchains(nilEntry, "1.27.1", testRustcVer), "is nil")

		mixed := &ArchiveInventory{
			ArchiveName: "microfat_0.5.0_linux_amd64.tar.gz",
			Binaries: map[string]*BinaryInventory{
				ReleaseMinStub: {
					Identifier: ReleaseMinStub,
					GoVersion:  "rustc" + testRustcVer,
					Settings:   map[string]string{"stub_impl": "rust", "rustc_version": testRustcVer},
				},
				"variant:v1": {
					Identifier: "variant:v1",
					GoVersion:  "go1.27.1",
					Settings:   map[string]string{},
				},
			},
		}
		require.NoError(t, ValidatePinnedToolchains(mixed, "1.27.1", testRustcVer))
		require.ErrorContains(t, ValidatePinnedToolchains(mixed, "1.27.9", testRustcVer), "pinned Go 1.27.9")
	})

	t.Run("NilRootExecutableAndInstallerProvenanceRejected", func(t *testing.T) {
		t.Parallel()
		nilFacts := &ArchiveFacts{
			ArchiveName:      "test.tar.gz",
			TargetArch:       ArchAMD64,
			Executables:      map[string]*ExecutableFacts{ReleaseProjectName: nil},
			EmbeddedVariants: map[string]*VariantFacts{},
		}
		inv, err := ExtractArchiveInventory(nilFacts)
		require.ErrorContains(t, err, "missing buildinfo for root executable microfat")
		assert.Nil(t, inv)

		installerFacts := &ArchiveFacts{
			ArchiveName: "test.tar.gz",
			TargetArch:  ArchAMD64,
			Executables: map[string]*ExecutableFacts{
				ReleaseInstaller: {
					Name:           ReleaseInstaller,
					StubProvenance: &format.StubProvenance{StubImpl: "rust", Profile: "minimal"},
				},
			},
			EmbeddedVariants: map[string]*VariantFacts{},
		}
		inv, err = ExtractArchiveInventory(installerFacts)
		require.ErrorContains(t, err, "missing buildinfo for root executable microfat-install")
		assert.Nil(t, inv)
	})
}

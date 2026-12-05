package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testBinaryOS   = "linux"
	testBinaryArch = "amd64"
)

func digestFor(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])
}

func TestEmitSPDXRoundTripWithArchiveFixture(t *testing.T) {
	t.Parallel()

	catalog, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)

	spdxBytes, err := EmitSPDX(catalog)
	require.NoError(t, err)

	graph, err := ReadSPDX(spdxBytes)
	require.NoError(t, err)

	recovered, err := graph.Catalog()
	require.NoError(t, err)
	require.NoError(t, graph.ValidateAttribution(recovered))
	assert.Equal(t, catalog.Root, recovered.Root)
	assert.Equal(t, catalog.Depends, recovered.Depends)
	assert.Len(t, graph.Edges["contains"], len(catalog.Contains))
	assert.Len(t, graph.Edges["hasDeclaredLicense"], 8)

	// Text-only license node branch
	licTextCatalog, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	root := licTextCatalog.Components[licTextCatalog.Root]
	root.Licenses = &cdx.Licenses{{
		License: &cdx.License{
			Name: "Custom Notice",
			Text: &cdx.AttachedText{Content: "Custom License Body"},
		},
	}}
	licTextCatalog.Components[licTextCatalog.Root] = root
	licTextCatalog.BOM.Metadata.Component = &root
	licTextCatalog.BOM.SerialNumber = ""
	(*licTextCatalog.BOM.Metadata.Tools.Components)[0].Version = ""
	root.Description = "custom root description"
	// Unsupported external reference type on root is cleanly ignored when emitting SPDX.
	root.ExternalReferences = &[]cdx.ExternalReference{
		{Type: cdx.ERTypeWebsite, URL: "https://example.com"},
		{Type: cdx.ERTypeDistribution, URL: "https://example.com/dist"},
	}
	licTextCatalog.Components[licTextCatalog.Root] = root
	licTextCatalog.BOM.Metadata.Component = &root
	textSPDX, err := EmitSPDX(licTextCatalog)
	require.NoError(t, err)
	textGraph, err := ReadSPDX(textSPDX)
	require.NoError(t, err)
	_, err = textGraph.Catalog()
	require.NoError(t, err)

	// No-tools catalog and invalid timestamp SPDX schema error path
	noToolsCat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	noToolsCat.BOM.Metadata.Tools = nil
	noToolsSPDX, err := EmitSPDX(noToolsCat)
	require.NoError(t, err)
	assert.Contains(t, string(noToolsSPDX), "spdx-context")

	badTimeCat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	badTimeCat.BOM.Metadata.Timestamp = "not-a-timestamp"
	_, err = EmitSPDX(badTimeCat)
	require.ErrorContains(t, err, "self-validating generated SPDX 3.0.1")
}

func TestGenerateBinaryCycloneDXAndSPDXRoundTrip(t *testing.T) {
	t.Parallel()

	fixedTime := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	artifact := BinaryArtifact{
		FileName:        "myapp",
		AppName:         "myapp",
		TargetOS:        testBinaryOS,
		TargetArch:      testBinaryArch,
		ContainerFormat: "v3",
		BinarySHA256:    digestFor("fat-binary"),
		HasDrift:        false,
		Stub: StubInventory{
			Engine:       "rust-minimal",
			Impl:         "rust",
			Profile:      "minimal",
			SHA256:       digestFor("rust-stub"),
			Toolchain:    "rustc1.100.1",
			TargetTriple: "x86_64-unknown-linux-musl",
			BaselineTier: "v1",
			CrateVersion: testTR03183Version,
			Commit:       "deadbeef",
			RustDeps: []CrateDep{
				{Name: "libc", Version: "0.2.183"},
				{Name: "zrip-core", Version: "0.14.0"},
			},
		},
		Variants: []VariantInventory{
			{
				Level:            "v1",
				SHA256:           digestFor("variant-v1"),
				UncompressedSize: 2048,
				HasBuildInfo:     true,
				GoVersion:        "go1.27.4",
				MainPath:         "example.com/myapp/cmd/myapp",
				MainModule:       "example.com/myapp",
				MainVersion:      "v1.2.3",
				GOOS:             testBinaryOS,
				GOARCH:           testBinaryArch,
				GOAMD64:          "v1",
				Settings:         map[string]string{"GOOS": testBinaryOS, "GOARCH": testBinaryArch, "GOAMD64": "v1"},
				Deps: []ModuleDep{
					{Path: "example.com/shared", Version: "v0.3.0", Sum: "h1:shared"},
					{Path: "example.com/local", Version: "v0.0.0", ReplacePath: "./local", ReplaceVer: ""},
				},
			},
			{
				Level:            "v3",
				SHA256:           digestFor("variant-v3"),
				UncompressedSize: 2048,
				HasBuildInfo:     true,
				GoVersion:        "go1.27.4",
				MainPath:         "example.com/myapp/cmd/myapp",
				MainModule:       "example.com/myapp",
				MainVersion:      "v1.2.3",
				GOOS:             testBinaryOS,
				GOARCH:           testBinaryArch,
				GOAMD64:          "v3",
				Settings:         map[string]string{"GOOS": testBinaryOS, "GOARCH": testBinaryArch, "GOAMD64": "v3"},
				Deps: []ModuleDep{
					{Path: "example.com/shared", Version: "v0.3.0", Sum: "h1:shared"},
					{Path: "example.com/replaced", Version: "v1.0.0", ReplacePath: "example.com/fork", ReplaceVer: "v1.0.1"},
				},
			},
			{
				Level:            "v4",
				SHA256:           digestFor("variant-v4"),
				UncompressedSize: 1024,
				HasBuildInfo:     false,
			},
		},
	}
	meta := GeneratorMetadata{
		ToolName: "microfat",
		Version:  testTR03183Version,
		Commit:   "cafebabe",
		Created:  fixedTime,
	}

	cdxBytes1, err := GenerateBinaryCycloneDX(artifact, meta)
	require.NoError(t, err)
	cdxBytes2, err := GenerateBinaryCycloneDX(artifact, meta)
	require.NoError(t, err)
	assert.Equal(t, cdxBytes1, cdxBytes2)

	cat, err := ReadCycloneDX(cdxBytes1)
	require.NoError(t, err)
	assert.Equal(t, "v1.2.3", cat.Components[cat.Root].Version)
	assert.Contains(t, cat.Contains[cat.Root], "stub")
	assert.Contains(t, cat.Contains[cat.Root], "variant-v1")
	assert.Contains(t, cat.Contains[cat.Root], "variant-v3")
	assert.Contains(t, cat.Contains[cat.Root], "variant-v4")
	assert.Len(t, cat.Depends["stub"], 2)
	assert.Len(t, cat.Depends["variant-v1"], 2)
	assert.Len(t, cat.Depends["variant-v3"], 2)
	assert.Empty(t, cat.Depends["variant-v4"])

	// Local replace omits PURL, upstream replace uses replacement coord PURL, crates use pkg:cargo
	var sawCargo, sawLocal, sawReplaced bool
	for _, comp := range cat.Components {
		if comp.Type != cdx.ComponentTypeLibrary {
			continue
		}
		if strings.HasPrefix(comp.BOMRef, "crate-") {
			sawCargo = true
			assert.Contains(t, comp.PackageURL, "pkg:cargo/")
		}
		if comp.Name == "./local" {
			sawLocal = true
			assert.Empty(t, comp.PackageURL)
		}
		if comp.Name == "example.com/fork" {
			sawReplaced = true
			assert.Equal(t, "pkg:golang/example.com/fork@v1.0.1", comp.PackageURL)
		}
	}
	assert.True(t, sawCargo && sawLocal && sawReplaced)

	spdxBytes1, err := GenerateBinarySPDX(artifact, meta)
	require.NoError(t, err)
	spdxBytes2, err := GenerateBinarySPDX(artifact, meta)
	require.NoError(t, err)
	assert.Equal(t, spdxBytes1, spdxBytes2)

	graph, err := ReadSPDX(spdxBytes1)
	require.NoError(t, err)
	recovered, err := graph.Catalog()
	require.NoError(t, err)
	assert.Equal(t, cat.Root, recovered.Root)
	assert.Equal(t, len(cat.Components), len(recovered.Components))
	assert.Equal(t, cat.Contains[cat.Root], recovered.Contains[cat.Root])
	assert.Equal(t, cat.Depends["stub"], recovered.Depends["stub"])
	assert.Equal(t, cat.Depends["variant-v1"], recovered.Depends["variant-v1"])
	assert.Equal(t, cat.Depends["variant-v3"], recovered.Depends["variant-v3"])

	// Exercise Go stub inventory, fallback names/versions/timestamp, empty ToolName/Version,
	// mixed variant versions, and same-fragment sanitization.
	goArtifact := BinaryArtifact{
		AppName:         "fallback-app",
		TargetOS:        testBinaryOS,
		TargetArch:      "arm64",
		ContainerFormat: "v2",
		BinarySHA256:    digestFor("go-fat"),
		Stub: StubInventory{
			Engine:      "go-full",
			Impl:        "go",
			Profile:     "full",
			Toolchain:   "go1.27.4",
			MainPath:    "example.com/stub",
			MainModule:  "example.com/stub",
			MainVersion: "v0.4.1",
			GoDeps:      []ModuleDep{{Path: "golang.org/x/sys", Version: "v0.30.0"}},
		},
		Variants: []VariantInventory{
			{Level: "v8.0", SHA256: digestFor("v80"), HasBuildInfo: true, MainVersion: "v1.0.0"},
			{Level: "v8+0", SHA256: digestFor("v8plus0"), HasBuildInfo: true, MainVersion: "v2.0.0"},
		},
	}
	goCDX, err := GenerateBinaryCycloneDX(goArtifact, GeneratorMetadata{})
	require.NoError(t, err)
	goCat, err := ReadCycloneDX(goCDX)
	require.NoError(t, err)
	assert.Equal(t, "", goCat.Components[goCat.Root].Version)
	goSPDX, err := GenerateBinarySPDX(goArtifact, GeneratorMetadata{})
	require.NoError(t, err)
	_, err = ReadSPDX(goSPDX)
	require.NoError(t, err)

	// Empty FileName, empty AppName, and empty Stub.Engine fallback
	anonArtifact := goArtifact
	anonArtifact.AppName = ""
	anonArtifact.Stub.Engine = ""
	anonArtifact.Variants = []VariantInventory{{Level: "v8.0", SHA256: digestFor("v80")}}
	anonCDX, err := GenerateBinaryCycloneDX(anonArtifact, GeneratorMetadata{})
	require.NoError(t, err)
	anonCat, err := ReadCycloneDX(anonCDX)
	require.NoError(t, err)
	assert.Equal(t, "microfat-binary", anonCat.Components[anonCat.Root].Name)
	assert.Equal(t, "variant-v8.0", anonCat.Components["variant-v8.0"].Name)

	// Self-validation error path in generateBinaryCycloneDXCatalog
	origValidate := readGeneratedCycloneDX
	readGeneratedCycloneDX = func([]byte) (*Catalog, error) {
		return nil, errors.New("injected cdx validation error")
	}
	_, err = GenerateBinaryCycloneDX(anonArtifact, meta)
	readGeneratedCycloneDX = origValidate
	require.ErrorContains(t, err, "self-validating generated CycloneDX 1.7 SBOM")

	// assignSPDXIDs duplicate sanitized fragments + empty fragment
	mapped := assignSPDXIDs("urn:microfat:spdx:test", []string{"", "v8.0", "v8+0", "v8/0"})
	assert.Equal(t, "urn:microfat:spdx:test#SPDXRef-component", mapped[""])
	assert.Len(t, mapped, 4)
}

func TestBinarySBOMAndEmitSPDXErrorPaths(t *testing.T) {
	t.Parallel()

	base := BinaryArtifact{
		FileName:     "app",
		BinarySHA256: digestFor("ok"),
		Variants:     []VariantInventory{{Level: "v1", SHA256: digestFor("v1")}},
	}
	meta := GeneratorMetadata{Created: time.Now().UTC()}

	badBinary := base
	badBinary.BinarySHA256 = "not-sha256"
	_, err := GenerateBinaryCycloneDX(badBinary, meta)
	require.ErrorContains(t, err, "invalid binary sha256")
	_, err = GenerateBinarySPDX(badBinary, meta)
	require.Error(t, err)

	badHexLen := base
	badHexLen.BinarySHA256 = strings.Repeat("Z", 64)
	_, err = GenerateBinaryCycloneDX(badHexLen, meta)
	require.ErrorContains(t, err, "invalid binary sha256")

	badStub := base
	badStub.Stub.SHA256 = "bad-stub"
	_, err = GenerateBinaryCycloneDX(badStub, meta)
	require.ErrorContains(t, err, "invalid stub sha256")

	noVars := base
	noVars.Variants = nil
	_, err = GenerateBinaryCycloneDX(noVars, meta)
	require.ErrorContains(t, err, "at least one embedded variant")

	emptyLevel := base
	emptyLevel.Variants = []VariantInventory{{Level: "", SHA256: digestFor("v1")}}
	_, err = GenerateBinaryCycloneDX(emptyLevel, meta)
	require.ErrorContains(t, err, "variant level cannot be empty")

	badVarHash := base
	badVarHash.Variants = []VariantInventory{{Level: "v1", SHA256: "short"}}
	_, err = GenerateBinaryCycloneDX(badVarHash, meta)
	require.ErrorContains(t, err, "invalid variant v1 sha256")

	// EmitSPDX validation errors
	_, err = EmitSPDX(nil)
	require.Error(t, err)

	_, err = EmitSPDX(&Catalog{BOM: cdx.NewBOM(), Root: "absent", Components: map[string]cdx.Component{}})
	require.Error(t, err)

	cat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	cat.Root = "missing-root"
	_, err = EmitSPDX(cat)
	require.ErrorContains(t, err, "missing root component")

	badLicCat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	root := badLicCat.Components[badLicCat.Root]
	root.Licenses = &cdx.Licenses{{License: &cdx.License{Name: "Empty"}}}
	badLicCat.Components[badLicCat.Root] = root
	_, err = EmitSPDX(badLicCat)
	require.Error(t, err)
}

func TestBinarySBOMMarshalErrors(t *testing.T) {
	artifact := BinaryArtifact{
		FileName:     "app",
		BinarySHA256: digestFor("ok"),
		Variants: []VariantInventory{{
			Level:    "v1",
			SHA256:   digestFor("v1"),
			Settings: map[string]string{"GOOS": testBinaryOS},
		}},
	}
	meta := GeneratorMetadata{Created: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}

	t.Run("variant_settings_marshal_error", func(t *testing.T) {
		orig := marshalJSONFunc
		t.Cleanup(func() { marshalJSONFunc = orig })
		marshalJSONFunc = func(any) ([]byte, error) {
			return nil, errors.New("injected settings marshal error")
		}

		_, err := GenerateBinaryCycloneDX(artifact, meta)
		require.ErrorContains(t, err, "marshaling variant v1 build settings")
		require.ErrorContains(t, err, "injected settings marshal error")
	})

	t.Run("cyclonedx_bom_marshal_error", func(t *testing.T) {
		orig := marshalIndentJSONFunc
		t.Cleanup(func() { marshalIndentJSONFunc = orig })
		marshalIndentJSONFunc = func(any, string, string) ([]byte, error) {
			return nil, errors.New("injected cdx marshal error")
		}

		_, err := GenerateBinaryCycloneDX(artifact, meta)
		require.ErrorContains(t, err, "marshaling CycloneDX 1.7 SBOM")
		require.ErrorContains(t, err, "injected cdx marshal error")
	})

	t.Run("spdx_document_marshal_error", func(t *testing.T) {
		cat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
		require.NoError(t, err)

		orig := marshalIndentJSONFunc
		t.Cleanup(func() { marshalIndentJSONFunc = orig })
		marshalIndentJSONFunc = func(any, string, string) ([]byte, error) {
			return nil, errors.New("injected spdx marshal error")
		}

		_, err = EmitSPDX(cat)
		require.ErrorContains(t, err, "marshaling SPDX 3.0.1 document")
		require.ErrorContains(t, err, "injected spdx marshal error")
	})
}

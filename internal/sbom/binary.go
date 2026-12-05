package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const (
	// FormatCycloneDX selects CycloneDX 1.7 JSON output.
	FormatCycloneDX = "cyclonedx-json"
	// FormatSPDX selects SPDX 3.0.1 JSON-LD output.
	FormatSPDX = "spdx-json"

	binaryProjectVCSURL = "https://github.com/nodewright/microfat"
	sha256HexLen        = 64
	uuidBytesPrefix     = 16
	propPairSize        = 2
)

// ModuleDep represents a linked Go module dependency for binary SBOM generation.
type ModuleDep struct {
	Path        string
	Version     string
	Sum         string
	ReplacePath string
	ReplaceVer  string
	ReplaceSum  string
}

// CrateDep represents a Rust Cargo crate dependency for binary SBOM generation.
type CrateDep struct {
	Name    string
	Version string
}

// StubInventory captures outer launcher provenance for a packed fat binary.
type StubInventory struct {
	Engine       string
	Impl         string
	Profile      string
	SHA256       string
	Toolchain    string
	TargetTriple string
	BaselineTier string
	CrateVersion string
	Commit       string
	MainPath     string
	MainModule   string
	MainVersion  string
	Settings     map[string]string
	GoDeps       []ModuleDep
	RustDeps     []CrateDep
}

// VariantInventory captures embedded payload metadata and Go buildinfo for a variant tier.
type VariantInventory struct {
	Level            string
	SHA256           string
	UncompressedSize int64
	HasBuildInfo     bool
	GoVersion        string
	MainPath         string
	MainModule       string
	MainVersion      string
	GOOS             string
	GOARCH           string
	GOAMD64          string
	GOARM64          string
	Settings         map[string]string
	Deps             []ModuleDep
}

// BinaryArtifact supplies all verified inputs needed to emit a standalone fat-binary SBOM.
type BinaryArtifact struct {
	FileName        string
	AppName         string
	TargetOS        string
	TargetArch      string
	ContainerFormat string
	BinarySHA256    string
	HasDrift        bool
	Stub            StubInventory
	Variants        []VariantInventory
}

// GeneratorMetadata identifies the CLI build emitting the standalone binary SBOM.
type GeneratorMetadata struct {
	ToolName string
	Version  string
	Commit   string
	Created  time.Time
}

// GenerateBinaryCycloneDX generates and self-validates a CycloneDX 1.7 SBOM combining
// outer Rust/Go launcher stub provenance and embedded per-variant Go BuildInfo.
func GenerateBinaryCycloneDX(artifact BinaryArtifact, meta GeneratorMetadata) ([]byte, error) {
	data, _, err := generateBinaryCycloneDXCatalog(artifact, meta)
	return data, err
}

// GenerateBinarySPDX generates and self-validates a pure-Go SPDX 3.0.1 JSON-LD SBOM
// from a verified fat binary without requiring external Node/cdxgen binaries.
func GenerateBinarySPDX(artifact BinaryArtifact, meta GeneratorMetadata) ([]byte, error) {
	_, catalog, err := generateBinaryCycloneDXCatalog(artifact, meta)
	if err != nil {
		return nil, err
	}
	return EmitSPDX(catalog)
}

var readGeneratedCycloneDX = ReadCycloneDX

func generateBinaryCycloneDXCatalog(artifact BinaryArtifact, meta GeneratorMetadata) ([]byte, *Catalog, error) {
	if err := validateBinaryArtifact(artifact); err != nil {
		return nil, nil, err
	}

	rootName := artifact.FileName
	if rootName == "" {
		rootName = artifact.AppName
	}
	if rootName == "" {
		rootName = "microfat-binary"
	}

	rootVersion := inferUniformAppVersion(artifact.Variants)
	rootProps := appendKeyValueProps(nil,
		"microfat:component_type", "file",
		"microfat:app_name", artifact.AppName,
		"microfat:target_os", artifact.TargetOS,
		"microfat:target_arch", artifact.TargetArch,
		"microfat:container_format", artifact.ContainerFormat,
		"microfat:stub_engine", artifact.Stub.Engine,
		"microfat:has_dependency_drift", strconv.FormatBool(artifact.HasDrift),
	)
	if rootVersion != "" {
		rootProps = append(rootProps, cdx.Property{Name: "microfat:release_version", Value: rootVersion})
	}

	root := cdx.Component{
		BOMRef:             "fat-binary",
		Type:               cdx.ComponentTypeFile,
		Name:               rootName,
		Version:            rootVersion,
		Hashes:             sha256HashList(artifact.BinarySHA256),
		Supplier:           FirstPartySupplier(),
		ExternalReferences: &[]cdx.ExternalReference{{Type: cdx.ERTypeWebsite, URL: DefaultSupplierURL}},
		Properties:         &rootProps,
	}

	modules := make(map[string]cdx.Component)
	dependencies := make([]cdx.Dependency, 0, len(artifact.Variants))
	children := make([]cdx.Component, 0, len(artifact.Variants))

	stubComp, stubDep := buildStubComponent(artifact.Stub, modules)
	children = append(children, stubComp)
	dependencies = append(dependencies, stubDep)

	for _, v := range artifact.Variants {
		vComp, vDep, err := buildVariantComponent(artifact, v, modules)
		if err != nil {
			return nil, nil, err
		}
		children = append(children, vComp)
		dependencies = append(dependencies, vDep)
	}
	root.Components = &children

	bom := cdx.NewBOM()
	bom.SerialNumber = binarySerialUUID(artifact.BinarySHA256, meta)
	bom.Metadata = buildBinaryMetadata(meta, root)
	topComponents := sortedBinaryComponents(modules)
	bom.Components = &topComponents
	bom.Dependencies = &dependencies

	data, err := marshalIndentJSONFunc(bom, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling CycloneDX 1.7 SBOM: %w", err)
	}
	catalog, err := readGeneratedCycloneDX(data)
	if err != nil {
		return nil, nil, fmt.Errorf("self-validating generated CycloneDX 1.7 SBOM: %w", err)
	}
	if trErr := ValidateTR03183(catalog, false); trErr != nil {
		return nil, nil, fmt.Errorf("self-validating BSI TR-03183-2 SBOM fields: %w", trErr)
	}
	return data, catalog, nil
}

func validateBinaryArtifact(artifact BinaryArtifact) error {
	if !isLowerSHA256Hex(artifact.BinarySHA256) {
		return fmt.Errorf("invalid binary sha256 %q", artifact.BinarySHA256)
	}
	if artifact.Stub.SHA256 != "" && !isLowerSHA256Hex(artifact.Stub.SHA256) {
		return fmt.Errorf("invalid stub sha256 %q", artifact.Stub.SHA256)
	}
	if len(artifact.Variants) == 0 {
		return fmt.Errorf("at least one embedded variant is required for binary SBOM")
	}
	for _, v := range artifact.Variants {
		if v.Level == "" {
			return fmt.Errorf("variant level cannot be empty")
		}
		if !isLowerSHA256Hex(v.SHA256) {
			return fmt.Errorf("invalid variant %s sha256 %q", v.Level, v.SHA256)
		}
	}
	return nil
}

func isLowerSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func inferUniformAppVersion(variants []VariantInventory) string {
	ver := ""
	for _, v := range variants {
		if !v.HasBuildInfo || v.MainVersion == "" || v.MainVersion == "(devel)" {
			continue
		}
		if ver == "" {
			ver = v.MainVersion
		} else if ver != v.MainVersion {
			return ""
		}
	}
	return ver
}

func buildBinaryMetadata(meta GeneratorMetadata, root cdx.Component) *cdx.Metadata {
	toolName := meta.ToolName
	if toolName == "" {
		toolName = "microfat"
	}
	toolVersion := meta.Version
	if toolVersion == "" {
		toolVersion = "dev"
	}
	tool := cdx.Component{
		Type:    cdx.ComponentTypeApplication,
		Name:    toolName,
		Version: toolVersion,
	}
	if meta.Commit != "" && meta.Commit != "none" {
		tool.ExternalReferences = &[]cdx.ExternalReference{{
			Type: cdx.ERTypeVCS,
			URL:  binaryProjectVCSURL + "/tree/" + meta.Commit,
		}}
	}
	tools := []cdx.Component{tool}
	props := appendKeyValueProps(nil,
		"microfat:inventory:source", "verified fat binary bytes, ELF stub provenance, and embedded Go buildinfo",
		CreatorContactProperty, DefaultSecurityContactURL,
	)
	if meta.Commit != "" && meta.Commit != "none" {
		props = append(props, cdx.Property{Name: "microfat:generator:commit", Value: meta.Commit})
	}
	created := meta.Created
	if created.IsZero() {
		created = time.Now().UTC()
	}
	return &cdx.Metadata{
		Timestamp:  created.UTC().Format(time.RFC3339),
		Authors:    MetadataAuthors(),
		Component:  &root,
		Supplier:   MetadataSupplier(),
		Tools:      &cdx.ToolsChoice{Components: &tools},
		Properties: &props,
	}
}

func buildStubComponent(stub StubInventory, libs map[string]cdx.Component) (cdx.Component, cdx.Dependency) {
	name := "microfat-stub"
	if stub.Profile == "minimal" {
		name = "microfat-stub-minimal"
	}
	ver := stub.CrateVersion
	if ver == "" {
		ver = stub.MainVersion
	}
	engine := stub.Engine
	if engine == "" {
		engine = "unknown"
	}
	props := appendKeyValueProps(nil,
		"microfat:component_type", "application",
		"microfat:binary_id", "stub",
		"microfat:stub_engine", engine,
		"microfat:stub_impl", stub.Impl,
		"microfat:stub_profile", stub.Profile,
		"microfat:toolchain", stub.Toolchain,
		"microfat:target_triple", stub.TargetTriple,
		"microfat:baseline_tier", stub.BaselineTier,
		"microfat:main_path", stub.MainPath,
		"microfat:main_module", stub.MainModule,
		"microfat:main_version", stub.MainVersion,
	)

	comp := cdx.Component{
		BOMRef:     "stub",
		Type:       cdx.ComponentTypeApplication,
		Name:       name,
		Version:    ver,
		Supplier:   FirstPartySupplier(),
		Hashes:     sha256HashList(stub.SHA256),
		Properties: &props,
	}
	if ver != "" {
		comp.PackageURL = "pkg:generic/" + url.PathEscape(name) + "@" + url.PathEscape(ver)
	}
	if stub.Commit != "" && (stub.Impl == "rust" ||
		stub.MainModule == "github.com/nodewright/microfat" ||
		stub.MainModule == "github.com/EpicBlackWolfZ/microfat") {
		comp.ExternalReferences = &[]cdx.ExternalReference{{
			Type: cdx.ERTypeVCS,
			URL:  binaryProjectVCSURL + "/tree/" + stub.Commit,
		}}
	}

	depSet := make(map[string]struct{}, len(stub.RustDeps))
	for _, crate := range stub.RustDeps {
		c := cargoCrateComponent(crate)
		libs[c.BOMRef] = c
		depSet[c.BOMRef] = struct{}{}
	}
	for _, mod := range stub.GoDeps {
		m := goModuleComponent(mod)
		libs[m.BOMRef] = m
		depSet[m.BOMRef] = struct{}{}
	}
	refs := sortedSetKeys(depSet)
	return comp, cdx.Dependency{Ref: comp.BOMRef, Dependencies: &refs}
}

func buildVariantComponent(
	artifact BinaryArtifact,
	v VariantInventory,
	libs map[string]cdx.Component,
) (cdx.Component, cdx.Dependency, error) {
	name := "variant-" + v.Level
	if artifact.AppName != "" {
		name = artifact.AppName + "-variant-" + v.Level
	}

	props := appendKeyValueProps(nil,
		"microfat:component_type", "application",
		"microfat:binary_id", "variant:"+v.Level,
		"microfat:variant_tier", v.Level,
		"microfat:target_os", artifact.TargetOS,
		"microfat:target_arch", artifact.TargetArch,
		"microfat:has_buildinfo", strconv.FormatBool(v.HasBuildInfo),
		"microfat:go_version", v.GoVersion,
		"microfat:main_path", v.MainPath,
		"microfat:main_module", v.MainModule,
		"microfat:main_version", v.MainVersion,
		"microfat:goos", v.GOOS,
		"microfat:goarch", v.GOARCH,
		"microfat:goamd64", v.GOAMD64,
		"microfat:goarm64", v.GOARM64,
	)
	if len(v.Settings) > 0 {
		rawSettings, err := marshalJSONFunc(v.Settings)
		if err != nil {
			return cdx.Component{}, cdx.Dependency{}, fmt.Errorf("marshaling variant %s build settings: %w", v.Level, err)
		}
		props = append(props, cdx.Property{Name: "microfat:build_settings", Value: string(rawSettings)})
	}

	comp := cdx.Component{
		BOMRef:     "variant-" + sanitizeSPDXFragment(v.Level),
		Type:       cdx.ComponentTypeApplication,
		Name:       name,
		Version:    v.MainVersion,
		Supplier:   FirstPartySupplier(),
		Hashes:     sha256HashList(v.SHA256),
		Properties: &props,
	}
	if v.MainVersion != "" {
		comp.PackageURL = "pkg:generic/" + url.PathEscape(name) + "@" + url.PathEscape(v.MainVersion)
	}

	depSet := make(map[string]struct{}, len(v.Deps))
	for _, mod := range v.Deps {
		m := goModuleComponent(mod)
		libs[m.BOMRef] = m
		depSet[m.BOMRef] = struct{}{}
	}
	refs := sortedSetKeys(depSet)
	return comp, cdx.Dependency{Ref: comp.BOMRef, Dependencies: &refs}, nil
}

func cargoCrateComponent(crate CrateDep) cdx.Component {
	coord := crate.Name + "\x00" + crate.Version
	digest := sha256.Sum256([]byte(coord))
	props := appendKeyValueProps(nil,
		"microfat:component_type", "library",
		"microfat:ecosystem", "cargo",
		"microfat:crate:name", crate.Name,
		"microfat:crate:version", crate.Version,
		"microfat:license_status", "not available in Rust stub provenance",
	)
	comp := cdx.Component{
		BOMRef:     "crate-" + hex.EncodeToString(digest[:]),
		Type:       cdx.ComponentTypeLibrary,
		Name:       crate.Name,
		Version:    crate.Version,
		Supplier:   CargoCrateSupplier(crate.Name),
		Properties: &props,
	}
	if crate.Version != "" {
		comp.PackageURL = "pkg:cargo/" + url.PathEscape(crate.Name) + "@" + url.PathEscape(crate.Version)
	}
	return comp
}

func goModuleComponent(dep ModuleDep) cdx.Component {
	coord := strings.Join([]string{
		dep.Path, dep.Version, dep.Sum, dep.ReplacePath, dep.ReplaceVer, dep.ReplaceSum,
	}, "\x00")
	digest := sha256.Sum256([]byte(coord))
	path, version := dep.Path, dep.Version
	if dep.ReplacePath != "" {
		path, version = dep.ReplacePath, dep.ReplaceVer
	}
	props := []cdx.Property{
		{Name: "microfat:component_type", Value: "library"},
		{Name: "microfat:ecosystem", Value: "golang"},
		{Name: "microfat:module:path", Value: dep.Path},
		{Name: "microfat:module:version", Value: dep.Version},
		{Name: "microfat:module:sum", Value: dep.Sum},
		{Name: "microfat:module:replace_path", Value: dep.ReplacePath},
		{Name: "microfat:module:replace_version", Value: dep.ReplaceVer},
		{Name: "microfat:module:replace_sum", Value: dep.ReplaceSum},
		{Name: "microfat:license_status", Value: "not available in Go build information"},
	}
	comp := cdx.Component{
		BOMRef:     "module-" + hex.EncodeToString(digest[:]),
		Type:       cdx.ComponentTypeLibrary,
		Name:       path,
		Version:    version,
		Supplier:   GoModuleSupplier(path),
		Properties: &props,
	}
	if version != "" && !strings.HasPrefix(path, ".") && !filepath.IsAbs(path) {
		comp.PackageURL = "pkg:golang/" + escapeGolangPURLPath(path) + "@" + url.PathEscape(version)
	}
	return comp
}

func escapeGolangPURLPath(path string) string {
	parts := strings.Split(path, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func sha256HashList(digest string) *[]cdx.Hash {
	if digest == "" {
		return nil
	}
	return &[]cdx.Hash{{Algorithm: cdx.HashAlgoSHA256, Value: digest}}
}

func appendKeyValueProps(props []cdx.Property, pairs ...string) []cdx.Property {
	for i := 0; i+1 < len(pairs); i += propPairSize {
		if pairs[i+1] == "" {
			continue
		}
		props = append(props, cdx.Property{Name: pairs[i], Value: pairs[i+1]})
	}
	return props
}

func sortedBinaryComponents(values map[string]cdx.Component) []cdx.Component {
	keys := sortedMapKeys(values)
	out := make([]cdx.Component, 0, len(keys))
	for _, k := range keys {
		out = append(out, values[k])
	}
	return out
}

func sortedSetKeys(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for k := range values {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func binarySerialUUID(binarySHA256 string, meta GeneratorMetadata) string {
	const versionIndex, variantIndex, versionMask, variantMask = 6, 8, 0x80, 0x80
	const versionRetainMask, variantRetainMask = 0x0f, 0x3f
	created := meta.Created.UTC().Format(time.RFC3339Nano)
	digest := sha256.Sum256([]byte(binarySHA256 + "\n" + meta.ToolName + "\n" + meta.Version + "\n" + meta.Commit + "\n" + created))
	digest[versionIndex] = digest[versionIndex]&versionRetainMask | versionMask
	digest[variantIndex] = digest[variantIndex]&variantRetainMask | variantMask
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", digest[0:4], digest[4:6], digest[6:8], digest[8:10], digest[10:uuidBytesPrefix])
}

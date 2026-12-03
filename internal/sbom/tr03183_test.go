package sbom

import (
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testTR03183Version = "0.5.0"

func validTR03183Catalog(t *testing.T) *Catalog {
	t.Helper()
	lic := &cdx.Licenses{{License: &cdx.License{ID: "Apache-2.0"}}}
	root := cdx.Component{
		BOMRef:             "archive-root",
		Type:               cdx.ComponentTypeFile,
		Name:               "microfat_0.5.0_linux_amd64.tar.gz",
		Version:            testTR03183Version,
		Hashes:             sha256HashList(strings.Repeat("a", sha256HexLen)),
		Supplier:           FirstPartySupplier(),
		ExternalReferences: &[]cdx.ExternalReference{{Type: cdx.ERTypeWebsite, URL: DefaultSupplierURL}},
		Licenses:           lic,
	}
	app := cdx.Component{
		BOMRef:     "binary-microfat",
		Type:       cdx.ComponentTypeApplication,
		Name:       "microfat",
		Version:    testTR03183Version,
		PackageURL: "pkg:generic/microfat@0.5.0",
		Hashes:     sha256HashList(strings.Repeat("b", sha256HexLen)),
		Supplier:   FirstPartySupplier(),
		Licenses:   lic,
	}
	goLib := cdx.Component{
		BOMRef:     "module-cobra",
		Type:       cdx.ComponentTypeLibrary,
		Name:       "github.com/spf13/cobra",
		Version:    "v1.10.2",
		PackageURL: "pkg:golang/github.com/spf13/cobra@v1.10.2",
		Supplier:   GoModuleSupplier("github.com/spf13/cobra"),
		Properties: &[]cdx.Property{{Name: "microfat:license_status", Value: "not available in Go build information"}},
	}
	rustLib := cdx.Component{
		BOMRef:     "crate-libc",
		Type:       cdx.ComponentTypeLibrary,
		Name:       "libc",
		Version:    "0.2.183",
		PackageURL: "pkg:cargo/libc@0.2.183",
		Supplier:   CargoCrateSupplier("libc"),
		Properties: &[]cdx.Property{{Name: "microfat:license_status", Value: "not available in Rust stub provenance"}},
	}
	tool := []cdx.Component{{Type: cdx.ComponentTypeApplication, Name: "microfat", Version: testTR03183Version}}
	metaProps := []cdx.Property{{Name: CreatorContactProperty, Value: DefaultSecurityContactURL}}
	bom := cdx.NewBOM()
	bom.SerialNumber = "urn:uuid:11111111-2222-4333-8444-555555555555"
	bom.Metadata = &cdx.Metadata{
		Timestamp:  time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		Authors:    MetadataAuthors(),
		Supplier:   MetadataSupplier(),
		Tools:      &cdx.ToolsChoice{Components: &tool},
		Properties: &metaProps,
		Component:  &root,
	}
	return &Catalog{
		BOM:  bom,
		Root: root.BOMRef,
		Components: map[string]cdx.Component{
			root.BOMRef:    root,
			app.BOMRef:     app,
			goLib.BOMRef:   goLib,
			rustLib.BOMRef: rustLib,
		},
		Contains: map[string][]string{root.BOMRef: {app.BOMRef}},
		Depends:  map[string][]string{app.BOMRef: {goLib.BOMRef, rustLib.BOMRef}},
	}
}

func TestSupplierHelpers(t *testing.T) {
	t.Parallel()
	assert.Equal(t, DefaultSupplierName, FirstPartySupplier().Name)
	assert.Equal(t, []string{DefaultSupplierURL, DefaultSecurityContactURL}, *MetadataSupplier().URL)
	assert.Equal(t, DefaultSupplierName, (*MetadataAuthors())[0].Name)
	assert.Equal(t, "local-replace", GoModuleSupplier("./local").Name)
	assert.Equal(t, "local-replace", GoModuleSupplier("/tmp/mod").Name)
	assert.Equal(t, "local-replace", GoModuleSupplier("").Name)
	assert.Equal(t, "github.com/spf13", GoModuleSupplier("github.com/spf13/cobra").Name)
	assert.Equal(t, "golang.org/x", GoModuleSupplier("golang.org/x/sys").Name)
	assert.Equal(t, "gopkg.in", GoModuleSupplier("gopkg.in").Name)
	assert.Equal(t, "crates.io:libc", CargoCrateSupplier("libc").Name)
	assert.Equal(t, "crates.io", CargoCrateSupplier("").Name)
}

func TestValidateTR03183ComplianceAndRejections(t *testing.T) {
	t.Parallel()
	require.NoError(t, ValidateTR03183(validTR03183Catalog(t), true))
	require.NoError(t, ValidateTR03183(validTR03183Catalog(t), false))
	require.Error(t, ValidateTR03183(nil, true))

	mutations := map[string]func(*Catalog){
		"empty_serial": func(c *Catalog) { c.BOM.SerialNumber = "" },
		"bad_timestamp": func(c *Catalog) {
			c.BOM.Metadata.Timestamp = "not-rfc3339"
		},
		"missing_meta_supplier": func(c *Catalog) { c.BOM.Metadata.Supplier = nil },
		"empty_meta_supplier_urls": func(c *Catalog) {
			empty := []string{}
			c.BOM.Metadata.Supplier.URL = &empty
		},
		"missing_authors": func(c *Catalog) { c.BOM.Metadata.Authors = nil },
		"missing_contact": func(c *Catalog) { c.BOM.Metadata.Properties = nil },
		"duplicate_meta_prop": func(c *Catalog) {
			p := *c.BOM.Metadata.Properties
			p = append(p, p[0])
			*c.BOM.Metadata.Properties = p
		},
		"missing_tools": func(c *Catalog) { c.BOM.Metadata.Tools = nil },
		"missing_root":  func(c *Catalog) { delete(c.Components, c.Root) },
		"missing_root_hash": func(c *Catalog) {
			r := c.Components[c.Root]
			r.Hashes = nil
			c.Components[c.Root] = r
		},
		"missing_root_supplier": func(c *Catalog) {
			r := c.Components[c.Root]
			r.Supplier = nil
			c.Components[c.Root] = r
		},
		"missing_root_ext_ref": func(c *Catalog) {
			r := c.Components[c.Root]
			r.ExternalReferences = nil
			c.Components[c.Root] = r
		},
		"empty_contains": func(c *Catalog) { c.Contains[c.Root] = nil },
		"missing_root_version": func(c *Catalog) {
			r := c.Components[c.Root]
			r.Version = ""
			c.Components[c.Root] = r
		},
		"missing_root_license": func(c *Catalog) {
			r := c.Components[c.Root]
			r.Licenses = nil
			c.Components[c.Root] = r
		},
		"missing_comp_name": func(c *Catalog) {
			a := c.Components["binary-microfat"]
			a.Name = ""
			c.Components["binary-microfat"] = a
		},
		"missing_comp_supplier": func(c *Catalog) {
			a := c.Components["binary-microfat"]
			a.Supplier = nil
			c.Components["binary-microfat"] = a
		},
		"missing_app_hash": func(c *Catalog) {
			a := c.Components["binary-microfat"]
			a.Hashes = nil
			c.Components["binary-microfat"] = a
		},
		"missing_app_depends": func(c *Catalog) { delete(c.Depends, "binary-microfat") },
		"bad_app_purl": func(c *Catalog) {
			a := c.Components["binary-microfat"]
			a.PackageURL = "pkg:other/bad@1"
			c.Components["binary-microfat"] = a
		},
		"missing_app_license": func(c *Catalog) {
			a := c.Components["binary-microfat"]
			a.Licenses = nil
			c.Components["binary-microfat"] = a
		},
		"missing_lib_license_status": func(c *Catalog) {
			l := c.Components["module-cobra"]
			l.Properties = nil
			c.Components["module-cobra"] = l
		},
		"duplicate_lib_prop": func(c *Catalog) {
			l := c.Components["module-cobra"]
			p := *l.Properties
			p = append(p, p[0])
			*l.Properties = p
			c.Components["module-cobra"] = l
		},
		"bad_lib_purl": func(c *Catalog) {
			l := c.Components["module-cobra"]
			l.PackageURL = ""
			c.Components["module-cobra"] = l
		},
		"unexpected_comp_type": func(c *Catalog) {
			l := c.Components["module-cobra"]
			l.Type = cdx.ComponentTypeDevice
			c.Components["module-cobra"] = l
		},
	}

	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := validTR03183Catalog(t)
			mutate(c)
			require.Error(t, ValidateTR03183(c, true))
		})
	}

	t.Run("stub_optional_hash_non_release", func(t *testing.T) {
		t.Parallel()
		c := validTR03183Catalog(t)
		stub := c.Components["binary-microfat"]
		stub.BOMRef = "stub"
		stub.Name = "stub"
		stub.Hashes = nil
		stub.Licenses = nil
		stub.Version = ""
		stub.PackageURL = ""
		c.Components["stub"] = stub
		c.Depends["stub"] = []string{}
		require.NoError(t, ValidateTR03183(c, false))

		bad := cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: "invalid"}
		stub.Hashes = &[]cdx.Hash{bad}
		c.Components["stub"] = stub
		require.ErrorContains(t, ValidateTR03183(c, false), "valid SHA-256 hash")
	})
}

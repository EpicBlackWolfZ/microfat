package sbom

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const (
	// DefaultSupplierName identifies the first-party project maintainer/publisher.
	DefaultSupplierName = "EpicBlackWolfZ"
	// DefaultSupplierURL is the canonical upstream repository URL for microfat.
	DefaultSupplierURL = "https://github.com/EpicBlackWolfZ/microfat"
	// DefaultSecurityContactURL is the canonical security advisory contact URL.
	DefaultSecurityContactURL = "https://github.com/EpicBlackWolfZ/microfat/security/advisories/new"
	// CreatorContactProperty is the CycloneDX metadata property storing creator contact URI.
	CreatorContactProperty = "microfat:creator:contact"
)

// FirstPartySupplier returns the canonical supplier entity for first-party microfat artifacts.
func FirstPartySupplier() *cdx.OrganizationalEntity {
	urls := []string{DefaultSupplierURL}
	return &cdx.OrganizationalEntity{
		Name: DefaultSupplierName,
		URL:  &urls,
	}
}

// MetadataSupplier returns the document-level supplier entity with advisory contact URLs.
func MetadataSupplier() *cdx.OrganizationalEntity {
	urls := []string{DefaultSupplierURL, DefaultSecurityContactURL}
	return &cdx.OrganizationalEntity{
		Name: DefaultSupplierName,
		URL:  &urls,
	}
}

// MetadataAuthors returns the document-level author attribution for generated SBOMs.
func MetadataAuthors() *[]cdx.OrganizationalContact {
	authors := []cdx.OrganizationalContact{{Name: DefaultSupplierName}}
	return &authors
}

// GoModuleSupplier derives an upstream supplier entity from a Go module path.
func GoModuleSupplier(modulePath string) *cdx.OrganizationalEntity {
	if modulePath == "" || strings.HasPrefix(modulePath, ".") || filepath.IsAbs(modulePath) {
		return &cdx.OrganizationalEntity{Name: "local-replace"}
	}
	parts := strings.Split(modulePath, "/")
	supplierName := parts[0]
	const twoSegments = 2
	if (parts[0] == "github.com" || parts[0] == "gitlab.com") && len(parts) >= twoSegments {
		supplierName = parts[0] + "/" + parts[1]
	} else if len(parts) >= twoSegments && strings.Contains(parts[0], ".") {
		supplierName = parts[0] + "/" + parts[1]
	}
	urls := []string{"https://pkg.go.dev/" + modulePath}
	return &cdx.OrganizationalEntity{
		Name: supplierName,
		URL:  &urls,
	}
}

// CargoCrateSupplier derives a crates.io supplier entity from a Cargo crate name.
func CargoCrateSupplier(crateName string) *cdx.OrganizationalEntity {
	if crateName == "" {
		return &cdx.OrganizationalEntity{Name: "crates.io"}
	}
	urls := []string{"https://crates.io/crates/" + url.PathEscape(crateName)}
	return &cdx.OrganizationalEntity{
		Name: "crates.io:" + crateName,
		URL:  &urls,
	}
}

// ValidateTR03183 enforces BSI TR-03183-2 and NTIA Minimum Elements across
// document creator/timestamp metadata, unique identifiers, dependency/containment
// relationships, component supplier/hash/PURL attribution, and license status.
func ValidateTR03183(c *Catalog, requireReleaseCompleteness bool) error {
	if c == nil || c.BOM == nil || c.BOM.Metadata == nil {
		return fmt.Errorf("BSI TR-03183-2 requires SBOM metadata")
	}
	if strings.TrimSpace(c.BOM.SerialNumber) == "" {
		return fmt.Errorf("BSI TR-03183-2 requires a unique document identifier")
	}
	if err := validateTR03183Metadata(c.BOM.Metadata); err != nil {
		return err
	}
	root, ok := c.Components[c.Root]
	if !ok {
		return fmt.Errorf("BSI TR-03183-2 requires a root component")
	}
	if err := validateTR03183Root(c, root, requireReleaseCompleteness); err != nil {
		return err
	}
	for ref, comp := range c.Components {
		if ref == c.Root {
			continue
		}
		if err := validateTR03183Component(c, ref, comp, requireReleaseCompleteness); err != nil {
			return err
		}
	}
	return nil
}

func validateTR03183Metadata(meta *cdx.Metadata) error {
	if _, err := time.Parse(time.RFC3339, meta.Timestamp); err != nil {
		return fmt.Errorf("BSI TR-03183-2 requires RFC 3339 timestamp: %w", err)
	}
	if meta.Supplier == nil || strings.TrimSpace(meta.Supplier.Name) == "" ||
		meta.Supplier.URL == nil || len(*meta.Supplier.URL) == 0 {
		return fmt.Errorf("BSI TR-03183-2 requires document supplier identity and URL")
	}
	if meta.Authors == nil || len(*meta.Authors) == 0 || strings.TrimSpace((*meta.Authors)[0].Name) == "" {
		return fmt.Errorf("BSI TR-03183-2 requires document author identity")
	}
	props, err := Properties(cdx.Component{Properties: meta.Properties})
	if err != nil {
		return err
	}
	if strings.TrimSpace(props[CreatorContactProperty]) == "" {
		return fmt.Errorf("BSI TR-03183-2 requires %s metadata contact URI", CreatorContactProperty)
	}
	if meta.Tools == nil || meta.Tools.Components == nil || len(*meta.Tools.Components) == 0 {
		return fmt.Errorf("BSI TR-03183-2 requires SBOM generator tool identity")
	}
	return nil
}

func validateTR03183Root(c *Catalog, root cdx.Component, requireReleaseCompleteness bool) error {
	if strings.TrimSpace(root.Name) == "" || !hasValidSHA256(root.Hashes) {
		return fmt.Errorf("BSI TR-03183-2 requires root component name and SHA-256 hash")
	}
	if root.Supplier == nil || strings.TrimSpace(root.Supplier.Name) == "" {
		return fmt.Errorf("BSI TR-03183-2 requires root supplier identity")
	}
	if root.ExternalReferences == nil || len(*root.ExternalReferences) == 0 {
		return fmt.Errorf("BSI TR-03183-2 requires root external reference URI")
	}
	if len(c.Contains[c.Root]) == 0 {
		return fmt.Errorf("BSI TR-03183-2 requires non-empty root containment relationships")
	}
	if requireReleaseCompleteness {
		if strings.TrimSpace(root.Version) == "" {
			return fmt.Errorf("BSI TR-03183-2 release SBOM requires root version")
		}
		if root.Licenses == nil || len(*root.Licenses) == 0 {
			return fmt.Errorf("BSI TR-03183-2 release SBOM requires declared root license")
		}
	}
	return nil
}

func validateTR03183Component(c *Catalog, ref string, comp cdx.Component, requireReleaseCompleteness bool) error {
	if strings.TrimSpace(comp.Name) == "" {
		return fmt.Errorf("BSI TR-03183-2 requires non-empty name for %s", ref)
	}
	if comp.Supplier == nil || strings.TrimSpace(comp.Supplier.Name) == "" {
		return fmt.Errorf("BSI TR-03183-2 requires supplier for component %s", ref)
	}
	switch comp.Type {
	case cdx.ComponentTypeApplication:
		return validateTR03183Application(c, ref, comp, requireReleaseCompleteness)
	case cdx.ComponentTypeLibrary:
		return validateTR03183Library(ref, comp)
	default:
		return fmt.Errorf("BSI TR-03183-2 unexpected component type %q for %s", comp.Type, ref)
	}
}

func validateTR03183Application(c *Catalog, ref string, comp cdx.Component, requireReleaseCompleteness bool) error {
	requireHash := requireReleaseCompleteness || ref != "stub"
	if requireHash && !hasValidSHA256(comp.Hashes) {
		return fmt.Errorf("BSI TR-03183-2 requires SHA-256 hash for application %s", ref)
	}
	if !requireHash && comp.Hashes != nil && len(*comp.Hashes) > 0 && !hasValidSHA256(comp.Hashes) {
		return fmt.Errorf("BSI TR-03183-2 requires valid SHA-256 hash for application %s", ref)
	}
	if _, ok := c.Depends[ref]; !ok {
		return fmt.Errorf("BSI TR-03183-2 requires dependency entry for application %s", ref)
	}
	if (requireReleaseCompleteness || comp.Version != "") && !strings.HasPrefix(comp.PackageURL, "pkg:generic/") {
		return fmt.Errorf("BSI TR-03183-2 requires pkg:generic PackageURL for application %s", ref)
	}
	if requireReleaseCompleteness && (comp.Licenses == nil || len(*comp.Licenses) == 0) {
		return fmt.Errorf("BSI TR-03183-2 release SBOM requires declared license for application %s", ref)
	}
	return nil
}

func validateTR03183Library(ref string, comp cdx.Component) error {
	props, err := Properties(comp)
	if err != nil {
		return err
	}
	hasLicenses := comp.Licenses != nil && len(*comp.Licenses) > 0
	if !hasLicenses && strings.TrimSpace(props["microfat:license_status"]) == "" {
		return fmt.Errorf("BSI TR-03183-2 requires license or explicit license_status for library %s", ref)
	}
	if comp.Version != "" && !strings.HasPrefix(comp.Name, ".") && !filepath.IsAbs(comp.Name) {
		if !strings.HasPrefix(comp.PackageURL, "pkg:golang/") && !strings.HasPrefix(comp.PackageURL, "pkg:cargo/") {
			return fmt.Errorf("BSI TR-03183-2 requires pkg:golang or pkg:cargo PackageURL for library %s", ref)
		}
	}
	return nil
}

func hasValidSHA256(hashes *[]cdx.Hash) bool {
	if hashes == nil {
		return false
	}
	for _, h := range *hashes {
		if h.Algorithm == cdx.HashAlgoSHA256 && isLowerSHA256Hex(h.Value) {
			return true
		}
	}
	return false
}

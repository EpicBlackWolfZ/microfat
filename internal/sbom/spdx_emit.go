package sbom

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const (
	spdxSpecVersion      = "3.0.1"
	spdxCreatedBy        = "https://github.com/nodewright/microfat"
	cdxPropExtType       = "extension_CdxPropertiesExtension"
	cdxPropEntry         = "extension_CdxPropertyEntry"
	spdxKeySPDXID        = "spdxId"
	spdxKeyType          = "type"
	spdxKeyCreationInfo  = "creationInfo"
	spdxKeyName          = "name"
	spdxTypeCreationInfo = "CreationInfo"
)

// EmitSPDX serializes a validated CycloneDX 1.7 catalog into a schema-validated
// SPDX 3.0.1 JSON-LD document in pure Go without external converter binaries.
func EmitSPDX(catalog *Catalog) ([]byte, error) {
	if catalog == nil || catalog.BOM == nil || catalog.BOM.Metadata == nil || catalog.BOM.Metadata.Component == nil {
		return nil, fmt.Errorf("missing CycloneDX catalog or metadata")
	}
	if _, ok := catalog.Components[catalog.Root]; !ok {
		return nil, fmt.Errorf("missing root component %q in catalog", catalog.Root)
	}

	baseURI := spdxBaseURI(catalog.BOM)
	creationID := baseURI + "#CreationInfo-main"
	docID := baseURI + "#SPDXRef-DOCUMENT"

	refOrder := sortedMapKeys(catalog.Components)
	spdxIDs := assignSPDXIDs(baseURI, refOrder)

	emitter := &spdxEmitter{
		creationID: creationID,
		docID:      docID,
		spdxIDs:    spdxIDs,
		elements:   make([]string, 0, len(refOrder)),
	}

	rootComp := catalog.Components[catalog.Root]
	docExt := buildDocumentExtension(catalog.BOM.Metadata)

	profiles := []string{"core", "software", "extension"}
	hasLicenses := false

	for _, ref := range refOrder {
		comp := catalog.Components[ref]
		node := buildSPDXComponentNode(comp, spdxIDs[ref], creationID)
		emitter.appendElement(node)
		if comp.Licenses != nil && len(*comp.Licenses) > 0 {
			hasLicenses = true
		}
	}

	emitComponentRelationships(emitter, catalog.Contains, "contains")
	emitComponentRelationships(emitter, catalog.Depends, "dependsOn")

	if hasLicenses {
		if lErr := emitter.emitLicenses(catalog, refOrder); lErr != nil {
			return nil, lErr
		}
		profiles = append(profiles, "simpleLicensing")
	}

	toolIDs := emitter.emitTools(catalog.BOM.Metadata.Tools)

	creationNode := Object{
		"@id":         creationID,
		spdxKeyType:   spdxTypeCreationInfo,
		"specVersion": spdxSpecVersion,
		"created":     catalog.BOM.Metadata.Timestamp,
		"createdBy":   []string{spdxCreatedBy},
	}
	if len(toolIDs) > 0 {
		creationNode["createdUsing"] = toolIDs
	}

	docNode := Object{
		spdxKeySPDXID:        docID,
		spdxKeyType:          "SpdxDocument",
		spdxKeyCreationInfo:  creationID,
		spdxKeyName:          rootComp.Name,
		"profileConformance": profiles,
		"rootElement":        []string{spdxIDs[catalog.Root]},
		"element":            emitter.elements,
		"extension":          []Object{docExt},
	}

	graphNodes := append([]Object{creationNode, docNode}, emitter.nodes...)

	raw := Object{
		"@context": SPDXContext,
		"@graph":   graphNodes,
	}
	data, err := marshalIndentJSONFunc(raw, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling SPDX 3.0.1 document: %w", err)
	}
	if _, err := ReadSPDX(data); err != nil {
		return nil, fmt.Errorf("self-validating generated SPDX 3.0.1 document: %w", err)
	}
	return data, nil
}

type spdxEmitter struct {
	creationID string
	docID      string
	spdxIDs    map[string]string
	nodes      []Object
	elements   []string
	nextSeq    int
}

func (e *spdxEmitter) nextID(kind string) string {
	e.nextSeq++
	return fmt.Sprintf("%s-microfat-%s-%d", e.docID, kind, e.nextSeq)
}

func (e *spdxEmitter) appendElement(node Object) {
	e.nodes = append(e.nodes, node)
	e.elements = append(e.elements, text(node[spdxKeySPDXID]))
}

func (e *spdxEmitter) appendRelationship(kind, fromID string, targetIDs []string) {
	e.appendElement(Object{
		spdxKeyType:         "Relationship",
		spdxKeySPDXID:       e.nextID(kind),
		spdxKeyCreationInfo: e.creationID,
		"from":              fromID,
		"to":                targetIDs,
		"relationshipType":  kind,
	})
}

func (e *spdxEmitter) emitTools(tools *cdx.ToolsChoice) []string {
	var ids []string
	if tools == nil || tools.Components == nil {
		return ids
	}
	for _, tool := range *tools.Components {
		id := e.nextID("tool")
		name := tool.Name
		if tool.Version != "" {
			name += " " + tool.Version
		} else {
			name += " "
		}
		e.appendElement(Object{
			spdxKeyType:         "Tool",
			spdxKeySPDXID:       id,
			spdxKeyCreationInfo: e.creationID,
			spdxKeyName:         name,
		})
		ids = append(ids, id)
	}
	return ids
}

func (e *spdxEmitter) emitLicenses(catalog *Catalog, refOrder []string) error {
	helper := &SPDXGraph{
		Creation: Object{"@id": e.creationID},
		Document: Object{"spdxId": e.docID},
		Raw:      Object{"@graph": []any{}},
	}
	for _, ref := range refOrder {
		comp := catalog.Components[ref]
		if comp.Licenses == nil {
			continue
		}
		for _, choice := range *comp.Licenses {
			licID := e.nextID("license")
			licNode, err := helper.licenseNode(choice)
			if err != nil {
				return err
			}
			licNode[spdxKeySPDXID] = licID
			e.appendElement(licNode)
			e.appendRelationship("hasDeclaredLicense", e.spdxIDs[ref], []string{licID})
		}
	}
	return nil
}

func emitComponentRelationships(emitter *spdxEmitter, edges map[string][]string, kind string) {
	for _, fromRef := range sortedMapKeys(edges) {
		targets := edges[fromRef]
		if len(targets) == 0 {
			continue
		}
		sortedTargets := slices.Clone(targets)
		slices.Sort(sortedTargets)
		targetIDs := make([]string, 0, len(sortedTargets))
		for _, toRef := range sortedTargets {
			targetIDs = append(targetIDs, emitter.spdxIDs[toRef])
		}
		emitter.appendRelationship(kind, emitter.spdxIDs[fromRef], targetIDs)
	}
}

func spdxBaseURI(bom *cdx.BOM) string {
	id := strings.TrimPrefix(strings.TrimSpace(bom.SerialNumber), "urn:uuid:")
	if id == "" {
		sum := sha256.Sum256([]byte(bom.Metadata.Timestamp + ":" + bom.Metadata.Component.Name))
		id = hex.EncodeToString(sum[:16])
	}
	return "urn:microfat:spdx:" + id
}

func assignSPDXIDs(baseURI string, refs []string) map[string]string {
	ids := make(map[string]string, len(refs))
	used := make(map[string]int, len(refs))
	for _, ref := range refs {
		frag := sanitizeSPDXFragment(ref)
		count := used[frag]
		used[frag] = count + 1
		if count > 0 {
			frag = fmt.Sprintf("%s-%d", frag, count)
		}
		ids[ref] = baseURI + "#SPDXRef-" + frag
	}
	return ids
}

func sanitizeSPDXFragment(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "component"
	}
	return b.String()
}

func cdxPropertyEntry(name, value string) Object {
	return Object{
		spdxKeyType:              cdxPropEntry,
		"extension_cdxPropName":  name,
		"extension_cdxPropValue": value,
	}
}

func buildDocumentExtension(meta *cdx.Metadata) Object {
	entries := []Object{}
	if meta.Tools != nil {
		toolsJSON, _ := json.Marshal(meta.Tools)
		entries = append(entries, cdxPropertyEntry("metadataTools", string(toolsJSON)))
	}
	if meta.Supplier != nil {
		supplierJSON, _ := json.Marshal(meta.Supplier)
		entries = append(entries, cdxPropertyEntry("metadataSupplier", string(supplierJSON)))
	}
	if meta.Authors != nil {
		authorsJSON, _ := json.Marshal(meta.Authors)
		entries = append(entries, cdxPropertyEntry("metadataAuthors", string(authorsJSON)))
	}
	if meta.Properties != nil {
		props := slices.Clone(*meta.Properties)
		slices.SortFunc(props, func(a, b cdx.Property) int {
			return cmp.Compare(a.Name, b.Name)
		})
		for _, p := range props {
			entries = append(entries, cdxPropertyEntry("metadataProperties."+p.Name, p.Value))
		}
	}
	return Object{
		spdxKeyType:             cdxPropExtType,
		"extension_cdxProperty": entries,
	}
}

func buildSPDXComponentNode(comp cdx.Component, spdxID, creationID string) Object {
	kind := spdxPackage
	if comp.Type == cdx.ComponentTypeFile {
		kind = spdxFile
	}

	node := Object{
		spdxKeySPDXID:       spdxID,
		spdxKeyType:         kind,
		spdxKeyCreationInfo: creationID,
		spdxKeyName:         comp.Name,
	}
	if kind == spdxPackage && comp.Version != "" {
		node["software_packageVersion"] = comp.Version
	}
	if comp.PackageURL != "" {
		node["software_packageUrl"] = comp.PackageURL
	}
	if comp.Description != "" {
		node["description"] = comp.Description
	}
	if hashes := spdxHashes(comp.Hashes); len(hashes) > 0 {
		node["verifiedUsing"] = hashes
	}
	if extRefs := spdxVCSExternalRefs(comp.ExternalReferences); len(extRefs) > 0 {
		node["externalRef"] = extRefs
	}

	node["extension"] = []Object{{
		spdxKeyType:             cdxPropExtType,
		"extension_cdxProperty": buildComponentExtensionEntries(comp),
	}}
	return node
}

func spdxHashes(hashes *[]cdx.Hash) []Object {
	if hashes == nil || len(*hashes) == 0 {
		return nil
	}
	out := make([]Object, 0, len(*hashes))
	for _, h := range *hashes {
		alg := strings.ToLower(strings.ReplaceAll(string(h.Algorithm), "-", ""))
		out = append(out, Object{
			spdxKeyType: "Hash",
			"algorithm": alg,
			"hashValue": h.Value,
		})
	}
	return out
}

func spdxVCSExternalRefs(refs *[]cdx.ExternalReference) []Object {
	if refs == nil || len(*refs) == 0 {
		return nil
	}
	var out []Object
	for _, r := range *refs {
		if r.URL == "" {
			continue
		}
		var extType string
		switch r.Type {
		case cdx.ERTypeVCS:
			extType = "vcs"
		case cdx.ERTypeWebsite:
			extType = "altWebPage"
		default:
			continue
		}
		out = append(out, Object{
			spdxKeyType:       "ExternalRef",
			"externalRefType": extType,
			"locator":         []string{r.URL},
		})
	}
	return out
}

func buildComponentExtensionEntries(comp cdx.Component) []Object {
	entries := []Object{
		cdxPropertyEntry("bomRef", comp.BOMRef),
	}
	if comp.Properties != nil {
		props := slices.Clone(*comp.Properties)
		slices.SortFunc(props, func(a, b cdx.Property) int {
			return cmp.Compare(a.Name, b.Name)
		})
		for _, p := range props {
			entries = append(entries, cdxPropertyEntry("properties."+p.Name, p.Value))
		}
	}
	if comp.Supplier != nil {
		raw, _ := json.Marshal(comp.Supplier)
		entries = append(entries, cdxPropertyEntry("supplier", string(raw)))
	}
	if comp.Licenses != nil && len(*comp.Licenses) > 0 {
		raw, _ := json.Marshal(comp.Licenses)
		entries = append(entries, cdxPropertyEntry("licenses", string(raw)))
	}
	if comp.ExternalReferences != nil && len(*comp.ExternalReferences) > 0 {
		raw, _ := json.Marshal(comp.ExternalReferences)
		entries = append(entries, cdxPropertyEntry("externalReferences", string(raw)))
	}
	return entries
}

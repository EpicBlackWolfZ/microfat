// Package vex validates and generates OpenVEX v0.2.0 vulnerability exploitability documents.
package vex

import (
	"bytes"
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	// ContextV020 is the canonical OpenVEX v0.2.0 JSON-LD context IRI.
	ContextV020 = "https://openvex.dev/ns/v0.2.0"

	// MaxDocumentBytes bounds OpenVEX inputs accepted by validators and parsers.
	MaxDocumentBytes = 8 * 1024 * 1024

	// DefaultAuthor identifies the project maintainer in generated VEX documents.
	DefaultAuthor = "EpicBlackWolfZ"

	// DefaultRole records the maintainer role in generated VEX metadata.
	DefaultRole = "Project Maintainer & Security Contact"

	// DefaultTooling identifies the generator project URI.
	DefaultTooling = "https://github.com/EpicBlackWolfZ/microfat"

	// DefaultIDPrefix namespaces generated OpenVEX document and statement IRIs.
	DefaultIDPrefix = "https://github.com/EpicBlackWolfZ/microfat/security/vex/"

	openVEXSchemaID = "https://github.com/openvex/spec/openvex_json_schema_0.2.0.json"
)

// Status values standardized by OpenVEX v0.2.0.
const (
	StatusNotAffected        = "not_affected"
	StatusAffected           = "affected"
	StatusFixed              = "fixed"
	StatusUnderInvestigation = "under_investigation"
)

// Justification values standardized by OpenVEX v0.2.0 for not_affected statements.
const (
	JustificationComponentNotPresent                         = "component_not_present"
	JustificationVulnerableCodeNotPresent                    = "vulnerable_code_not_present"
	JustificationVulnerableCodeNotInExecutePath              = "vulnerable_code_not_in_execute_path"
	JustificationVulnerableCodeCannotBeControlledByAdversary = "vulnerable_code_cannot_be_controlled_by_adversary"
	JustificationInlineMitigationsAlreadyExist               = "inline_mitigations_already_exist"
)

//go:embed schema/openvex-v0.2.0.schema.json
var openVEXSchemaBytes []byte

type embeddedLoader map[string][]byte

func (l embeddedLoader) Load(rawURL string) (any, error) {
	payload, ok := l[rawURL]
	if !ok {
		return nil, fmt.Errorf("external schema reference %q disabled in offline validator", rawURL)
	}
	return jsonschema.UnmarshalJSON(bytes.NewReader(payload))
}

var compiledOpenVEXSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	compiler.UseLoader(jsonschema.SchemeURLLoader{
		"https": embeddedLoader{
			openVEXSchemaID: openVEXSchemaBytes,
		},
	})
	return compiler.Compile(openVEXSchemaID)
})

// ValidateJSON verifies raw OpenVEX JSON against the embedded OpenVEX v0.2.0 JSON Schema.
func ValidateJSON(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("empty OpenVEX document")
	}
	if len(data) > MaxDocumentBytes {
		return fmt.Errorf("OpenVEX document exceeds %d byte limit", MaxDocumentBytes)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("invalid OpenVEX JSON: %w", err)
	}
	schema, err := compiledOpenVEXSchema()
	if err != nil {
		return fmt.Errorf("compile OpenVEX v0.2.0 schema: %w", err)
	}
	if err := schema.Validate(doc); err != nil {
		return fmt.Errorf("OpenVEX v0.2.0 schema validation: %w", err)
	}
	return nil
}

// ValidateAllowedStatus reports whether status is a recognized OpenVEX v0.2.0 value.
func ValidateAllowedStatus(status string) bool {
	return slices.Contains([]string{
		StatusNotAffected,
		StatusAffected,
		StatusFixed,
		StatusUnderInvestigation,
	}, strings.TrimSpace(status))
}

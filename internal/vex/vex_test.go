package vex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validSampleDoc() *Document {
	return &Document{
		Context:   ContextV020,
		ID:        DefaultIDPrefix + "sample",
		Author:    DefaultAuthor,
		Role:      DefaultRole,
		Timestamp: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		Version:   1,
		Tooling:   DefaultTooling,
		Statements: []Statement{
			{
				ID: DefaultIDPrefix + "sample#GO-2026-0001",
				Vulnerability: Vulnerability{
					ID:          "https://pkg.go.dev/vuln/GO-2026-0001",
					Name:        "GO-2026-0001",
					Description: "Sample advisory",
					Aliases:     []string{"CVE-2026-0001"},
				},
				Status:          StatusNotAffected,
				Justification:   JustificationVulnerableCodeNotPresent,
				ImpactStatement: "Vulnerable dependency is not present in shipped builds.",
			},
		},
	}
}

func TestCheckedInBaselineValidatesAgainstOfficialSchema(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("..", "..", ".config", "vex-baseline.json"))
	require.NoError(t, err)
	require.NoError(t, ValidateJSON(data))

	doc, err := ReadDocument(data)
	require.NoError(t, err)
	assert.Equal(t, ContextV020, doc.Context)
	assert.NotEmpty(t, doc.Statements)
	assert.Equal(t, "GO-2026-6865", doc.Statements[0].Vulnerability.Name)
}

func TestValidateJSONAndSemanticRejections(t *testing.T) {
	t.Parallel()

	require.ErrorContains(t, ValidateJSON(nil), "empty OpenVEX")
	oversized := make([]byte, MaxDocumentBytes+1)
	require.ErrorContains(t, ValidateJSON(oversized), "byte limit")
	require.ErrorContains(t, ValidateJSON([]byte("{not json")), "invalid OpenVEX JSON")

	_, err := (embeddedLoader{}).Load("https://evil.example/schema.json")
	require.ErrorContains(t, err, "external schema reference")

	assert.True(t, ValidateAllowedStatus(StatusNotAffected))
	assert.True(t, ValidateAllowedStatus(StatusAffected))
	assert.True(t, ValidateAllowedStatus(StatusFixed))
	assert.True(t, ValidateAllowedStatus(StatusUnderInvestigation))
	assert.False(t, ValidateAllowedStatus("unknown"))

	_, err = MarshalDocument(nil)
	require.ErrorContains(t, err, "nil OpenVEX document")

	badDocs := map[string]func(*Document){
		"wrong_context":         func(d *Document) { d.Context = "https://example.invalid/vex" },
		"empty_id":              func(d *Document) { d.ID = " " },
		"empty_author":          func(d *Document) { d.Author = " " },
		"zero_version":          func(d *Document) { d.Version = 0 },
		"bad_timestamp":         func(d *Document) { d.Timestamp = "not-a-timestamp" },
		"empty_statements":      func(d *Document) { d.Statements = nil },
		"empty_vuln_name":       func(d *Document) { d.Statements[0].Vulnerability.Name = " " },
		"unknown_status":        func(d *Document) { d.Statements[0].Status = "wontfix" },
		"not_affected_no_proof": func(d *Document) { d.Statements[0].Justification = ""; d.Statements[0].ImpactStatement = "" },
		"affected_no_action":    func(d *Document) { d.Statements[0].Status = StatusAffected; d.Statements[0].ActionStatement = "" },
	}
	for name, mutate := range badDocs {
		t.Run("semantic/"+name, func(t *testing.T) {
			t.Parallel()
			doc := validSampleDoc()
			mutate(doc)
			_, marshalErr := MarshalDocument(doc)
			require.Error(t, marshalErr)
		})
	}

	schemaInvalid := []string{
		`{"@context":"https://openvex.dev/ns/v0.2.0"}`,
		`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"a","timestamp":"2026-12-03T00:00:00Z","version":1,"statements":[]}`,
		`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"a","timestamp":"2026-12-03T00:00:00Z","version":1,"extra":true,` +
			`"statements":[{"vulnerability":{"name":"CVE-1"},"status":"fixed"}]}`,
		`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"a","timestamp":"2026-12-03T00:00:00Z","version":1,` +
			`"statements":[{"vulnerability":{"name":"CVE-1"},"status":"not_affected"}]}`,
		`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"a","timestamp":"2026-12-03T00:00:00Z","version":1,` +
			`"statements":[{"vulnerability":{"name":"CVE-1"},"status":"affected"}]}`,
	}
	for _, raw := range schemaInvalid {
		_, readErr := ReadDocument([]byte(raw))
		require.Error(t, readErr)
	}
}

func TestParseGovulncheckLog(t *testing.T) {
	t.Parallel()

	clean, err := ParseGovulncheckLog("root", []byte("No vulnerabilities found.\n"))
	require.NoError(t, err)
	assert.Empty(t, clean)

	_, err = ParseGovulncheckLog("oversized", make([]byte, MaxDocumentBytes+1))
	require.ErrorContains(t, err, "byte limit")

	sample := strings.Join([]string{
		"=== Symbol Results ===",
		"",
		"Vulnerability #1: GO-2026-6865",
		"    Panic on two-block frames in github.com/klauspost/compress",
		"    Aliases: CVE-2026-116591, GHSA-fpmh-frq8-7rj8",
		"  More info: https://pkg.go.dev/vuln/GO-2026-6865",
		"  Module: github.com/klauspost/compress",
		"    Found in: github.com/klauspost/compress@v1.20.0",
		"    Fixed in: github.com/klauspost/compress@v1.20.2",
		"",
		"Vulnerability #2: GO-2026-9999",
		"    Out-of-bounds read in archive/tar header parsing",
		"  More info: https://pkg.go.dev/vuln/GO-2026-9999",
		"    Found in: archive/tar@go1.27.4",
		"Your code is affected by 1 vulnerability.",
	}, "\n")

	findings, err := ParseGovulncheckLog("root", []byte(sample))
	require.NoError(t, err)
	require.Len(t, findings, 2)

	assert.Equal(t, "GO-2026-6865", findings[0].ID)
	assert.Equal(t, SourceGovulncheck, findings[0].Source)
	assert.Equal(t, "github.com/klauspost/compress", findings[0].Package)
	assert.Equal(t, "v1.20.0", findings[0].Version)
	assert.Equal(t, "pkg:golang/github.com/klauspost/compress@v1.20.0", findings[0].PackageURL)
	assert.Equal(t, "Fixed in github.com/klauspost/compress@v1.20.2", findings[0].Solution)
	assert.Equal(t, []string{"CVE-2026-116591", "GHSA-fpmh-frq8-7rj8"}, findings[0].Aliases)

	assert.Equal(t, "GO-2026-9999", findings[1].ID)
	assert.Equal(t, "archive/tar", findings[1].Package)
	assert.Equal(t, "pkg:golang/stdlib/archive/tar@go1.27.4", findings[1].PackageURL)
	assert.Empty(t, findings[1].Solution)

	stdlibOnly, err := ParseGovulncheckLog("stdlib", []byte(strings.Join([]string{
		"Vulnerability #1: GO-2026-7777",
		"    Panic",
		"  Found in: fmt",
		"",
		"Vulnerability #2: GO-2026-7778",
		"    HTTP request smuggling",
		"  Found in: net/http@go1.27.4",
		"",
		"Vulnerability #3: GO-2026-7779",
		"    Stdlib vulnerability",
		"  Found in: stdlib@go1.27.4",
	}, "\n")))
	require.NoError(t, err)
	require.Len(t, stdlibOnly, 3)
	assert.Equal(t, "pkg:golang/stdlib/fmt", stdlibOnly[0].PackageURL)
	assert.Equal(t, "pkg:golang/stdlib/net/http@go1.27.4", stdlibOnly[1].PackageURL)
	assert.Equal(t, "pkg:golang/stdlib@go1.27.4", stdlibOnly[2].PackageURL)
}

func TestParseCargoAuditLog(t *testing.T) {
	t.Parallel()

	clean, err := ParseCargoAuditLog("rust-source", []byte("    Fetching advisory database\n0 vulnerabilities found\n"))
	require.NoError(t, err)
	assert.Empty(t, clean)

	_, err = ParseCargoAuditLog("oversized", make([]byte, MaxDocumentBytes+1))
	require.ErrorContains(t, err, "byte limit")

	sample := strings.Join([]string{
		"Crate:     smallcrate",
		"Version:   0.1.2",
		"Title:     Buffer underflow in decoder",
		"Date:      2026-10-12",
		"ID:        RUSTSEC-2026-0042",
		"URL:       https://rustsec.org/advisories/RUSTSEC-2026-0042",
		"Solution:  Upgrade to >=0.1.3",
		"Aliases:   CVE-2026-42424, GHSA-1234-5678-9abc",
		"",
		"Crate:     othercrate",
		"Version:   1.0.0",
		"Title:     Unsound API edge case",
		"ID:        RUSTSEC-2026-0099",
		"ID:        RUSTSEC-2026-0100",
	}, "\n")

	findings, err := ParseCargoAuditLog("rust-source", []byte(sample))
	require.NoError(t, err)
	require.Len(t, findings, 3)

	assert.Equal(t, "RUSTSEC-2026-0042", findings[0].ID)
	assert.Equal(t, "pkg:cargo/smallcrate@0.1.2", findings[0].PackageURL)
	assert.Equal(t, "Upgrade to >=0.1.3", findings[0].Solution)
	assert.Equal(t, []string{"CVE-2026-42424", "GHSA-1234-5678-9abc"}, findings[0].Aliases)
	assert.Equal(t, "RUSTSEC-2026-0099", findings[1].ID)
	assert.Equal(t, "RUSTSEC-2026-0100", findings[2].ID)
}

func TestGenerateAndDeterministicMarshal(t *testing.T) {
	t.Parallel()

	baselineData, err := os.ReadFile(filepath.Join("..", "..", ".config", "vex-baseline.json"))
	require.NoError(t, err)
	ts := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	opts := GenerateOptions{
		Timestamp:      ts,
		ReleaseVersion: "v0.5.0",
		BaselineData:   baselineData,
		Products: []ProductSpec{
			{
				ID:         "https://github.com/nodewright/microfat/releases/download/v0.5.0/microfat_0.5.0_linux_amd64.tar.gz",
				PackageURL: "pkg:generic/microfat@0.5.0?arch=amd64",
				SHA256:     strings.Repeat("a", 64),
			},
			{
				// Duplicate product should be compacted deterministically.
				ID:         "https://github.com/nodewright/microfat/releases/download/v0.5.0/microfat_0.5.0_linux_amd64.tar.gz",
				PackageURL: "pkg:generic/microfat@0.5.0?arch=amd64",
				SHA256:     strings.Repeat("a", 64),
			},
		},
		Findings: []Finding{
			// Covered by baseline via alias + matching PURL -> skipped rather than duplicating or flipping status.
			{
				ID:         "CVE-2026-116591",
				Source:     SourceGovulncheck,
				ScanTarget: "fixture",
				PackageURL: "pkg:golang/github.com/klauspost/compress@v1.20.0",
			},
			// Covered by baseline via Finding.Aliases matching Statement.Vulnerability.Name.
			{
				ID:         "GHSA-fpmh-frq8-7rj8",
				Source:     SourceGovulncheck,
				ScanTarget: "fixture-alias",
				PackageURL: "pkg:golang/github.com/klauspost/compress@v1.20.0",
				Aliases:    []string{"GO-2026-6865"},
			},
			// Covered by baseline only when PURL matches; different version triggers fresh finding.
			{
				ID:          "RUSTSEC-2026-0042",
				Source:      SourceCargoAudit,
				ScanTarget:  "rust-source",
				Package:     "smallcrate",
				Version:     "0.1.2",
				PackageURL:  "pkg:cargo/smallcrate@0.1.2",
				Description: "Buffer underflow",
				Reference:   "https://rustsec.org/advisories/RUSTSEC-2026-0042",
				Solution:    "Upgrade to >=0.1.3",
			},
			// Duplicate finding across targets merges cleanly, without solution -> under_investigation.
			{
				ID:         "GO-2026-8888",
				Source:     SourceGovulncheck,
				ScanTarget: "root",
			},
			{
				ID:          "GO-2026-8888",
				Source:      SourceGovulncheck,
				ScanTarget:  "amd64-microfat",
				Package:     "example.com/pkg",
				Version:     "v1.0.0",
				PackageURL:  "pkg:golang/example.com/pkg@v1.0.0",
				Description: "Merged finding",
				Reference:   "https://pkg.go.dev/vuln/GO-2026-8888",
				Aliases:     []string{"CVE-2026-8888"},
			},
			{ID: ""}, // Ignored empty ID
		},
	}

	doc1, err := Generate(opts)
	require.NoError(t, err)
	raw1, err := MarshalDocument(doc1)
	require.NoError(t, err)

	doc2, err := Generate(opts)
	require.NoError(t, err)
	raw2, err := MarshalDocument(doc2)
	require.NoError(t, err)
	assert.Equal(t, raw1, raw2)

	parsed, err := ReadDocument(raw1)
	require.NoError(t, err)
	require.Len(t, parsed.Statements, 3)

	// Statements sorted by Vulnerability.Name: GO-2026-6865, GO-2026-8888, RUSTSEC-2026-0042
	assert.Equal(t, "GO-2026-6865", parsed.Statements[0].Vulnerability.Name)
	assert.Equal(t, StatusNotAffected, parsed.Statements[0].Status)
	assert.Equal(t, "GO-2026-8888", parsed.Statements[1].Vulnerability.Name)
	assert.Equal(t, StatusUnderInvestigation, parsed.Statements[1].Status)
	assert.Contains(t, parsed.Statements[1].StatusNotes, "root, amd64-microfat")
	assert.Equal(t, "RUSTSEC-2026-0042", parsed.Statements[2].Vulnerability.Name)
	assert.Equal(t, StatusAffected, parsed.Statements[2].Status)
	assert.Contains(t, parsed.Statements[2].ActionStatement, "Upgrade to >=0.1.3")

	// Non-release scan with empty baseline and standalone finding works with package PURL fallback
	// and handles Solution without Package name + baseline without subcomponents.
	noProducts, err := Generate(GenerateOptions{
		BaselineData: func() []byte {
			d := validSampleDoc()
			d.Statements = []Statement{
				{
					ID: DefaultIDPrefix + "sample#GO-2026-0002",
					Vulnerability: Vulnerability{
						Name:    "GO-2026-0002",
						Aliases: []string{"CVE-2026-0002"},
					},
					Products: []Component{{
						ID: "https://example.org/prod",
						Subcomponents: []Subcomponent{{
							ID:          "https://example.org/sub",
							Identifiers: &Identifiers{PURL: "pkg:generic/other@1"},
							Hashes:      map[string]string{"sha-256": strings.Repeat("e", 64)},
						}},
					}},
					Status: StatusUnderInvestigation,
				},
				{
					ID: DefaultIDPrefix + "sample#GO-2026-0003",
					Vulnerability: Vulnerability{
						Name:    "GO-2026-0003",
						Aliases: []string{"CVE-2026-0003"},
					},
					Products: []Component{{
						Identifiers: &Identifiers{PURL: "pkg:generic/app@1"},
					}},
					Status:          StatusNotAffected,
					Justification:   JustificationComponentNotPresent,
					ImpactStatement: "Absent.",
				},
			}
			raw, marshalErr := MarshalDocument(d)
			require.NoError(t, marshalErr)
			return raw
		}(),
		Findings: []Finding{
			{
				ID:         "RUSTSEC-2026-0001",
				Source:     SourceCargoAudit,
				PackageURL: "pkg:cargo/foo@0.1.0",
				Solution:   "Upgrade to 0.2.0",
			},
			{
				// Covered by GO-2026-0003 baseline (matches alias -> alias, no subcomponents, empty finding PURL).
				ID:      "GHSA-0000-0000-0003",
				Source:  SourceGovulncheck,
				Aliases: []string{"CVE-2026-0003"},
			},
			{
				// Covered by GO-2026-0003 baseline when finding PURL matches product's own PURL.
				ID:         "GO-2026-0003",
				Source:     SourceGovulncheck,
				PackageURL: "pkg:generic/app@1",
			},
			{
				// NOT covered by GO-2026-0003 baseline when finding carries a different non-empty subcomponent PURL.
				ID:         "GHSA-0000-0000-0004",
				Source:     SourceGovulncheck,
				Package:    "net/http",
				Version:    "go1.27.4",
				PackageURL: "pkg:golang/stdlib/net/http@go1.27.4",
				Aliases:    []string{"CVE-2026-0003"},
			},
			{
				// Not covered by GO-2026-0002 because baseline status is under_investigation.
				ID:         "GO-2026-0002",
				Source:     SourceGovulncheck,
				PackageURL: "pkg:generic/other@1",
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, DefaultIDPrefix+"advisory-scan", noProducts.ID)
	assert.GreaterOrEqual(t, len(noProducts.Statements), 5)
	var sawIsolatedSubcomponent bool
	for _, stmt := range noProducts.Statements {
		if stmt.Vulnerability.Name == "GHSA-0000-0000-0004" {
			sawIsolatedSubcomponent = true
			assert.Equal(t, StatusUnderInvestigation, stmt.Status)
		}
	}
	assert.True(t, sawIsolatedSubcomponent, "empty subcomponents in baseline must not wildcard-suppress distinct non-empty PURL")

	_, err = Generate(GenerateOptions{})
	require.ErrorContains(t, err, "zero statements")

	_, err = Generate(GenerateOptions{BaselineData: []byte("{bad")})
	require.ErrorContains(t, err, "invalid VEX baseline")
}

func TestStatementMatchesSubcomponent(t *testing.T) {
	t.Parallel()

	withSubs := Statement{
		Products: []Component{{
			Identifiers: &Identifiers{PURL: "pkg:generic/app@1"},
			Subcomponents: []Subcomponent{{
				Identifiers: &Identifiers{PURL: "pkg:golang/github.com/klauspost/compress@v1.20.0"},
			}},
		}},
	}
	assert.True(t, statementMatchesSubcomponent(withSubs, "pkg:golang/github.com/klauspost/compress@v1.20.0"))
	assert.False(t, statementMatchesSubcomponent(withSubs, "pkg:golang/github.com/klauspost/compress@v1.19.0"))
	assert.False(t, statementMatchesSubcomponent(withSubs, "pkg:generic/app@1"))
	assert.False(t, statementMatchesSubcomponent(withSubs, ""))

	withoutSubs := Statement{
		Products: []Component{{
			Identifiers: &Identifiers{PURL: "pkg:generic/app@1"},
		}},
	}
	assert.True(t, statementMatchesSubcomponent(withoutSubs, ""))
	assert.True(t, statementMatchesSubcomponent(withoutSubs, "pkg:generic/app@1"))
	assert.False(t, statementMatchesSubcomponent(withoutSubs, "pkg:golang/stdlib/net/http@go1.27.4"))
}

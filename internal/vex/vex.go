package vex

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Document models an OpenVEX v0.2.0 vulnerability exploitability document.
type Document struct {
	Context     string      `json:"@context"`
	ID          string      `json:"@id"`
	Author      string      `json:"author"`
	Role        string      `json:"role,omitempty"`
	Timestamp   string      `json:"timestamp"`
	LastUpdated string      `json:"last_updated,omitempty"`
	Version     int         `json:"version"`
	Tooling     string      `json:"tooling,omitempty"`
	Statements  []Statement `json:"statements"`
}

// Statement models a single OpenVEX v0.2.0 vulnerability assertion.
type Statement struct {
	ID                       string        `json:"@id,omitempty"`
	Version                  int           `json:"version,omitempty"`
	Vulnerability            Vulnerability `json:"vulnerability"`
	Timestamp                string        `json:"timestamp,omitempty"`
	LastUpdated              string        `json:"last_updated,omitempty"`
	Products                 []Component   `json:"products,omitempty"`
	Status                   string        `json:"status"`
	Supplier                 string        `json:"supplier,omitempty"`
	StatusNotes              string        `json:"status_notes,omitempty"`
	Justification            string        `json:"justification,omitempty"`
	ImpactStatement          string        `json:"impact_statement,omitempty"`
	ActionStatement          string        `json:"action_statement,omitempty"`
	ActionStatementTimestamp string        `json:"action_statement_timestamp,omitempty"`
}

// Vulnerability identifies a tracked advisory in OpenVEX v0.2.0 format.
type Vulnerability struct {
	ID          string   `json:"@id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

// Component identifies a software product or release artifact in OpenVEX v0.2.0 format.
type Component struct {
	ID            string            `json:"@id,omitempty"`
	Identifiers   *Identifiers      `json:"identifiers,omitempty"`
	Hashes        map[string]string `json:"hashes,omitempty"`
	Subcomponents []Subcomponent    `json:"subcomponents,omitempty"`
}

// Subcomponent identifies a transitive dependency inside a product component.
type Subcomponent struct {
	ID          string            `json:"@id,omitempty"`
	Identifiers *Identifiers      `json:"identifiers,omitempty"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

// Identifiers carries standard package or platform identifiers for an OpenVEX component.
type Identifiers struct {
	PURL  string `json:"purl,omitempty"`
	CPE22 string `json:"cpe22,omitempty"`
	CPE23 string `json:"cpe23,omitempty"`
}

// ProductSpec describes a released archive or binary product to associate with VEX statements.
type ProductSpec struct {
	ID         string
	PackageURL string
	SHA256     string
}

// GenerateOptions controls deterministic generation of an OpenVEX v0.2.0 document.
type GenerateOptions struct {
	ID             string
	Author         string
	Role           string
	Tooling        string
	Version        int
	Timestamp      time.Time
	ReleaseVersion string
	BaselineData   []byte
	Products       []ProductSpec
	Findings       []Finding
}

// ReadDocument validates raw JSON against the OpenVEX v0.2.0 schema and returns the parsed Document.
func ReadDocument(data []byte) (*Document, error) {
	if err := ValidateJSON(data); err != nil {
		return nil, err
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode OpenVEX document: %w", err)
	}
	if err := validateSemantic(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// MarshalDocument deterministically serializes doc and validates it against OpenVEX v0.2.0.
func MarshalDocument(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("cannot marshal nil OpenVEX document")
	}
	if err := validateSemantic(doc); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal OpenVEX document: %w", err)
	}
	raw = append(raw, '\n')
	if err := ValidateJSON(raw); err != nil {
		return nil, fmt.Errorf("self-validating generated OpenVEX document: %w", err)
	}
	return raw, nil
}

// Generate combines checked-in baseline triage statements with live scanner findings into a valid OpenVEX v0.2.0 document.
func Generate(opts GenerateOptions) (*Document, error) {
	created := opts.Timestamp.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}
	ts := created.Format(time.RFC3339)

	author := strings.TrimSpace(opts.Author)
	if author == "" {
		author = DefaultAuthor
	}
	role := strings.TrimSpace(opts.Role)
	if role == "" {
		role = DefaultRole
	}
	tooling := strings.TrimSpace(opts.Tooling)
	if tooling == "" {
		tooling = DefaultTooling
	}
	docVersion := opts.Version
	if docVersion < 1 {
		docVersion = 1
	}

	releaseLabel := strings.TrimPrefix(strings.TrimSpace(opts.ReleaseVersion), "v")
	docID := strings.TrimSpace(opts.ID)
	if docID == "" {
		if releaseLabel != "" {
			docID = DefaultIDPrefix + "v" + releaseLabel
		} else {
			docID = DefaultIDPrefix + "advisory-scan"
		}
	}

	var baseStatements []Statement
	if len(opts.BaselineData) > 0 {
		baseDoc, err := ReadDocument(opts.BaselineData)
		if err != nil {
			return nil, fmt.Errorf("invalid VEX baseline document: %w", err)
		}
		baseStatements = baseDoc.Statements
	}

	extraProducts := make([]Component, 0, len(opts.Products))
	for _, spec := range opts.Products {
		comp := productComponent(spec)
		if comp.ID != "" || comp.Identifiers != nil {
			extraProducts = append(extraProducts, comp)
		}
	}

	statements := make([]Statement, 0, len(baseStatements)+len(opts.Findings))
	for _, stmt := range baseStatements {
		copied := cloneStatement(stmt)
		copied.Products = mergeComponents(copied.Products, extraProducts)
		statements = append(statements, copied)
	}

	for _, finding := range mergeFindings(opts.Findings) {
		if baselineCoversFinding(baseStatements, finding) {
			continue
		}
		statements = append(statements, statementFromFinding(docID, ts, finding, extraProducts))
	}

	if len(statements) == 0 {
		return nil, fmt.Errorf("cannot build OpenVEX v0.2.0 document with zero statements (provide a baseline or findings)")
	}

	slices.SortFunc(statements, func(a, b Statement) int {
		if n := cmp.Compare(a.Vulnerability.Name, b.Vulnerability.Name); n != 0 {
			return n
		}
		return cmp.Compare(a.ID, b.ID)
	})

	doc := &Document{
		Context:    ContextV020,
		ID:         docID,
		Author:     author,
		Role:       role,
		Timestamp:  ts,
		Version:    docVersion,
		Tooling:    tooling,
		Statements: statements,
	}
	if err := validateSemantic(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func validateSemantic(doc *Document) error {
	if doc.Context != ContextV020 {
		return fmt.Errorf("OpenVEX @context must be %q, got %q", ContextV020, doc.Context)
	}
	if strings.TrimSpace(doc.ID) == "" {
		return fmt.Errorf("OpenVEX document requires non-empty @id")
	}
	if strings.TrimSpace(doc.Author) == "" {
		return fmt.Errorf("OpenVEX document requires non-empty author")
	}
	if doc.Version < 1 {
		return fmt.Errorf("OpenVEX document requires version >= 1")
	}
	if _, err := time.Parse(time.RFC3339, doc.Timestamp); err != nil {
		return fmt.Errorf("invalid OpenVEX timestamp %q: %w", doc.Timestamp, err)
	}
	if len(doc.Statements) == 0 {
		return fmt.Errorf("OpenVEX document requires at least one statement")
	}
	for i, stmt := range doc.Statements {
		if strings.TrimSpace(stmt.Vulnerability.Name) == "" {
			return fmt.Errorf("statement[%d] requires vulnerability name", i)
		}
		if !ValidateAllowedStatus(stmt.Status) {
			return fmt.Errorf("statement[%d] has unsupported status %q", i, stmt.Status)
		}
		if stmt.Status == StatusNotAffected && strings.TrimSpace(stmt.Justification) == "" && strings.TrimSpace(stmt.ImpactStatement) == "" {
			return fmt.Errorf("statement[%d] with status not_affected requires justification or impact_statement", i)
		}
		if stmt.Status == StatusAffected && strings.TrimSpace(stmt.ActionStatement) == "" {
			return fmt.Errorf("statement[%d] with status affected requires action_statement", i)
		}
	}
	return nil
}

func productComponent(spec ProductSpec) Component {
	comp := Component{ID: strings.TrimSpace(spec.ID)}
	if purl := strings.TrimSpace(spec.PackageURL); purl != "" {
		comp.Identifiers = &Identifiers{PURL: purl}
	}
	if digest := strings.ToLower(strings.TrimSpace(spec.SHA256)); digest != "" {
		comp.Hashes = map[string]string{"sha-256": digest}
	}
	return comp
}

func cloneStatement(stmt Statement) Statement {
	out := stmt
	if stmt.Vulnerability.Aliases != nil {
		out.Vulnerability.Aliases = slices.Clone(stmt.Vulnerability.Aliases)
	}
	if stmt.Products != nil {
		out.Products = make([]Component, len(stmt.Products))
		for i, p := range stmt.Products {
			out.Products[i] = cloneComponent(p)
		}
	}
	return out
}

func cloneComponent(c Component) Component {
	out := c
	if c.Identifiers != nil {
		id := *c.Identifiers
		out.Identifiers = &id
	}
	if c.Hashes != nil {
		out.Hashes = maps.Clone(c.Hashes)
	}
	if c.Subcomponents != nil {
		out.Subcomponents = make([]Subcomponent, len(c.Subcomponents))
		for i, s := range c.Subcomponents {
			sc := s
			if s.Identifiers != nil {
				id := *s.Identifiers
				sc.Identifiers = &id
			}
			if s.Hashes != nil {
				sc.Hashes = maps.Clone(s.Hashes)
			}
			out.Subcomponents[i] = sc
		}
	}
	return out
}

func mergeComponents(existing, extra []Component) []Component {
	if len(existing) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(existing)+len(extra))
	merged := make([]Component, 0, len(existing)+len(extra))
	add := func(c Component) {
		key := componentKey(c)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		merged = append(merged, cloneComponent(c))
	}
	for _, c := range existing {
		add(c)
	}
	for _, c := range extra {
		add(c)
	}
	return merged
}

func componentKey(c Component) string {
	var purl string
	if c.Identifiers != nil {
		purl = c.Identifiers.PURL
	}
	return c.ID + "|" + purl + "|" + c.Hashes["sha-256"]
}

func mergeFindings(findings []Finding) []Finding {
	byID := make(map[string]Finding, len(findings))
	for _, f := range findings {
		id := strings.TrimSpace(f.ID)
		if id == "" {
			continue
		}
		prev, ok := byID[id]
		if !ok {
			prev = f
			prev.Aliases = uniqueSortedStrings(f.Aliases)
			byID[id] = prev
			continue
		}
		if prev.Description == "" {
			prev.Description = f.Description
		}
		if prev.Reference == "" {
			prev.Reference = f.Reference
		}
		if prev.Solution == "" {
			prev.Solution = f.Solution
		}
		if prev.Package == "" {
			prev.Package = f.Package
			prev.Version = f.Version
			prev.PackageURL = f.PackageURL
		}
		if prev.ScanTarget != "" && f.ScanTarget != "" && !strings.Contains(prev.ScanTarget, f.ScanTarget) {
			prev.ScanTarget += ", " + f.ScanTarget
		}
		prev.Aliases = uniqueSortedStrings(append(prev.Aliases, f.Aliases...))
		byID[id] = prev
	}
	out := make([]Finding, 0, len(byID))
	for _, f := range byID {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int {
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

func baselineCoversFinding(baseline []Statement, f Finding) bool {
	for _, stmt := range baseline {
		if stmt.Status != StatusNotAffected && stmt.Status != StatusFixed {
			continue
		}
		if !statementMatchesID(stmt, f) {
			continue
		}
		if statementMatchesSubcomponent(stmt, f.PackageURL) {
			return true
		}
	}
	return false
}

func statementMatchesID(stmt Statement, f Finding) bool {
	if strings.EqualFold(stmt.Vulnerability.Name, f.ID) {
		return true
	}
	for _, alias := range stmt.Vulnerability.Aliases {
		if strings.EqualFold(alias, f.ID) || slices.ContainsFunc(f.Aliases, func(a string) bool {
			return strings.EqualFold(a, alias)
		}) {
			return true
		}
	}
	return slices.ContainsFunc(f.Aliases, func(a string) bool {
		return strings.EqualFold(a, stmt.Vulnerability.Name)
	})
}

func statementMatchesSubcomponent(stmt Statement, purl string) bool {
	hasSubcomponents := false
	productMatch := purl == ""
	for _, prod := range stmt.Products {
		if len(prod.Subcomponents) > 0 {
			hasSubcomponents = true
		}
		if prod.Identifiers != nil && prod.Identifiers.PURL == purl {
			productMatch = true
		}
		for _, sub := range prod.Subcomponents {
			if sub.Identifiers != nil && sub.Identifiers.PURL == purl {
				return true
			}
		}
	}
	if hasSubcomponents {
		return false
	}
	return productMatch
}

func statementFromFinding(docID, ts string, f Finding, extraProducts []Component) Statement {
	products := mergeComponents(nil, extraProducts)
	if len(products) == 0 && f.PackageURL != "" {
		products = []Component{{Identifiers: &Identifiers{PURL: f.PackageURL}}}
	} else if len(products) > 0 && f.PackageURL != "" {
		sub := Subcomponent{Identifiers: &Identifiers{PURL: f.PackageURL}}
		for i := range products {
			products[i].Subcomponents = append(products[i].Subcomponents, sub)
		}
	}

	notes := fmt.Sprintf("Detected by %s", f.Source)
	if f.ScanTarget != "" {
		notes += " during scan of " + f.ScanTarget
	}

	stmt := Statement{
		ID: docID + "#" + f.ID,
		Vulnerability: Vulnerability{
			ID:          f.Reference,
			Name:        f.ID,
			Description: f.Description,
			Aliases:     uniqueSortedStrings(f.Aliases),
		},
		Timestamp:   ts,
		Products:    products,
		Supplier:    DefaultAuthor,
		StatusNotes: notes,
	}
	if strings.TrimSpace(f.Solution) != "" {
		stmt.Status = StatusAffected
		if f.Package != "" {
			stmt.ActionStatement = fmt.Sprintf("Remediate %s: %s", f.Package, f.Solution)
		} else {
			stmt.ActionStatement = f.Solution
		}
		stmt.ActionStatementTimestamp = ts
	} else {
		stmt.Status = StatusUnderInvestigation
	}
	return stmt
}

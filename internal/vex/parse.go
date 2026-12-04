package vex

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// FindingSource identifies the advisory scanner that reported a finding.
const (
	SourceGovulncheck = "govulncheck"
	SourceCargoAudit  = "cargo-audit"
)

// Finding represents a normalized advisory parsed from scanner text logs.
type Finding struct {
	ID          string
	Source      string
	ScanTarget  string
	Package     string
	Version     string
	PackageURL  string
	Description string
	Reference   string
	Solution    string
	Aliases     []string
}

var (
	goVulnHeaderPattern = regexp.MustCompile(`^Vulnerability #\d+:\s+(GO-\d{4}-\d+)\s*$`)
	goAdvisoryIDPattern = regexp.MustCompile(`\b(GO-\d{4}-\d+|CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b`)
	rustSecIDPattern    = regexp.MustCompile(`\b(RUSTSEC-\d{4}-\d+|CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b`)
)

// ParseGovulncheckLog extracts vulnerability findings from govulncheck -format=text output.
func ParseGovulncheckLog(target string, data []byte) ([]Finding, error) {
	if len(data) > MaxDocumentBytes {
		return nil, fmt.Errorf("govulncheck log %q exceeds %d byte limit", target, MaxDocumentBytes)
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	findings := make([]Finding, 0)
	var current *Finding
	flush := func() {
		if current != nil {
			findings = append(findings, finalizeGovulnFinding(current))
			current = nil
		}
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if m := goVulnHeaderPattern.FindStringSubmatch(line); m != nil {
			flush()
			current = &Finding{
				ID:         m[1],
				Source:     SourceGovulncheck,
				ScanTarget: strings.TrimSpace(target),
			}
			continue
		}
		if current != nil && applyGovulnLine(current, line) {
			flush()
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan govulncheck log %q: %w", target, err)
	}
	flush()
	return findings, nil
}

func finalizeGovulnFinding(current *Finding) Finding {
	current.Description = strings.TrimSpace(current.Description)
	current.Aliases = uniqueSortedStrings(current.Aliases)
	if current.Package != "" && current.PackageURL == "" {
		firstSeg, _, _ := strings.Cut(current.Package, "/")
		if strings.Contains(firstSeg, ".") || current.Package == "stdlib" {
			current.PackageURL = "pkg:golang/" + current.Package
		} else {
			current.PackageURL = "pkg:golang/stdlib/" + current.Package
		}
		if current.Version != "" {
			current.PackageURL += "@" + current.Version
		}
	}
	return *current
}

func applyGovulnLine(current *Finding, line string) bool {
	if strings.HasPrefix(line, "===") || strings.HasPrefix(line, "Your code is") || strings.HasPrefix(line, "Share feedback") {
		return true
	}
	switch {
	case strings.HasPrefix(line, "More info:"):
		current.Reference = strings.TrimSpace(strings.TrimPrefix(line, "More info:"))
	case strings.HasPrefix(line, "Found in:"):
		pkg, ver := splitGovulnPackageVersion(strings.TrimSpace(strings.TrimPrefix(line, "Found in:")))
		if current.Package == "" {
			current.Package = pkg
			current.Version = ver
		}
	case strings.HasPrefix(line, "Fixed in:"):
		if fixed := strings.TrimSpace(strings.TrimPrefix(line, "Fixed in:")); fixed != "" {
			current.Solution = "Fixed in " + fixed
		}
	case isGovulnDetailLine(line):
		for _, id := range goAdvisoryIDPattern.FindAllString(line, -1) {
			if id != current.ID {
				current.Aliases = append(current.Aliases, id)
			}
		}
		if current.Description == "" && !strings.HasPrefix(line, "Symbol") && !strings.Contains(line, ".go:") {
			current.Description = line
		}
	}
	return false
}

func isGovulnDetailLine(line string) bool {
	return line != "" &&
		!strings.HasPrefix(line, "Example traces") &&
		!strings.HasPrefix(line, "#") &&
		!strings.HasPrefix(line, "Platform:") &&
		!strings.HasPrefix(line, "Call stacks")
}

// ParseCargoAuditLog extracts vulnerability findings from cargo-audit plain text output.
func ParseCargoAuditLog(target string, data []byte) ([]Finding, error) {
	if len(data) > MaxDocumentBytes {
		return nil, fmt.Errorf("cargo-audit log %q exceeds %d byte limit", target, MaxDocumentBytes)
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	findings := make([]Finding, 0)
	var current *Finding
	ensureCurrent := func() *Finding {
		if current == nil {
			current = &Finding{
				Source:     SourceCargoAudit,
				ScanTarget: strings.TrimSpace(target),
			}
		}
		return current
	}
	flush := func() {
		if current == nil || current.ID == "" {
			current = nil
			return
		}
		current.Aliases = uniqueSortedStrings(current.Aliases)
		if current.Package != "" && current.PackageURL == "" {
			current.PackageURL = "pkg:cargo/" + current.Package
			if current.Version != "" {
				current.PackageURL += "@" + current.Version
			}
		}
		findings = append(findings, *current)
		current = nil
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			if line == "" {
				flush()
			}
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "Crate":
			flush()
			c := ensureCurrent()
			c.Package = val
		case "Version":
			ensureCurrent().Version = val
		case "Title":
			ensureCurrent().Description = val
		case "ID":
			c := ensureCurrent()
			if c.ID != "" {
				flush()
				c = ensureCurrent()
			}
			c.ID = val
		case "URL":
			ensureCurrent().Reference = val
		case "Solution":
			ensureCurrent().Solution = val
		case "Aliases":
			c := ensureCurrent()
			c.Aliases = append(c.Aliases, rustSecIDPattern.FindAllString(val, -1)...)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan cargo-audit log %q: %w", target, err)
	}
	flush()
	return findings, nil
}

func splitGovulnPackageVersion(value string) (string, string) {
	pkg, ver, ok := strings.Cut(value, "@")
	if !ok {
		return strings.TrimSpace(value), ""
	}
	return strings.TrimSpace(pkg), strings.TrimSpace(ver)
}

func uniqueSortedStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

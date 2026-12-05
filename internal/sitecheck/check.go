// Package sitecheck validates rendered Hugo HTML output, internal links, fragments, and required portal assets.
package sitecheck

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// DefaultBasePath is the GitHub Pages project subpath configured in site/hugo.toml.
	DefaultBasePath = "/microfat"
	// DefaultSiteDir is the default directory containing Hugo rendered output.
	DefaultSiteDir = ".work/site/public"

	maxHTMLFileBytes             = 16 << 20
	attrHref                     = "href"
	attrSrc                      = "src"
	ruleBrokenLink               = "broken-link"
	ruleInvalidEditURL           = "invalid-edit-url"
	ruleSymlinkDisallowed        = "symlink-disallowed"
	ruleInvalidBenchmarkCatalog  = "invalid-benchmark-catalog"
	ruleMissingExplorerMarkers   = "missing-explorer-markers"
	benchmarkRunsJSONPath        = "data/benchmarks/runs.json"
	benchmarkDataDir             = "data/benchmarks"
	explorerHTMLPath             = "explorer/index.html"
	expectedCatalogSchemaVersion = 1
)

// Options configures a static site validation run.
type Options struct {
	Dir           string
	BasePath      string
	RequiredPaths []string
}

// Finding describes a single HTML, link, fragment, or asset validation failure.
type Finding struct {
	Path    string
	Line    int
	Rule    string
	Message string
}

// Report aggregates all findings produced by a site validation run.
type Report struct {
	FilesChecked int
	LinksChecked int
	Findings     []Finding
}

// OK reports whether validation completed with zero findings.
func (r *Report) OK() bool {
	return len(r.Findings) == 0
}

// Format renders a deterministic human-readable summary of all findings.
func (r *Report) Format() string {
	if r.OK() {
		return fmt.Sprintf("site-check: OK (%d html files, %d links checked, 0 findings)\n", r.FilesChecked, r.LinksChecked)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "site-check: FAILED (%d finding(s) across %d html files, %d links checked):\n",
		len(r.Findings), r.FilesChecked, r.LinksChecked)
	for _, f := range r.Findings {
		if f.Line > 0 {
			fmt.Fprintf(&b, "  - [%s] %s:%d: %s\n", f.Rule, f.Path, f.Line, f.Message)
			continue
		}
		fmt.Fprintf(&b, "  - [%s] %s: %s\n", f.Rule, f.Path, f.Message)
	}
	return b.String()
}

// DefaultRequiredPaths returns the critical rendered pages and assets required for the documentation portal.
func DefaultRequiredPaths() []string {
	return []string{
		"index.html",
		"tutorials/index.html",
		"tutorials/overview/index.html",
		"tutorials/first-fat-binary/index.html",
		"tutorials/container-deployment/index.html",
		"tutorials/demo/index.html",
		"guides/index.html",
		"guides/installation/index.html",
		"concepts/index.html",
		"concepts/architecture/index.html",
		"reference/index.html",
		"reference/cli-reference/index.html",
		"reference/security/index.html",
		"benchmarks/index.html",
		"benchmarks/v050-paired-results/index.html",
		"assurance/index.html",
		"assurance/adr/index.html",
		"assurance/specs/index.html",
		"assurance/verification/index.html",
		"assurance/releases/v0.5.0/index.html",
		"assurance/design/adr-0001-formal-verification-and-v3-lab/index.html",
		"assurance/compliance/security-rca-template/index.html",
		"assurance/research/index.html",
		"docs/architecture/index.html",
		"docs/adr/index.html",
		"docs/specs/index.html",
		"docs/verification/index.html",
		"docs/releases/v0.5.0/index.html",
		"docs/design/adr-0001-formal-verification-and-v3-lab/index.html",
		"explorer/index.html",
		"vendor/mermaid.min.js",
		"vendor/chart.umd.min.js",
		"data/benchmarks/runs.json",
		"data/benchmarks/v050-paired-47335809560/shards.tsv",
	}
}

type htmlLink struct {
	line   int
	tag    string
	attr   string
	target string
}

type parsedHTML struct {
	relPath           string
	ids               map[string]struct{}
	links             []htmlLink
	hasMermaidPre     bool
	mermaidPreLine    int
	hasMermaidDialog  bool
	hasMermaidFigure  bool
	hasMermaidToolbar bool
	hasNoscript       bool
}

// Check validates all rendered HTML files, internal links, fragments, and required assets in opts.Dir.
func Check(opts Options) (*Report, error) {
	dir := opts.Dir
	if dir == "" {
		dir = DefaultSiteDir
	}
	absRoot, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving site directory: %w", err)
	}
	info, err := os.Lstat(absRoot)
	if err != nil {
		return nil, fmt.Errorf("stating site directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("site path %q must not be a symlink", absRoot)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("site path %q is not a directory", absRoot)
	}

	basePath := normalizeBasePath(opts.BasePath)
	required := opts.RequiredPaths
	if required == nil {
		required = DefaultRequiredPaths()
	}

	htmlFiles, symlinkFindings, err := discoverHTMLFiles(absRoot)
	if err != nil {
		return nil, err
	}

	parsed := make(map[string]*parsedHTML, len(htmlFiles))
	for _, rel := range htmlFiles {
		data, readErr := readBoundedSiteFile(absRoot, rel)
		if readErr != nil {
			return nil, fmt.Errorf("reading %s: %w", rel, readErr)
		}
		parsed[rel] = parseHTMLDocument(rel, string(data))
	}

	report := &Report{
		FilesChecked: len(htmlFiles),
		Findings:     append([]Finding(nil), symlinkFindings...),
	}
	if len(htmlFiles) == 0 {
		report.Findings = append(report.Findings, Finding{
			Path:    ".",
			Rule:    "missing-html",
			Message: "no rendered .html files found in site directory",
		})
	}

	for _, reqPath := range required {
		if f, bad := checkRequiredPath(absRoot, reqPath); bad {
			report.Findings = append(report.Findings, f)
		}
	}

	for _, rel := range htmlFiles {
		doc := parsed[rel]
		if f, bad := validateMermaidInspector(doc); bad {
			report.Findings = append(report.Findings, f)
		}
		if rel == explorerHTMLPath {
			if f, bad := validateExplorerPage(doc); bad {
				report.Findings = append(report.Findings, f)
			}
		}
		for _, link := range doc.links {
			report.LinksChecked++
			if f, bad := validateLink(absRoot, basePath, parsed, doc, link); bad {
				report.Findings = append(report.Findings, f)
			}
		}
	}

	report.Findings = append(report.Findings, validateBenchmarkCatalog(absRoot)...)

	sortFindings(report.Findings)
	return report, nil
}

func normalizeBasePath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return ""
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(trimmed, "/"))
	return strings.TrimSuffix(cleaned, "/")
}

func discoverHTMLFiles(absRoot string) ([]string, []Finding, error) {
	var files []string
	var findings []Finding
	walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if p == absRoot {
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, p)
		if relErr != nil {
			return relErr
		}
		slashRel := filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			findings = append(findings, Finding{
				Path:    slashRel,
				Rule:    ruleSymlinkDisallowed,
				Message: fmt.Sprintf("symlink %q is not allowed inside rendered site output", slashRel),
			})
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if isHTMLFile(d.Name()) {
			files = append(files, slashRel)
		}
		return nil
	})
	if walkErr != nil {
		return nil, nil, fmt.Errorf("walking site directory: %w", walkErr)
	}
	sort.Strings(files)
	return files, findings, nil
}

func isHTMLFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")
}

func checkRequiredPath(absRoot, reqPath string) (Finding, bool) {
	cleanReq := path.Clean(strings.TrimPrefix(reqPath, "/"))
	fullPath, err := resolveWithinRoot(absRoot, cleanReq)
	if err != nil {
		return Finding{Path: reqPath, Rule: "missing-required-asset", Message: err.Error()}, true
	}
	if symErr := verifyNoSymlinks(absRoot, cleanReq); symErr != nil {
		return Finding{Path: cleanReq, Rule: ruleSymlinkDisallowed, Message: symErr.Error()}, true
	}
	info, statErr := os.Lstat(fullPath)
	if statErr != nil || !info.Mode().IsRegular() {
		return Finding{
			Path:    cleanReq,
			Rule:    "missing-required-asset",
			Message: fmt.Sprintf("required portal file %q is missing or not a regular file", cleanReq),
		}, true
	}
	return Finding{}, false
}

func parseHTMLDocument(relPath, content string) *parsedHTML {
	doc := &parsedHTML{
		relPath: relPath,
		ids:     make(map[string]struct{}),
	}
	line := 1
	n := len(content)
	for i := 0; i < n; {
		lt := strings.IndexByte(content[i:], '<')
		if lt < 0 {
			break
		}
		pos := i + lt
		line += strings.Count(content[i:pos], "\n")

		if strings.HasPrefix(content[pos:], "<!--") {
			end := strings.Index(content[pos+len("<!--"):], "-->")
			if end < 0 {
				break
			}
			next := pos + len("<!--") + end + len("-->")
			line += strings.Count(content[pos:next], "\n")
			i = next
			continue
		}
		if pos+1 >= n {
			break
		}
		nextCh := content[pos+1]
		if nextCh == '!' || nextCh == '?' || nextCh == '/' {
			gt := strings.IndexByte(content[pos+1:], '>')
			if gt < 0 {
				break
			}
			next := pos + 1 + gt + 1
			line += strings.Count(content[pos:next], "\n")
			i = next
			continue
		}
		if !isASCIILetter(nextCh) {
			i = pos + 1
			continue
		}

		tagName, nextIdx, newLine, selfClosing := parseStartTag(content, pos+1, line, doc)
		line = newLine
		i = nextIdx
		if !selfClosing && (tagName == "script" || tagName == "style") {
			i, line = skipRawTextElement(content, i, line, tagName)
		}
	}
	return doc
}

func parseStartTag(content string, start, line int, doc *parsedHTML) (tagName string, nextIdx, newLine int, selfClosing bool) {
	n := len(content)
	i := start
	for i < n && isTagNameChar(content[i]) {
		i++
	}
	tagName = strings.ToLower(content[start:i])
	if tagName == "noscript" {
		doc.hasNoscript = true
	}

	for i < n {
		i, line = skipHTMLSpaces(content, i, line)
		if i >= n {
			return tagName, n, line, false
		}
		if content[i] == '>' {
			return tagName, i + 1, line, false
		}
		if content[i] == '/' {
			if i+1 < n && content[i+1] == '>' {
				return tagName, i + len("/>"), line, true
			}
			i++
			continue
		}

		nameStart := i
		for i < n && isAttrNameChar(content[i]) {
			i++
		}
		if i == nameStart {
			i++
			continue
		}
		attrName := strings.ToLower(content[nameStart:i])
		i, line = skipHTMLSpaces(content, i, line)
		if i >= n || content[i] != '=' {
			if attrName == attrHref || attrName == attrSrc {
				doc.links = append(doc.links, htmlLink{line: line, tag: tagName, attr: attrName, target: ""})
			}
			continue
		}
		i++ // skip '='
		i, line = skipHTMLSpaces(content, i, line)
		attrLine := line
		var rawVal string
		rawVal, i, line = readAttrValue(content, i, line)
		val := html.UnescapeString(rawVal)
		switch attrName {
		case "id":
			if val != "" {
				doc.ids[val] = struct{}{}
				if tagName == "dialog" && val == "mf-mermaid-dialog" {
					doc.hasMermaidDialog = true
				}
			}
		case "class":
			recordClassTokens(doc, tagName, attrLine, val)
		case attrHref, attrSrc:
			doc.links = append(doc.links, htmlLink{line: attrLine, tag: tagName, attr: attrName, target: val})
		}
	}
	return tagName, n, line, false
}

func readAttrValue(content string, start, line int) (val string, nextIdx, newLine int) {
	n := len(content)
	if start >= n {
		return "", n, line
	}
	ch := content[start]
	if ch == '"' || ch == '\'' {
		quote := ch
		i := start + 1
		for i < n && content[i] != quote {
			if content[i] == '\n' {
				line++
			}
			i++
		}
		val = content[start+1 : i]
		if i < n {
			i++
		}
		return val, i, line
	}
	i := start
	for i < n && !isHTMLSpace(content[i]) && content[i] != '>' {
		i++
	}
	return content[start:i], i, line
}

func skipRawTextElement(content string, start, line int, tagName string) (int, int) {
	closePrefix := "</" + tagName
	n := len(content)
	i := start
	for i < n {
		lt := strings.IndexByte(content[i:], '<')
		if lt < 0 {
			line += strings.Count(content[i:], "\n")
			return n, line
		}
		pos := i + lt
		line += strings.Count(content[i:pos], "\n")
		if pos+len(closePrefix) < n && strings.EqualFold(content[pos:pos+len(closePrefix)], closePrefix) {
			after := content[pos+len(closePrefix)]
			if after == '>' || isHTMLSpace(after) {
				gt := strings.IndexByte(content[pos+len(closePrefix):], '>')
				if gt < 0 {
					line += strings.Count(content[pos:], "\n")
					return n, line
				}
				next := pos + len(closePrefix) + gt + 1
				line += strings.Count(content[pos:next], "\n")
				return next, line
			}
		}
		i = pos + 1
	}
	return n, line
}

func skipHTMLSpaces(content string, start, line int) (int, int) {
	i := start
	for i < len(content) && isHTMLSpace(content[i]) {
		if content[i] == '\n' {
			line++
		}
		i++
	}
	return i, line
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isTagNameChar(b byte) bool {
	return isASCIILetter(b) || (b >= '0' && b <= '9') || b == '-' || b == ':'
}

func isAttrNameChar(b byte) bool {
	return !isHTMLSpace(b) && b != '=' && b != '>' && b != '/'
}

func validateLink(absRoot, basePath string, parsed map[string]*parsedHTML, doc *parsedHTML, link htmlLink) (Finding, bool) {
	raw := strings.TrimSpace(link.target)
	if raw == "" {
		return Finding{
			Path:    doc.relPath,
			Line:    link.line,
			Rule:    "empty-link",
			Message: fmt.Sprintf("empty %s attribute on <%s>", link.attr, link.tag),
		}, true
	}

	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "javascript:") {
		return Finding{
			Path:    doc.relPath,
			Line:    link.line,
			Rule:    "disallowed-scheme",
			Message: fmt.Sprintf("disallowed javascript: URI in %s on <%s>: %q", link.attr, link.tag, raw),
		}, true
	}
	if link.tag == "a" && link.attr == attrHref {
		if f, bad := validateGitHubEditURL(doc.relPath, raw, link.line); bad {
			return f, true
		}
	}
	if f, bad := validateExternalCDN(doc.relPath, link, raw); bad {
		return f, true
	}
	for _, prefix := range []string{"http://", "https://", "mailto:", "data:"} {
		if strings.HasPrefix(lower, prefix) {
			return Finding{}, false
		}
	}

	if strings.HasPrefix(raw, "#") {
		frag := raw[1:]
		if frag == "" {
			return Finding{}, false
		}
		if !docHasFragment(doc, frag) {
			return Finding{
				Path:    doc.relPath,
				Line:    link.line,
				Rule:    "broken-fragment",
				Message: fmt.Sprintf("fragment #%s not found in %s", frag, doc.relPath),
			}, true
		}
		return Finding{}, false
	}

	withoutFrag, frag, hasFrag := strings.Cut(raw, "#")
	pathPart, _, _ := strings.Cut(withoutFrag, "?")
	if unescaped, err := url.PathUnescape(pathPart); err == nil {
		pathPart = unescaped
	}

	if link.tag == "a" && link.attr == attrHref && strings.HasSuffix(strings.ToLower(pathPart), ".md") {
		return Finding{
			Path:    doc.relPath,
			Line:    link.line,
			Rule:    "unresolved-markdown-link",
			Message: fmt.Sprintf("unresolved markdown link %q in <a href>", raw),
		}, true
	}

	candidateRel, finding, bad := resolveLinkRelPath(doc.relPath, basePath, raw, pathPart, link.line)
	if bad {
		return finding, true
	}

	targetRel, finding, bad := resolveExistingTarget(absRoot, doc.relPath, raw, candidateRel, link.line)
	if bad {
		return finding, true
	}

	if hasFrag && frag != "" && isHTMLFile(targetRel) {
		targetDoc, ok := parsed[targetRel]
		if !ok || !docHasFragment(targetDoc, frag) {
			return Finding{
				Path:    doc.relPath,
				Line:    link.line,
				Rule:    "broken-fragment",
				Message: fmt.Sprintf("fragment #%s not found in %s", frag, targetRel),
			}, true
		}
	}

	return Finding{}, false
}

func recordClassTokens(doc *parsedHTML, tagName string, attrLine int, val string) {
	for cls := range strings.FieldsSeq(val) {
		switch cls {
		case "mermaid":
			if tagName == "pre" && !doc.hasMermaidPre {
				doc.hasMermaidPre = true
				doc.mermaidPreLine = attrLine
			}
		case "mf-mermaid-figure":
			doc.hasMermaidFigure = true
		case "mf-mermaid-toolbar":
			doc.hasMermaidToolbar = true
		}
	}
}

func validateMermaidInspector(doc *parsedHTML) (Finding, bool) {
	if !doc.hasMermaidPre {
		return Finding{}, false
	}
	var missing []string
	if !doc.hasMermaidDialog {
		missing = append(missing, "#mf-mermaid-dialog")
	}
	if !doc.hasMermaidFigure {
		missing = append(missing, ".mf-mermaid-figure")
	}
	if !doc.hasMermaidToolbar {
		missing = append(missing, ".mf-mermaid-toolbar")
	}
	if !doc.hasNoscript {
		missing = append(missing, "<noscript>")
	}
	if len(missing) == 0 {
		return Finding{}, false
	}
	return Finding{
		Path:    doc.relPath,
		Line:    doc.mermaidPreLine,
		Rule:    "missing-mermaid-inspector",
		Message: fmt.Sprintf("Mermaid diagram page is missing inspector markup: %s", strings.Join(missing, ", ")),
	}, true
}

func validateExplorerPage(doc *parsedHTML) (Finding, bool) {
	requiredIDs := []string{
		"mf-explorer-root",
		"mf-mode-tablist",
		"mf-tab-single",
		"mf-tab-compare",
		"mf-tab-trends",
		"mf-tab-upload",
		"mf-panel-single",
		"mf-panel-compare",
		"mf-panel-trends",
		"mf-panel-upload",
		"mf-comparability-banner",
		"mf-dropzone",
		"mf-local-file",
		"mf-live-status",
		"mf-error-banner",
	}
	var missing []string
	for _, id := range requiredIDs {
		if _, ok := doc.ids[id]; !ok {
			missing = append(missing, "#"+id)
		}
	}
	if !doc.hasNoscript {
		missing = append(missing, "<noscript>")
	}
	if len(missing) == 0 {
		return Finding{}, false
	}
	return Finding{
		Path:    doc.relPath,
		Rule:    ruleMissingExplorerMarkers,
		Message: fmt.Sprintf("explorer page is missing required interactive elements: %s", strings.Join(missing, ", ")),
	}, true
}

type benchmarkCatalog struct {
	SchemaVersion int                     `json:"schema_version"`
	Runs          []benchmarkCatalogEntry `json:"runs"`
}

type benchmarkCatalogEntry struct {
	RunID     string          `json:"run_id"`
	Title     string          `json:"title"`
	SuiteKind string          `json:"suite_kind"`
	Files     json.RawMessage `json:"files"`
}

func validateBenchmarkCatalog(absRoot string) []Finding {
	if symErr := verifyNoSymlinks(absRoot, benchmarkRunsJSONPath); symErr != nil {
		return []Finding{{
			Path:    benchmarkRunsJSONPath,
			Rule:    ruleSymlinkDisallowed,
			Message: symErr.Error(),
		}}
	}
	fullPath, err := resolveWithinRoot(absRoot, benchmarkRunsJSONPath)
	if err != nil {
		return []Finding{{
			Path:    benchmarkRunsJSONPath,
			Rule:    ruleInvalidBenchmarkCatalog,
			Message: err.Error(),
		}}
	}
	if _, statErr := os.Lstat(fullPath); os.IsNotExist(statErr) {
		return nil
	}
	raw, readErr := readBoundedSiteFile(absRoot, benchmarkRunsJSONPath)
	if readErr != nil {
		return []Finding{{
			Path:    benchmarkRunsJSONPath,
			Rule:    ruleInvalidBenchmarkCatalog,
			Message: readErr.Error(),
		}}
	}
	var cat benchmarkCatalog
	if unmarshalErr := json.Unmarshal(raw, &cat); unmarshalErr != nil {
		return []Finding{{
			Path:    benchmarkRunsJSONPath,
			Rule:    ruleInvalidBenchmarkCatalog,
			Message: fmt.Sprintf("invalid JSON in %s: %v", benchmarkRunsJSONPath, unmarshalErr),
		}}
	}
	if cat.SchemaVersion != expectedCatalogSchemaVersion {
		return []Finding{{
			Path:    benchmarkRunsJSONPath,
			Rule:    ruleInvalidBenchmarkCatalog,
			Message: fmt.Sprintf("expected schema_version %d, got %d", expectedCatalogSchemaVersion, cat.SchemaVersion),
		}}
	}
	if len(cat.Runs) == 0 {
		return []Finding{{
			Path:    benchmarkRunsJSONPath,
			Rule:    ruleInvalidBenchmarkCatalog,
			Message: "runs array must not be empty",
		}}
	}

	var findings []Finding
	for idx, run := range cat.Runs {
		if strings.TrimSpace(run.RunID) == "" || strings.TrimSpace(run.SuiteKind) == "" || strings.TrimSpace(run.Title) == "" {
			findings = append(findings, Finding{
				Path:    benchmarkRunsJSONPath,
				Rule:    ruleInvalidBenchmarkCatalog,
				Message: fmt.Sprintf("runs[%d] must define non-empty run_id, suite_kind, and title", idx),
			})
			continue
		}
		var fileTree any
		if len(run.Files) > 0 {
			if filesErr := json.Unmarshal(run.Files, &fileTree); filesErr != nil {
				findings = append(findings, Finding{
					Path:    benchmarkRunsJSONPath,
					Rule:    ruleInvalidBenchmarkCatalog,
					Message: fmt.Sprintf("runs[%d] (%s) has invalid files field: %v", idx, run.RunID, filesErr),
				})
				continue
			}
		}
		var refs []string
		collectCatalogFileRefs(fileTree, &refs)
		if len(refs) == 0 {
			findings = append(findings, Finding{
				Path:    benchmarkRunsJSONPath,
				Rule:    ruleInvalidBenchmarkCatalog,
				Message: fmt.Sprintf("runs[%d] (%s) has invalid or empty files field", idx, run.RunID),
			})
			continue
		}
		for _, ref := range refs {
			if f, bad := validateCatalogTSVRef(absRoot, run.RunID, ref); bad {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func collectCatalogFileRefs(node any, out *[]string) {
	switch v := node.(type) {
	case string:
		*out = append(*out, v)
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectCatalogFileRefs(v[k], out)
		}
	case []any:
		for _, item := range v {
			collectCatalogFileRefs(item, out)
		}
	}
}

func validateCatalogTSVRef(absRoot, runID, rawRef string) (Finding, bool) {
	trimmed := strings.TrimSpace(rawRef)
	if trimmed == "" || strings.Contains(trimmed, "\\") || strings.HasPrefix(trimmed, "/") ||
		trimmed == ".." || strings.HasPrefix(trimmed, "../") || strings.Contains(trimmed, "/../") {
		return Finding{
			Path:    benchmarkRunsJSONPath,
			Rule:    ruleInvalidBenchmarkCatalog,
			Message: fmt.Sprintf("run %q references invalid relative TSV path %q", runID, rawRef),
		}, true
	}
	rel := path.Clean(trimmed)
	if !strings.HasPrefix(rel, benchmarkDataDir+"/") {
		rel = path.Clean(path.Join(benchmarkDataDir, rel))
	}
	fullPath, err := resolveWithinRoot(absRoot, rel)
	if err != nil {
		return Finding{
			Path:    benchmarkRunsJSONPath,
			Rule:    ruleInvalidBenchmarkCatalog,
			Message: fmt.Sprintf("run %q TSV path %q: %v", runID, rawRef, err),
		}, true
	}
	if symErr := verifyNoSymlinks(absRoot, rel); symErr != nil {
		return Finding{
			Path:    rel,
			Rule:    ruleSymlinkDisallowed,
			Message: symErr.Error(),
		}, true
	}
	info, statErr := os.Lstat(fullPath)
	if statErr != nil || !info.Mode().IsRegular() {
		return Finding{
			Path:    rel,
			Rule:    ruleInvalidBenchmarkCatalog,
			Message: fmt.Sprintf("run %q referenced TSV %q is missing or not a regular file", runID, rel),
		}, true
	}
	return Finding{}, false
}

func validateExternalCDN(docRelPath string, link htmlLink, raw string) (Finding, bool) {
	isScriptSrc := link.tag == "script" && link.attr == attrSrc
	isLinkHref := link.tag == "link" && link.attr == attrHref
	if !isScriptSrc && !isLinkHref {
		return Finding{}, false
	}
	parsedURL, err := url.Parse(raw)
	if err != nil {
		return Finding{}, false
	}
	host := strings.ToLower(parsedURL.Hostname())
	if host == "" {
		return Finding{}, false
	}
	for _, blocked := range []string{
		"cdn.jsdelivr.net",
		"unpkg.com",
		"cdnjs.cloudflare.com",
		"fonts.googleapis.com",
	} {
		if host == blocked || strings.HasSuffix(host, "."+blocked) {
			return Finding{
				Path:    docRelPath,
				Line:    link.line,
				Rule:    "disallowed-external-cdn",
				Message: fmt.Sprintf("disallowed external CDN host %q in <%s %s>: %q", host, link.tag, link.attr, raw),
			}, true
		}
	}
	return Finding{}, false
}

func isGitHubEditURL(raw string) (string, bool) {
	parsedURL, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	if !strings.EqualFold(parsedURL.Scheme, "https") && !strings.EqualFold(parsedURL.Scheme, "http") {
		return "", false
	}
	if !strings.EqualFold(parsedURL.Host, "github.com") {
		return "", false
	}
	if !strings.Contains(parsedURL.Path, "/edit/") {
		return "", false
	}
	return parsedURL.Path, true
}

func validateGitHubEditURL(docRelPath, raw string, line int) (Finding, bool) {
	urlPath, ok := isGitHubEditURL(raw)
	if !ok {
		return Finding{}, false
	}

	lowerPath := strings.ToLower(urlPath)
	for _, leak := range []string{"/home/", "/users/", "/tmp/", "/var/"} {
		if strings.Contains(lowerPath, leak) {
			return Finding{
				Path:    docRelPath,
				Line:    line,
				Rule:    ruleInvalidEditURL,
				Message: fmt.Sprintf("GitHub editURL %q leaks local filesystem path segment %q", raw, leak),
			}, true
		}
	}
	if strings.Contains(lowerPath, "docs/docs/") {
		return Finding{
			Path:    docRelPath,
			Line:    line,
			Rule:    ruleInvalidEditURL,
			Message: fmt.Sprintf("GitHub editURL %q contains duplicated docs/docs/ prefix", raw),
		}, true
	}

	for _, virtualSuffix := range []string{
		"/examples/demo.md",
		"/tutorials/overview.md",
		"/tutorials/demo.md",
		"/reference/security.md",
		"/reference/accessibility.md",
		"/guides/contributing.md",
		"/benchmarks/suite.md",
		"/assurance/compliance/security-rca-template.md",
	} {
		if strings.HasSuffix(urlPath, virtualSuffix) {
			trimmed := strings.TrimPrefix(virtualSuffix, "/")
			return Finding{
				Path:    docRelPath,
				Line:    line,
				Rule:    ruleInvalidEditURL,
				Message: fmt.Sprintf("GitHub editURL %q uses unmapped virtual mount path %q", raw, trimmed),
			}, true
		}
	}
	base := path.Base(urlPath)
	for _, virtualBase := range []string{"_index.md", "overview.md", "security.md", "accessibility.md", "contributing.md"} {
		if base == virtualBase {
			return Finding{
				Path:    docRelPath,
				Line:    line,
				Rule:    ruleInvalidEditURL,
				Message: fmt.Sprintf("GitHub editURL %q uses unmapped virtual mount filename %q", raw, base),
			}, true
		}
	}
	if !strings.HasSuffix(lowerPath, ".md") {
		return Finding{
			Path:    docRelPath,
			Line:    line,
			Rule:    ruleInvalidEditURL,
			Message: fmt.Sprintf("GitHub editURL %q must target a .md file", raw),
		}, true
	}

	return Finding{}, false
}

func resolveLinkRelPath(docRelPath, basePath, raw, pathPart string, line int) (string, Finding, bool) {
	if pathPart == "" {
		return docRelPath, Finding{}, false
	}
	if strings.HasPrefix(pathPart, "//") {
		return "", Finding{
			Path:    docRelPath,
			Line:    line,
			Rule:    ruleBrokenLink,
			Message: fmt.Sprintf("protocol-relative target %q cannot resolve inside site root", raw),
		}, true
	}

	if strings.HasPrefix(pathPart, "/") {
		trailingSlash := strings.HasSuffix(pathPart, "/")
		cleaned := path.Clean(pathPart)
		if basePath != "" {
			if cleaned == basePath {
				return "index.html", Finding{}, false
			}
			if !strings.HasPrefix(cleaned, basePath+"/") {
				return "", Finding{
					Path:    docRelPath,
					Line:    line,
					Rule:    "missing-base-path",
					Message: fmt.Sprintf("root-relative target %q is missing base path %q", raw, basePath),
				}, true
			}
			cleaned = strings.TrimPrefix(cleaned, basePath)
		}
		trimmed := strings.TrimPrefix(cleaned, "/")
		if trimmed == "" {
			return "index.html", Finding{}, false
		}
		if trailingSlash {
			return trimmed + "/index.html", Finding{}, false
		}
		return trimmed, Finding{}, false
	}

	trailingSlash := strings.HasSuffix(pathPart, "/")
	baseDir := path.Dir(docRelPath)
	joined := path.Clean(path.Join(baseDir, pathPart))
	if joined == ".." || strings.HasPrefix(joined, "../") {
		return "", Finding{
			Path:    docRelPath,
			Line:    line,
			Rule:    "path-escape",
			Message: fmt.Sprintf("target %q escapes site root", raw),
		}, true
	}
	if joined == "." {
		return "index.html", Finding{}, false
	}
	if trailingSlash {
		return joined + "/index.html", Finding{}, false
	}
	return joined, Finding{}, false
}

func resolveExistingTarget(absRoot, docRelPath, raw, candidateRel string, line int) (string, Finding, bool) {
	fullPath, err := resolveWithinRoot(absRoot, candidateRel)
	if err != nil {
		return "", Finding{Path: docRelPath, Line: line, Rule: "path-escape", Message: err.Error()}, true
	}
	if symErr := verifyNoSymlinks(absRoot, candidateRel); symErr != nil {
		return "", Finding{Path: docRelPath, Line: line, Rule: ruleSymlinkDisallowed, Message: symErr.Error()}, true
	}
	info, statErr := os.Lstat(fullPath)
	if statErr != nil {
		return "", Finding{
			Path:    docRelPath,
			Line:    line,
			Rule:    ruleBrokenLink,
			Message: fmt.Sprintf("target %q (resolved to %s) does not exist", raw, candidateRel),
		}, true
	}
	if info.IsDir() {
		indexRel := path.Join(candidateRel, "index.html")
		indexFull, idxErr := resolveWithinRoot(absRoot, indexRel)
		if idxErr != nil {
			return "", Finding{Path: docRelPath, Line: line, Rule: "path-escape", Message: idxErr.Error()}, true
		}
		if symErr := verifyNoSymlinks(absRoot, indexRel); symErr != nil {
			return "", Finding{Path: docRelPath, Line: line, Rule: ruleSymlinkDisallowed, Message: symErr.Error()}, true
		}
		idxInfo, idxStatErr := os.Lstat(indexFull)
		if idxStatErr != nil || !idxInfo.Mode().IsRegular() {
			return "", Finding{
				Path:    docRelPath,
				Line:    line,
				Rule:    ruleBrokenLink,
				Message: fmt.Sprintf("target %q (resolved to %s) is missing index.html", raw, candidateRel),
			}, true
		}
		return indexRel, Finding{}, false
	}
	if !info.Mode().IsRegular() {
		return "", Finding{
			Path:    docRelPath,
			Line:    line,
			Rule:    ruleBrokenLink,
			Message: fmt.Sprintf("target %q (resolved to %s) is not a regular file", raw, candidateRel),
		}, true
	}
	return candidateRel, Finding{}, false
}

func docHasFragment(doc *parsedHTML, frag string) bool {
	if _, ok := doc.ids[frag]; ok {
		return true
	}
	if unescaped, err := url.PathUnescape(frag); err == nil {
		if _, ok := doc.ids[unescaped]; ok {
			return true
		}
	}
	return false
}

func resolveWithinRoot(absRoot, relPath string) (string, error) {
	cleanRel := filepath.Clean(filepath.FromSlash(relPath))
	if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes site root", relPath)
	}
	joined := filepath.Join(absRoot, cleanRel)
	relCheck, err := filepath.Rel(absRoot, joined)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes site root", relPath)
	}
	return joined, nil
}

func verifyNoSymlinks(absRoot, relPath string) error {
	cleanRel := filepath.Clean(filepath.FromSlash(relPath))
	if cleanRel == "." {
		return nil
	}
	cur := absRoot
	for part := range strings.SplitSeq(cleanRel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q is not allowed inside site root", filepath.ToSlash(cur))
		}
	}
	return nil
}

func readBoundedSiteFile(absRoot, relPath string) ([]byte, error) {
	return readBoundedSiteFileWithLimit(absRoot, relPath, maxHTMLFileBytes)
}

func readBoundedSiteFileWithLimit(absRoot, relPath string, maxBytes int64) ([]byte, error) {
	joined, err := resolveWithinRoot(absRoot, relPath)
	if err != nil {
		return nil, err
	}
	if symErr := verifyNoSymlinks(absRoot, relPath); symErr != nil {
		return nil, symErr
	}
	info, err := os.Lstat(joined)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %s is not a regular file", relPath)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", relPath, maxBytes)
	}
	// #nosec G304 -- joined is bounded inside absRoot and checked against symlinks.
	f, err := os.Open(joined)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", relPath, maxBytes)
	}
	return data, nil
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Message < b.Message
	})
}

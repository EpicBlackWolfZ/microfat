package sitecheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testIndexHTML = "index.html"
	testOKHTML    = `<html><body>OK</body></html>`
)

func writeSiteFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
}

func fullPortalFixtures() map[string]string {
	return map[string]string{
		testIndexHTML: `<!doctype html>
<html>
<head>
  <link rel=stylesheet href="/microfat/css/main.css">
  <script src=/microfat/vendor/mermaid.min.js></script>
</head>
<body>
  <!-- <a href="broken-comment.html">ignored</a> -->
  <h1 id=welcome>Welcome</h1>
  <a href="#welcome">Same page</a>
  <a href="#">Top</a>
  <a href="/microfat">Home no slash</a>
  <a href="/microfat/">Home slash</a>
  <a href="/microfat/concepts/architecture/#overview">Arch</a>
  <a href="assurance/adr/">ADRs</a>
  <a href="assurance/specs">Specs dir no slash</a>
  <a href="/microfat/assurance/verification/?tab=1#proofs">Proofs</a>
  <a href="/microfat/tutorials/first-fat-binary/">First Fat Binary</a>
  <a href="/microfat/guides/installation/">Installation</a>
  <a href="/microfat/reference/cli-reference/">CLI</a>
  <a href="/microfat/benchmarks/v050-paired-results/">Paired Results</a>
  <a href="https://github.com/nodewright/microfat">GitHub</a>
  <a href="http://example.com">HTTP</a>
  <a href="mailto:sec@example.com">Mail</a>
  <img src="data:image/png;base64,AAAA">
  <script>
    const s = '<a href="not-a-link.md"></a>';
    if (1 < 2) { console.log("</style>"); }
  </script>
  <style>body { color: #000; }</style>
</body>
</html>`,
		"css/main.css":         "body{}\n",
		"tutorials/index.html": `<html><body><h1 id="tutorials">Tutorials</h1></body></html>`,
		"tutorials/overview/index.html": `<html><body><h1 id="overview">Overview</h1>` +
			`<a href="https://github.com/nodewright/microfat/edit/main/README.md">Edit</a></body></html>`,
		"tutorials/first-fat-binary/index.html":     `<html><body><h1 id="first">First Fat Binary</h1></body></html>`,
		"tutorials/container-deployment/index.html": `<html><body><h1 id="container">Container</h1></body></html>`,
		"tutorials/demo/index.html": `<html><body><h1 id="demo">Demo</h1>` +
			`<a href="https://github.com/nodewright/microfat/edit/main/examples/demo/README.md">Edit</a></body></html>`,
		"guides/index.html":              `<html><body><h1 id="guides">Guides</h1></body></html>`,
		"guides/installation/index.html": `<html><body><h1 id="install">Install</h1></body></html>`,
		"concepts/index.html":            `<html><body><h1 id="concepts">Concepts</h1></body></html>`,
		"concepts/architecture/index.html": `<!DOCTYPE html>
<html><body>
  <h2 id="overview">Overview</h2>
  <h2 id="my section">Section With Space</h2>
  <a href="../../">Root</a>
  <a href="./#my%20section">Encoded Frag</a>
  <a href="?view=compact#overview">Query Only</a>
  <a href="https://github.com/nodewright/microfat/edit/main/docs/architecture.md">Edit</a>
</body></html>`,
		"reference/index.html":               `<html><body><h1 id="ref">Reference</h1></body></html>`,
		"reference/cli-reference/index.html": `<html><body><h1 id="cli">CLI</h1></body></html>`,
		"reference/security/index.html": `<html><body><h1 id="sec">Security</h1>` +
			`<a href="https://github.com/nodewright/microfat/edit/main/SECURITY.md">Edit</a></body></html>`,
		"benchmarks/index.html": `<html><body><h1 id="bench">Benchmarks</h1>` +
			`<a href="/microfat/explorer/">Explorer</a></body></html>`,
		"benchmarks/v050-paired-results/index.html": `<html><body><h1 id="paired">Paired Results</h1></body></html>`,
		"assurance/index.html":                      `<html><body><h1 id="assurance">Assurance</h1></body></html>`,
		"assurance/adr/index.html": `<html><body><h1 id="adr">ADR</h1>` +
			`<a href="/microfat/explorer/">Explorer</a>` +
			`<a href="https://github.com/nodewright/microfat/edit/main/docs/adr/README.md">Edit</a></body></html>`,
		"assurance/specs/index.html":        `<html><body><h1 id="specs">Specs</h1></body></html>`,
		"assurance/verification/index.html": `<html><body><h1 id='proofs'>Proofs</h1></body></html>`,
		"assurance/releases/v0.5.0/index.html": `<html><body><h1 id="v050">v0.5.0</h1>` +
			`<a href="https://github.com/nodewright/microfat/edit/main/docs/releases/v0.5.0.md">Edit</a></body></html>`,
		"assurance/design/adr-0001-formal-verification-and-v3-lab/index.html": `<html><body><h1 id="adr0001">ADR-0001</h1></body></html>`,
		"assurance/compliance/security-rca-template/index.html": `<html><body><h1 id="rca">RCA</h1>` +
			`<a href="https://github.com/nodewright/microfat/edit/main/docs/templates/security-rca-template.md">Edit</a></body></html>`,
		"assurance/research/index.html": `<html><body><h1 id="research">Research</h1>` +
			`<a href="https://github.com/nodewright/microfat/edit/main/docs/research/README.md">Edit</a></body></html>`,
		"docs/architecture/index.html": `<html><head>` +
			`<meta http-equiv="refresh" content="0; url=/microfat/concepts/architecture/">` +
			`</head><body><a href="/microfat/concepts/architecture/">Moved</a></body></html>`,
		"docs/adr/index.html": `<html><head>` +
			`<meta http-equiv="refresh" content="0; url=/microfat/assurance/adr/">` +
			`</head><body><a href="/microfat/assurance/adr/">Moved</a></body></html>`,
		"docs/specs/index.html": `<html><head>` +
			`<meta http-equiv="refresh" content="0; url=/microfat/assurance/specs/">` +
			`</head><body><a href="/microfat/assurance/specs/">Moved</a></body></html>`,
		"docs/verification/index.html": `<html><head>` +
			`<meta http-equiv="refresh" content="0; url=/microfat/assurance/verification/">` +
			`</head><body><a href="/microfat/assurance/verification/">Moved</a></body></html>`,
		"docs/releases/v0.5.0/index.html": `<html><head>` +
			`<meta http-equiv="refresh" content="0; url=/microfat/assurance/releases/v0.5.0/">` +
			`</head><body><a href="/microfat/assurance/releases/v0.5.0/">Moved</a></body></html>`,
		"docs/design/adr-0001-formal-verification-and-v3-lab/index.html": `<html><head>` +
			`<meta http-equiv="refresh" content="0; url=/microfat/assurance/design/adr-0001-formal-verification-and-v3-lab/">` +
			`</head><body><a href="/microfat/assurance/design/adr-0001-formal-verification-and-v3-lab/">Moved</a></body></html>`,
		"explorer/index.html": `<html><body>
  <noscript><a href="/microfat/data/benchmarks/runs.json">runs.json</a></noscript>
  <div id="mf-explorer-root">
    <div id="mf-mode-tablist" role="tablist">
      <button id="mf-tab-single" role="tab" aria-selected="true">Single Run</button>
      <button id="mf-tab-compare" role="tab" aria-selected="false">Compare</button>
      <button id="mf-tab-trends" role="tab" aria-selected="false">Trends</button>
      <button id="mf-tab-upload" role="tab" aria-selected="false">Upload</button>
    </div>
    <div id="mf-live-status" aria-live="polite"></div>
    <div id="mf-error-banner" hidden></div>
    <section id="mf-panel-single" role="tabpanel"></section>
    <section id="mf-panel-compare" role="tabpanel" hidden>
      <div id="mf-comparability-banner"></div>
    </section>
    <section id="mf-panel-trends" role="tabpanel" hidden></section>
    <section id="mf-panel-upload" role="tabpanel" hidden>
      <div id="mf-dropzone"><input id="mf-local-file" type="file"></div>
    </section>
  </div>
  <script src="/microfat/vendor/chart.umd.min.js"></script>
  <a href="/microfat/data/benchmarks/runs.json">Catalog</a>
  <a href="/microfat/data/benchmarks/v050-paired-47335809560/shards.tsv">Shards</a>
  <a href="/microfat/benchmarks/v050-paired-results/">Report</a>
</body></html>`,
		"vendor/mermaid.min.js":   "// mermaid\n",
		"vendor/chart.umd.min.js": "// chart\n",
		"data/benchmarks/runs.json": `{"schema_version":1,"runs":[{"run_id":"v050-paired-47335809560",` +
			`"title":"v0.5.0 Paired","suite_kind":"paired-cli-matrix",` +
			`"files":{"shards":"v050-paired-47335809560/shards.tsv"}}]}`,
		"data/benchmarks/v050-paired-47335809560/shards.tsv": "suite\tarch\n",
	}
}

func TestCheckValidPortal(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeSiteFiles(t, dir, fullPortalFixtures())

	report, err := Check(Options{
		Dir:      dir,
		BasePath: "/microfat/",
	})
	require.NoError(t, err)
	assert.True(t, report.OK(), report.Format())
	assert.Equal(t, 30, report.FilesChecked)
	assert.GreaterOrEqual(t, report.LinksChecked, 25)
	assert.Contains(t, report.Format(), "site-check: OK")
}

func TestCheckEmptyBasePath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeSiteFiles(t, dir, map[string]string{
		testIndexHTML:     `<html><body><h1 id="top">Hi</h1><a href="/docs/">Docs</a><a href="/">Root</a></body></html>`,
		"docs/index.html": `<html><body><a href="/#top">Back</a></body></html>`,
	})

	report, err := Check(Options{
		Dir:           dir,
		BasePath:      "/",
		RequiredPaths: []string{testIndexHTML, "docs/index.html"},
	})
	require.NoError(t, err)
	assert.True(t, report.OK(), report.Format())
}

func TestCheckFindingsTable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		basePath string
		files    map[string]string
		reqPaths []string
		wantRule string
		wantMsg  string
	}{
		{
			name:     "empty_href",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: `<html><body><a href="">Empty</a></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "empty-link",
			wantMsg:  "empty href attribute on <a>",
		},
		{
			name:     "boolean_href",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: `<html><body><a href>Boolean</a></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "empty-link",
			wantMsg:  "empty href attribute on <a>",
		},
		{
			name:     "javascript_uri",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: `<html><body><a href="JavaScript:void(0)">JS</a></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "disallowed-scheme",
			wantMsg:  "disallowed javascript: URI",
		},
		{
			name:     "unresolved_markdown_link",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: `<html><body><a href="docs/architecture.md#section">MD</a></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "unresolved-markdown-link",
			wantMsg:  "unresolved markdown link",
		},
		{
			name:     "broken_same_page_fragment",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: `<html><body><a href="#missing">Missing</a></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "broken-fragment",
			wantMsg:  "fragment #missing not found",
		},
		{
			name:     "broken_cross_page_fragment",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML:      `<html><body><a href="/microfat/other/#nope">Other</a></body></html>`,
				"other/index.html": `<html><body><h1 id="ok">OK</h1></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "broken-fragment",
			wantMsg:  "fragment #nope not found in other/index.html",
		},
		{
			name:     "missing_base_path",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML:     `<html><body><a href="/docs/">Docs</a></body></html>`,
				"docs/index.html": `<html><body>Docs</body></html>`,
			},
			reqPaths: []string{},
			wantRule: "missing-base-path",
			wantMsg:  "is missing base path",
		},
		{
			name:     "protocol_relative_link",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: `<html><body><script src="//cdn.example.com/app.js"></script></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "broken-link",
			wantMsg:  "protocol-relative target",
		},
		{
			name:     "path_escape",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: `<html><body><a href="../secret.html">Escape</a></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "path-escape",
			wantMsg:  "escapes site root",
		},
		{
			name:     "missing_target_file",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: `<html><body><img src="/microfat/img/logo.png"></body></html>`,
			},
			reqPaths: []string{},
			wantRule: "broken-link",
			wantMsg:  "does not exist",
		},
		{
			name:     "dir_missing_index_html",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML:     `<html><body><a href="/microfat/empty">Empty Dir</a></body></html>`,
				"empty/notes.txt": "not index",
			},
			reqPaths: []string{},
			wantRule: "broken-link",
			wantMsg:  "is missing index.html",
		},
		{
			name:     "dir_slash_missing_index_html",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML:     `<html><body><a href="/microfat/empty/">Empty Dir</a></body></html>`,
				"empty/notes.txt": "not index",
			},
			reqPaths: []string{},
			wantRule: "broken-link",
			wantMsg:  "does not exist",
		},
		{
			name:     "missing_required_asset",
			basePath: DefaultBasePath,
			files: map[string]string{
				testIndexHTML: testOKHTML,
			},
			reqPaths: nil,
			wantRule: "missing-required-asset",
			wantMsg:  "vendor/mermaid.min.js",
		},
		{
			name:     "no_html_files",
			basePath: DefaultBasePath,
			files: map[string]string{
				"robots.txt": "User-agent: *\n",
			},
			reqPaths: []string{},
			wantRule: "missing-html",
			wantMsg:  "no rendered .html files",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeSiteFiles(t, dir, tc.files)

			report, err := Check(Options{
				Dir:           dir,
				BasePath:      tc.basePath,
				RequiredPaths: tc.reqPaths,
			})
			require.NoError(t, err)
			assert.False(t, report.OK())
			formatted := report.Format()
			assert.Contains(t, formatted, "site-check: FAILED")

			var matched bool
			for _, f := range report.Findings {
				if f.Rule == tc.wantRule && strings.Contains(f.Message, tc.wantMsg) {
					matched = true
					break
				}
			}
			assert.True(t, matched, "expected finding (%s, %q) in:\n%s", tc.wantRule, tc.wantMsg, formatted)
		})
	}
}

func TestCheckSymlinksAndRootErrors(t *testing.T) {
	t.Parallel()

	t.Run("missing_dir", func(t *testing.T) {
		t.Parallel()
		_, err := Check(Options{Dir: filepath.Join(t.TempDir(), "missing")})
		require.Error(t, err)
	})

	t.Run("file_not_dir", func(t *testing.T) {
		t.Parallel()
		f := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(f, []byte("x"), 0o600))
		_, err := Check(Options{Dir: f})
		require.ErrorContains(t, err, "not a directory")
	})

	t.Run("symlink_root_rejected", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real")
		require.NoError(t, os.MkdirAll(realDir, 0o755))
		sym := filepath.Join(tmp, "sym")
		require.NoError(t, os.Symlink(realDir, sym))
		_, err := Check(Options{Dir: sym})
		require.ErrorContains(t, err, "must not be a symlink")
	})

	t.Run("symlink_inside_site_rejected", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "secret.txt")
		require.NoError(t, os.WriteFile(outside, []byte("secret"), 0o600))
		outsideDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(outsideDir, "index.html"), []byte("<html></html>"), 0o600))
		writeSiteFiles(t, dir, map[string]string{
			testIndexHTML: `<html><body><a href="/microfat/leak.txt">Leak</a>` +
				`<a href="/microfat/symdir/index.html">DirLeak</a>` +
				`<a href="/microfat/sub">SubSym</a></body></html>`,
			"sub/real.html": `<html></html>`,
		})
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "leak.txt")))
		require.NoError(t, os.Symlink(outsideDir, filepath.Join(dir, "symdir")))
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "sub", testIndexHTML)))

		report, err := Check(Options{
			Dir:           dir,
			BasePath:      DefaultBasePath,
			RequiredPaths: []string{testIndexHTML, "leak.txt", "symdir/index.html", "../escape"},
		})
		require.NoError(t, err)
		assert.False(t, report.OK())
		var sawSymlink, sawEscape bool
		for _, f := range report.Findings {
			if f.Rule == "symlink-disallowed" {
				sawSymlink = true
			}
			if f.Rule == "missing-required-asset" && strings.Contains(f.Message, "escapes site root") {
				sawEscape = true
			}
		}
		assert.True(t, sawSymlink, report.Format())
		assert.True(t, sawEscape, report.Format())
	})

	t.Run("unreadable_html_returns_error", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file permissions")
		}
		dir := t.TempDir()
		p := filepath.Join(dir, testIndexHTML)
		require.NoError(t, os.WriteFile(p, []byte("<html></html>"), 0o000))
		_, err := Check(Options{Dir: dir, RequiredPaths: []string{}})
		require.Error(t, err)
	})

	t.Run("unreadable_subdir_returns_walk_error", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory permissions")
		}
		dir := t.TempDir()
		sub := filepath.Join(dir, "locked")
		require.NoError(t, os.MkdirAll(sub, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(sub, "page.html"), []byte("<html></html>"), 0o644))
		require.NoError(t, os.Chmod(sub, 0o000))
		t.Cleanup(func() { _ = os.Chmod(sub, 0o755) })

		_, err := Check(Options{Dir: dir, RequiredPaths: []string{}})
		require.Error(t, err)
		require.Error(t, verifyNoSymlinks(dir, "locked/page.html"))
	})

	t.Run("non_regular_target_file_rejected", func(t *testing.T) {
		t.Parallel()
		if _, err := exec.LookPath("mkfifo"); err != nil {
			t.Skip("mkfifo not available")
		}
		dir := t.TempDir()
		writeSiteFiles(t, dir, map[string]string{
			testIndexHTML: `<html><body><a href="/microfat/fifo.txt">FIFO</a></body></html>`,
		})
		fifoPath := filepath.Join(dir, "fifo.txt")
		require.NoError(t, exec.CommandContext(t.Context(), "mkfifo", fifoPath).Run())

		report, err := Check(Options{
			Dir:           dir,
			BasePath:      DefaultBasePath,
			RequiredPaths: []string{},
		})
		require.NoError(t, err)
		assert.False(t, report.OK())
		var sawNonRegular bool
		for _, f := range report.Findings {
			if f.Rule == ruleBrokenLink && strings.Contains(f.Message, "not a regular file") {
				sawNonRegular = true
				break
			}
		}
		assert.True(t, sawNonRegular, report.Format())
	})
}

func TestHTMLParserEdgeCases(t *testing.T) {
	t.Parallel()

	content := "<!DOCTYPE html>\n" +
		"<?xml version=\"1.0\"?>\n" +
		"<!-- closed comment -->\n" +
		"<div\n  =ignored\n  title=\"a > b\n  multiline\" / id=\"quoted&amp;id\">\n" +
		"  <svg><use href=\"#quoted&amp;id\"/></svg>\n" +
		"  <p>1 < 2 is text</p>\n" +
		"  <script>if (a < b) { console.log(1); }</script>\n" +
		"  <style>.x::before { content: '<a href=ignored>'; }</style>\n" +
		"</div>\n"
	doc := parseHTMLDocument("index.html", content)
	_, hasID := doc.ids["quoted&id"]
	assert.True(t, hasID)
	require.Len(t, doc.links, 1)
	assert.Equal(t, "#quoted&id", doc.links[0].target)
	assert.Equal(t, "use", doc.links[0].tag)

	for _, truncated := range []string{
		"<!-- unclosed",
		"<!DOCTYPE",
		"<",
		"<div",
		"<div   ",
		"<a href=",
		`<a href="unclosed`,
		"<script>no close",
		"<script>a < b",
		"<script><",
		"<script></script ",
		"<script></script\n",
	} {
		parsed := parseHTMLDocument("trunc.html", truncated)
		assert.NotNil(t, parsed)
	}
}

func TestResolveWithinRootAndBoundedReadErrors(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	_, err := resolveWithinRoot(root, "../outside")
	require.Error(t, err)
	_, err = resolveWithinRoot(root, "/abs")
	require.Error(t, err)
	_, err = resolveWithinRoot("", "relative")
	require.NoError(t, err)

	dirPath := filepath.Join(root, "subdir")
	require.NoError(t, os.MkdirAll(dirPath, 0o755))
	_, err = readBoundedSiteFile(root, "subdir")
	require.ErrorContains(t, err, "not a regular file")
	_, err = readBoundedSiteFile(root, "../outside")
	require.Error(t, err)
	_, err = readBoundedSiteFile(root, "missing.html")
	require.Error(t, err)

	bigFile := filepath.Join(root, "big.html")
	require.NoError(t, os.WriteFile(bigFile, []byte("0123456789"), 0o600))
	_, err = readBoundedSiteFileWithLimit(root, "big.html", 4)
	require.ErrorContains(t, err, "exceeds 4 byte limit")

	require.NoError(t, verifyNoSymlinks(root, "."))
	require.NoError(t, verifyNoSymlinks(root, "/"))

	_, _, badTarget := resolveExistingTarget(root, testIndexHTML, "../escape", "../escape", 1)
	assert.True(t, badTarget)

	_, hasBadURL := isGitHubEditURL("https://github.com/nodewright/microfat/edit/%zz")
	assert.False(t, hasBadURL)

	outside := filepath.Join(t.TempDir(), "outside.html")
	require.NoError(t, os.WriteFile(outside, []byte("ok"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "sym.html")))
	_, err = readBoundedSiteFile(root, "sym.html")
	require.ErrorContains(t, err, "symlink")
}

func TestSortFindingsAndDefaultDir(t *testing.T) {
	t.Parallel()

	findings := []Finding{
		{Path: "b.html", Line: 2, Rule: "r1", Message: "m1"},
		{Path: "a.html", Line: 3, Rule: "r1", Message: "m1"},
		{Path: "a.html", Line: 1, Rule: "r2", Message: "m1"},
		{Path: "a.html", Line: 1, Rule: "r1", Message: "b"},
		{Path: "a.html", Line: 1, Rule: "r1", Message: "a"},
	}
	sortFindings(findings)
	assert.Equal(t, "a.html", findings[0].Path)
	assert.Equal(t, 1, findings[0].Line)
	assert.Equal(t, "r1", findings[0].Rule)
	assert.Equal(t, "a", findings[0].Message)
	assert.Equal(t, "b.html", findings[len(findings)-1].Path)

	// Calling Check with empty Dir falls back to DefaultSiteDir (missing in test worktree).
	_, err := Check(Options{})
	require.Error(t, err)
}

func TestCheckGitHubEditURLValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		href    string
		wantErr bool
		wantMsg string
	}{
		{
			name:    "valid_docs_edit_url",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/architecture.md",
			wantErr: false,
		},
		{
			name:    "valid_root_readme_edit_url",
			href:    "https://github.com/nodewright/microfat/edit/main/README.md",
			wantErr: false,
		},
		{
			name:    "valid_root_security_edit_url",
			href:    "https://github.com/nodewright/microfat/edit/main/SECURITY.md",
			wantErr: false,
		},
		{
			name:    "valid_root_accessibility_edit_url",
			href:    "https://github.com/nodewright/microfat/edit/main/ACCESSIBILITY.md",
			wantErr: false,
		},
		{
			name:    "valid_root_contributing_edit_url",
			href:    "https://github.com/nodewright/microfat/edit/main/CONTRIBUTING.md",
			wantErr: false,
		},
		{
			name:    "valid_examples_demo_edit_url",
			href:    "https://github.com/nodewright/microfat/edit/main/examples/demo/README.md",
			wantErr: false,
		},
		{
			name:    "valid_security_rca_template_edit_url",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/templates/security-rca-template.md",
			wantErr: false,
		},
		{
			name:    "valid_security_compliance_doc_not_confused_with_virtual_mount",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/security-standards-compliance.md",
			wantErr: false,
		},
		{
			name:    "non_edit_github_blob_url_ignored",
			href:    "https://github.com/nodewright/microfat/blob/main/examples/demo.md",
			wantErr: false,
		},
		{
			name:    "non_github_edit_url_ignored",
			href:    "https://example.com/org/repo/edit/main/docs",
			wantErr: false,
		},
		{
			name:    "leak_home_path",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/home/alice/repo/docs/architecture.md",
			wantErr: true,
			wantMsg: `"/home/"`,
		},
		{
			name:    "leak_users_path",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/Users/alice/repo/docs/architecture.md",
			wantErr: true,
			wantMsg: `"/users/"`,
		},
		{
			name:    "leak_tmp_path",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/tmp/build/docs/architecture.md",
			wantErr: true,
			wantMsg: `"/tmp/"`,
		},
		{
			name:    "leak_var_path",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/var/folders/docs/architecture.md",
			wantErr: true,
			wantMsg: `"/var/"`,
		},
		{
			name:    "duplicated_docs_prefix",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/docs/architecture.md",
			wantErr: true,
			wantMsg: "duplicated docs/docs/",
		},
		{
			name:    "virtual_index_md",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/adr/_index.md",
			wantErr: true,
			wantMsg: `"_index.md"`,
		},
		{
			name:    "virtual_overview_md",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/overview.md",
			wantErr: true,
			wantMsg: `"overview.md"`,
		},
		{
			name:    "virtual_security_md",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/security.md",
			wantErr: true,
			wantMsg: `"security.md"`,
		},
		{
			name:    "virtual_accessibility_md",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/accessibility.md",
			wantErr: true,
			wantMsg: `"accessibility.md"`,
		},
		{
			name:    "virtual_contributing_md",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/contributing.md",
			wantErr: true,
			wantMsg: `"contributing.md"`,
		},
		{
			name:    "virtual_examples_demo_md",
			href:    "https://github.com/nodewright/microfat/edit/main/docs/examples/demo.md",
			wantErr: true,
			wantMsg: `"examples/demo.md"`,
		},
		{
			name:    "virtual_tutorials_overview_md",
			href:    "https://github.com/nodewright/microfat/edit/main/tutorials/overview.md",
			wantErr: true,
			wantMsg: `"tutorials/overview.md"`,
		},
		{
			name:    "virtual_tutorials_demo_md",
			href:    "https://github.com/nodewright/microfat/edit/main/tutorials/demo.md",
			wantErr: true,
			wantMsg: `"tutorials/demo.md"`,
		},
		{
			name:    "virtual_reference_security_md",
			href:    "https://github.com/nodewright/microfat/edit/main/reference/security.md",
			wantErr: true,
			wantMsg: `"reference/security.md"`,
		},
		{
			name:    "virtual_reference_accessibility_md",
			href:    "https://github.com/nodewright/microfat/edit/main/reference/accessibility.md",
			wantErr: true,
			wantMsg: `"reference/accessibility.md"`,
		},
		{
			name:    "virtual_guides_contributing_md",
			href:    "https://github.com/nodewright/microfat/edit/main/guides/contributing.md",
			wantErr: true,
			wantMsg: `"guides/contributing.md"`,
		},
		{
			name:    "virtual_benchmarks_suite_md",
			href:    "https://github.com/nodewright/microfat/edit/main/benchmarks/suite.md",
			wantErr: true,
			wantMsg: `"benchmarks/suite.md"`,
		},
		{
			name:    "virtual_assurance_compliance_rca_md",
			href:    "https://github.com/nodewright/microfat/edit/main/assurance/compliance/security-rca-template.md",
			wantErr: true,
			wantMsg: `"assurance/compliance/security-rca-template.md"`,
		},
		{
			name:    "bare_edit_base_without_md",
			href:    "https://github.com/nodewright/microfat/edit/main/docs",
			wantErr: true,
			wantMsg: "must target a .md file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeSiteFiles(t, dir, map[string]string{
				testIndexHTML: `<html><body><a href="` + tc.href + `">Edit</a></body></html>`,
			})

			report, err := Check(Options{
				Dir:           dir,
				BasePath:      DefaultBasePath,
				RequiredPaths: []string{},
			})
			require.NoError(t, err)
			if !tc.wantErr {
				assert.True(t, report.OK(), report.Format())
				return
			}
			assert.False(t, report.OK())
			var matched bool
			for _, f := range report.Findings {
				if f.Rule == ruleInvalidEditURL && strings.Contains(f.Message, tc.wantMsg) {
					matched = true
					break
				}
			}
			assert.True(t, matched, "expected finding (%s, %q) in:\n%s", ruleInvalidEditURL, tc.wantMsg, report.Format())
		})
	}
}

func TestDefaultRequiredPathsIncludeReleasesAndDesign(t *testing.T) {
	t.Parallel()

	for _, missingPath := range []string{
		"tutorials/first-fat-binary/index.html",
		"benchmarks/v050-paired-results/index.html",
		"assurance/releases/v0.5.0/index.html",
		"assurance/design/adr-0001-formal-verification-and-v3-lab/index.html",
		"docs/releases/v0.5.0/index.html",
		"docs/design/adr-0001-formal-verification-and-v3-lab/index.html",
		"data/benchmarks/runs.json",
	} {
		t.Run(missingPath, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			fixtures := fullPortalFixtures()
			delete(fixtures, missingPath)
			writeSiteFiles(t, dir, fixtures)

			report, err := Check(Options{
				Dir:      dir,
				BasePath: DefaultBasePath,
			})
			require.NoError(t, err)
			assert.False(t, report.OK())
			var matched bool
			for _, f := range report.Findings {
				if f.Rule == "missing-required-asset" && f.Path == missingPath {
					matched = true
					break
				}
			}
			assert.True(t, matched, "expected missing-required-asset for %s in:\n%s", missingPath, report.Format())
		})
	}
}

func TestCheckExternalCDNAndMermaidInspector(t *testing.T) {
	t.Parallel()

	t.Run("disallowed_external_cdn", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name     string
			html     string
			wantErr  bool
			wantHost string
		}{
			{
				name:     "script_jsdelivr",
				html:     `<html><head><script src="https://cdn.jsdelivr.net/npm/mermaid/dist/mermaid.min.js"></script></head></html>`,
				wantErr:  true,
				wantHost: "cdn.jsdelivr.net",
			},
			{
				name:     "script_unpkg_protocol_relative",
				html:     `<html><head><script src="//unpkg.com/chart.js"></script></head></html>`,
				wantErr:  true,
				wantHost: "unpkg.com",
			},
			{
				name:     "link_cdnjs",
				html:     `<html><head><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/a/1.0/a.css"></head></html>`,
				wantErr:  true,
				wantHost: "cdnjs.cloudflare.com",
			},
			{
				name:     "link_google_fonts_uppercase",
				html:     `<html><head><link rel=stylesheet href="HTTPS://FONTS.GOOGLEAPIS.COM/css2?family=Inter"></head></html>`,
				wantErr:  true,
				wantHost: "fonts.googleapis.com",
			},
			{
				name:    "anchor_href_to_cdn_allowed",
				html:    `<html><body><a href="https://cdn.jsdelivr.net/npm/mermaid">Mermaid CDN docs</a></body></html>`,
				wantErr: false,
			},
			{
				name:    "malformed_script_src_url_ignored_by_cdn_check",
				html:    `<html><head><script src="http://[::1]:namedport/app.js"></script></head></html>`,
				wantErr: false,
			},
		}

		_, badURLCDN := validateExternalCDN(testIndexHTML, htmlLink{tag: "script", attr: attrSrc, line: 1}, "http://[::1]:namedport/app.js")
		assert.False(t, badURLCDN)

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				writeSiteFiles(t, dir, map[string]string{testIndexHTML: tc.html})
				report, err := Check(Options{Dir: dir, BasePath: DefaultBasePath, RequiredPaths: []string{}})
				require.NoError(t, err)
				if !tc.wantErr {
					assert.True(t, report.OK(), report.Format())
					return
				}
				assert.False(t, report.OK())
				var matched bool
				for _, f := range report.Findings {
					if f.Rule == "disallowed-external-cdn" && strings.Contains(f.Message, tc.wantHost) {
						matched = true
						break
					}
				}
				assert.True(t, matched, "expected disallowed-external-cdn for %s in:\n%s", tc.wantHost, report.Format())
			})
		}
	})

	t.Run("mermaid_inspector_token_checks", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name        string
			html        string
			wantErr     bool
			wantMissing []string
		}{
			{
				name: "valid_minified_inspector",
				html: `<html><body>` +
					`<figure class=mf-mermaid-figure><div class=mf-mermaid-toolbar role=toolbar></div>` +
					`<div class=mf-mermaid-stage><pre class="mermaid hx:mt-6">graph TD; A-->B;</pre></div>` +
					`<noscript><pre class=mf-mermaid-source-fallback>graph TD; A-->B;</pre></noscript></figure>` +
					`<dialog id=mf-mermaid-dialog class=mf-mermaid-dialog></dialog>` +
					`</body></html>`,
				wantErr: false,
			},
			{
				name: "prose_and_substring_class_do_not_trigger",
				html: `<html><body>` +
					`<p>Render blocks via <code>class="mermaid"</code>.</p>` +
					`<pre class="mermaid-notes">not a mermaid diagram</pre>` +
					`<pre>class="mermaid"</pre>` +
					`</body></html>`,
				wantErr: false,
			},
			{
				name: "non_dialog_element_id_fails",
				html: `<html><body>` +
					`<figure class="mf-mermaid-figure"><div class="mf-mermaid-toolbar"></div>` +
					`<pre class="mermaid hx:mt-6">graph TD; A-->B;</pre>` +
					`<noscript><pre>graph TD; A-->B;</pre></noscript></figure>` +
					`<div id="mf-mermaid-dialog"></div>` +
					`</body></html>`,
				wantErr:     true,
				wantMissing: []string{"#mf-mermaid-dialog"},
			},
			{
				name:    "missing_all_inspector_markers",
				html:    `<html><body><pre class=mermaid>graph TD; A-->B;</pre></body></html>`,
				wantErr: true,
				wantMissing: []string{
					"#mf-mermaid-dialog",
					".mf-mermaid-figure",
					".mf-mermaid-toolbar",
					"<noscript>",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				writeSiteFiles(t, dir, map[string]string{testIndexHTML: tc.html})
				report, err := Check(Options{Dir: dir, BasePath: DefaultBasePath, RequiredPaths: []string{}})
				require.NoError(t, err)
				if !tc.wantErr {
					assert.True(t, report.OK(), report.Format())
					return
				}
				assert.False(t, report.OK())
				var found *Finding
				for i := range report.Findings {
					if report.Findings[i].Rule == "missing-mermaid-inspector" {
						found = &report.Findings[i]
						break
					}
				}
				require.NotNil(t, found, "expected missing-mermaid-inspector in:\n%s", report.Format())
				for _, marker := range tc.wantMissing {
					assert.Contains(t, found.Message, marker)
				}
			})
		}
	})
}

func TestCheckExplorerAndBenchmarkCatalog(t *testing.T) {
	t.Parallel()

	t.Run("explorer_missing_required_markers", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		fixtures := fullPortalFixtures()
		fixtures["explorer/index.html"] = `<html><body><div id="mf-explorer-root"></div></body></html>`
		writeSiteFiles(t, dir, fixtures)

		report, err := Check(Options{Dir: dir, BasePath: DefaultBasePath})
		require.NoError(t, err)
		assert.False(t, report.OK())
		var found *Finding
		for i := range report.Findings {
			if report.Findings[i].Rule == ruleMissingExplorerMarkers {
				found = &report.Findings[i]
				break
			}
		}
		require.NotNil(t, found, report.Format())
		for _, marker := range []string{
			"#mf-mode-tablist",
			"#mf-tab-single",
			"#mf-tab-compare",
			"#mf-tab-trends",
			"#mf-tab-upload",
			"#mf-comparability-banner",
			"#mf-dropzone",
			"#mf-local-file",
			"<noscript>",
		} {
			assert.Contains(t, found.Message, marker)
		}
	})

	t.Run("benchmark_catalog_validation_failures", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name     string
			files    map[string]string
			symlink  bool
			wantRule string
			wantMsg  string
		}{
			{
				name: "malformed_json",
				files: map[string]string{
					testIndexHTML:         testOKHTML,
					benchmarkRunsJSONPath: `{broken`,
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "invalid JSON",
			},
			{
				name: "wrong_schema_version",
				files: map[string]string{
					testIndexHTML:         testOKHTML,
					benchmarkRunsJSONPath: `{"schema_version":2,"runs":[{"run_id":"r1","title":"t","suite_kind":"s"}]}`,
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "expected schema_version 1",
			},
			{
				name: "empty_runs",
				files: map[string]string{
					testIndexHTML:         testOKHTML,
					benchmarkRunsJSONPath: `{"schema_version":1,"runs":[]}`,
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "must not be empty",
			},
			{
				name: "missing_run_fields",
				files: map[string]string{
					testIndexHTML:         testOKHTML,
					benchmarkRunsJSONPath: `{"schema_version":1,"runs":[{"run_id":"","title":"t","suite_kind":"s"}]}`,
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "must define non-empty run_id",
			},
			{
				name: "invalid_files_json",
				files: map[string]string{
					testIndexHTML:         testOKHTML,
					benchmarkRunsJSONPath: `{"schema_version":1,"runs":[{"run_id":"r1","title":"t","suite_kind":"s","files":123}]}`,
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "invalid or empty files",
			},
			{
				name: "invalid_files_malformed_raw",
				files: map[string]string{
					testIndexHTML:         testOKHTML,
					benchmarkRunsJSONPath: `{"schema_version":1,"runs":[{"run_id":"r1","title":"t","suite_kind":"s","files":{"a":"ok.tsv"}}]}`,
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "missing or not a regular file",
			},
			{
				name: "tsv_path_traversal",
				files: map[string]string{
					testIndexHTML: testOKHTML,
					benchmarkRunsJSONPath: `{"schema_version":1,"runs":[{"run_id":"r1","title":"t",` +
						`"suite_kind":"s","files":["../secret.tsv"]}]}`,
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "invalid relative TSV path",
			},
			{
				name: "tsv_data_benchmarks_prefix_valid_and_missing",
				files: map[string]string{
					testIndexHTML: testOKHTML,
					benchmarkRunsJSONPath: `{"schema_version":1,"runs":[{"run_id":"r1","title":"t",` +
						`"suite_kind":"s","files":{"s":"data/benchmarks/missing.tsv"}}]}`,
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "missing.tsv",
			},
			{
				name: "catalog_is_directory",
				files: map[string]string{
					testIndexHTML:                     testOKHTML,
					benchmarkRunsJSONPath + "/nested": "x",
				},
				wantRule: ruleInvalidBenchmarkCatalog,
				wantMsg:  "not a regular file",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				writeSiteFiles(t, dir, tc.files)
				report, err := Check(Options{Dir: dir, BasePath: DefaultBasePath, RequiredPaths: []string{}})
				require.NoError(t, err)
				assert.False(t, report.OK())
				var matched bool
				for _, f := range report.Findings {
					if f.Rule == tc.wantRule && strings.Contains(f.Message, tc.wantMsg) {
						matched = true
						break
					}
				}
				assert.True(t, matched, "expected (%s, %q) in:\n%s", tc.wantRule, tc.wantMsg, report.Format())
			})
		}

		t.Run("runs_json_and_tsv_symlinks_rejected", func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			outside := filepath.Join(t.TempDir(), "outside.tsv")
			require.NoError(t, os.WriteFile(outside, []byte("a\tb\n"), 0o600))
			writeSiteFiles(t, dir, map[string]string{
				testIndexHTML: testOKHTML,
				benchmarkRunsJSONPath: `{"schema_version":1,"runs":[{"run_id":"r1","title":"t",` +
					`"suite_kind":"s","files":{"s":"sym.tsv"}}]}`,
			})
			require.NoError(t, os.Symlink(outside, filepath.Join(dir, "data", "benchmarks", "sym.tsv")))

			report, err := Check(Options{Dir: dir, BasePath: DefaultBasePath, RequiredPaths: []string{}})
			require.NoError(t, err)
			assert.False(t, report.OK())
			var sawSym bool
			for _, f := range report.Findings {
				if f.Rule == "symlink-disallowed" {
					sawSym = true
					break
				}
			}
			assert.True(t, sawSym, report.Format())
		})

		t.Run("runs_json_symlink_rejected", func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			outside := filepath.Join(t.TempDir(), "runs.json")
			require.NoError(t, os.WriteFile(outside, []byte(`{"schema_version":1,"runs":[]}`), 0o600))
			writeSiteFiles(t, dir, map[string]string{
				testIndexHTML: testOKHTML,
			})
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "data", "benchmarks"), 0o755))
			require.NoError(t, os.Symlink(outside, filepath.Join(dir, "data", "benchmarks", "runs.json")))

			report, err := Check(Options{Dir: dir, BasePath: DefaultBasePath, RequiredPaths: []string{}})
			require.NoError(t, err)
			assert.False(t, report.OK())
			var sawSym bool
			for _, f := range report.Findings {
				if f.Rule == "symlink-disallowed" && f.Path == benchmarkRunsJSONPath {
					sawSym = true
					break
				}
			}
			assert.True(t, sawSym, report.Format())
		})

		t.Run("catalog_and_tsv_ref_edge_errors", func(t *testing.T) {
			t.Parallel()
			for _, badRef := range []string{"", "   ", `sub\file.tsv`, "/abs.tsv", "..", "../x.tsv", "a/../b.tsv", "a/.."} {
				f, bad := validateCatalogTSVRef(t.TempDir(), "r1", badRef)
				assert.True(t, bad, "expected error for %q", badRef)
				assert.Equal(t, ruleInvalidBenchmarkCatalog, f.Rule)
			}
		})
	})
}

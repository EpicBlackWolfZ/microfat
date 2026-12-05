package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/sitecheck"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunSiteCheckCLI(t *testing.T) {
	t.Parallel()

	t.Run("passes_on_valid_site", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		for _, rel := range sitecheck.DefaultRequiredPaths() {
			p := filepath.Join(dir, filepath.FromSlash(rel))
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
			content := "data\n"
			switch {
			case rel == "explorer/index.html":
				content = `<html><body><noscript>nojs</noscript><div id="mf-explorer-root">` +
					`<div id="mf-mode-tablist"><button id="mf-tab-single"></button><button id="mf-tab-compare"></button>` +
					`<button id="mf-tab-trends"></button><button id="mf-tab-upload"></button></div>` +
					`<div id="mf-live-status"></div><div id="mf-error-banner"></div>` +
					`<section id="mf-panel-single"></section><section id="mf-panel-compare">` +
					`<div id="mf-comparability-banner"></div></section><section id="mf-panel-trends"></section>` +
					`<section id="mf-panel-upload"><div id="mf-dropzone"><input id="mf-local-file"></div></section>` +
					`</div><a href="/microfat/">Home</a></body></html>`
			case rel == "data/benchmarks/runs.json":
				content = `{"schema_version":1,"runs":[{"run_id":"v050-paired-47335809560",` +
					`"title":"v0.5.0 Paired","suite_kind":"paired-cli-matrix",` +
					`"files":{"shards":"v050-paired-47335809560/shards.tsv"}}]}`
			case filepath.Ext(rel) == ".html":
				content = `<html><body><a href="/microfat/">Home</a></body></html>`
			}
			require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"--dir", dir, "--base-path", "/microfat"}, &stdout, &stderr)
		assert.Equal(t, 0, code, stderr.String())
		assert.Contains(t, stdout.String(), "site-check: OK")
		assert.Empty(t, stderr.String())
	})

	t.Run("fails_on_invalid_flag_and_extra_args", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		assert.Equal(t, 1, run([]string{"--unknown"}, &stdout, &stderr))
		assert.Equal(t, 1, run([]string{"extra"}, &stdout, &stderr))
	})

	t.Run("fails_on_missing_dir", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run([]string{"--dir", filepath.Join(t.TempDir(), "missing")}, &stdout, &stderr)
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr.String(), "site-check error:")
	})

	t.Run("fails_on_findings", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte(`<a href="broken.md">Bad</a>`), 0o644))
		var stdout, stderr bytes.Buffer
		code := run([]string{"--dir", dir}, &stdout, &stderr)
		assert.Equal(t, 1, code, stderr.String())
		assert.Contains(t, stdout.String(), "site-check: FAILED")
	})
}

func TestMainCommand(t *testing.T) {
	if os.Getenv("MICROFAT_SITE_CHECK_HELPER") == "1" {
		os.Args = []string{"site-check", "extra"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainCommand$")
	cmd.Env = append(os.Environ(), "MICROFAT_SITE_CHECK_HELPER=1")
	output, err := cmd.CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(output), "usage: site-check")
}

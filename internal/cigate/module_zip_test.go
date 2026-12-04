package cigate

import (
	"archive/zip"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	microfat "github.com/nodewright/microfat"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const maxRootModuleZipBytes = 3 * 1024 * 1024

func TestRootModuleZipSizeAndExclusions(t *testing.T) {
	t.Parallel()

	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)

	wantGoVersion := microfat.GoVersion()
	require.NotEmpty(t, wantGoVersion)

	nestedModDirs := make(map[string]bool)
	for _, nestedMod := range []string{"benchmarks/testdata/go.mod", "docs/benchmarks/go.mod", "site/go.mod"} {
		raw, readErr := os.ReadFile(filepath.Join(root, filepath.FromSlash(nestedMod)))
		require.NoError(t, readErr, "nested module %s must exist", nestedMod)
		m := regexp.MustCompile(`(?m)^go\s+([0-9.]+)\s*$`).FindSubmatch(raw)
		require.Len(t, m, 2, "%s must pin go directive", nestedMod)
		assert.Equal(t, wantGoVersion, string(m[1]), "%s go version must match root go.mod", nestedMod)
		nestedModDirs[filepath.ToSlash(filepath.Dir(nestedMod))] = true
	}

	cmd := exec.Command("git", "-C", root, "ls-files", "-z")
	trackedRaw, err := cmd.Output()
	require.NoError(t, err, "git ls-files failed")

	tracked := strings.Split(strings.TrimSuffix(string(trackedRaw), "\x00"), "\x00")
	require.NotEmpty(t, tracked)

	for _, rel := range tracked {
		if rel != "go.mod" && strings.HasSuffix(rel, "/go.mod") {
			nestedModDirs[filepath.ToSlash(filepath.Dir(rel))] = true
		}
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	included := make(map[string]bool)
	var rawTotal int64

	for _, rel := range tracked {
		if rel == "" || isInsideNestedGoModule(rel, nestedModDirs) {
			continue
		}
		abs := filepath.Join(root, filepath.FromSlash(rel))
		info, statErr := os.Lstat(abs)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		data, readErr := os.ReadFile(abs)
		require.NoError(t, readErr, "reading %s", rel)

		w, createErr := zw.Create(rel)
		require.NoError(t, createErr)
		_, writeErr := w.Write(data)
		require.NoError(t, writeErr)

		rawTotal += int64(len(data))
		included[rel] = true
	}
	require.NoError(t, zw.Close())

	t.Logf("root module zip: %d files, raw=%d bytes, compressed=%d bytes", len(included), rawTotal, buf.Len())

	assert.LessOrEqual(t, buf.Len(), maxRootModuleZipBytes,
		"root module compressed zip (%d bytes) exceeds %d byte budget", buf.Len(), maxRootModuleZipBytes)
	assert.True(t, included["go.mod"])
	assert.True(t, included["runtimeinfo/runtimeinfo.go"])
	assert.True(t, included["runtimeinit/runtimeinit.go"])
	assert.True(t, included["cmd/microfat/main.go"])

	for rel := range included {
		assert.False(t, strings.HasPrefix(rel, "benchmarks/testdata/"), "excluded archive leaked: %s", rel)
		assert.False(t, strings.HasPrefix(rel, "docs/benchmarks/"), "excluded docs archive leaked: %s", rel)
		assert.False(t, strings.HasPrefix(rel, "site/"), "excluded site archive leaked: %s", rel)
	}
}

func isInsideNestedGoModule(rel string, modDirs map[string]bool) bool {
	for dir := range modDirs {
		if rel == dir || strings.HasPrefix(rel, dir+"/") {
			return true
		}
	}
	return false
}

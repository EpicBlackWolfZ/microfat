package runtimeinfocheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRootCompressEntry = "github.com/klauspost/compress v1.20.4 h1:dD0v/bvxtjCBqQu6sx1TNWkalEY5lNTIe+HY9w8TeNI="
const testRootCompressModEntry = "github.com/klauspost/compress v1.20.4/go.mod h1:LUdAzn7YLVvxLpc7y3V1m40wESHTgc1422pwwBSKYuI="

func TestParseGoModRequiresAndSums(t *testing.T) {
	t.Parallel()
	goMod := `
module example.com/test

go 1.27.4

require github.com/single/line v1.0.0

require (
	github.com/foo/bar v1.2.3
	github.com/baz/qux v0.4.0 // indirect
)
`
	reqs := parseGoModRequires(goMod)
	assert.Equal(t, map[string]string{
		"github.com/single/line": "v1.0.0",
		"github.com/foo/bar":     "v1.2.3",
		"github.com/baz/qux":     "v0.4.0",
	}, reqs)

	sums := parseGoSumLines(testRootCompressEntry + "\nignored short\n" + testRootCompressModEntry + "\n")
	assert.Contains(t, sums, testRootCompressEntry)
	assert.Contains(t, sums, testRootCompressModEntry)
	assert.Len(t, sums, 2)
}

func TestValidateTidyDiff(t *testing.T) {
	t.Parallel()
	validDiff := strings.Join([]string{
		"diff current/go.sum tidy/go.sum",
		"--- current/go.sum",
		"+++ tidy/go.sum",
		"@@ -4,8 +4,8 @@",
		" github.com/google/go-cmp v0.7.0 h1:abc=",
		"-github.com/klauspost/compress v1.20.5 h1:old=",
		"-github.com/klauspost/compress v1.20.5/go.mod h1:oldmod=",
		"+" + testRootCompressEntry,
		"+" + testRootCompressModEntry,
	}, "\n")

	baseModReqs := map[string]string{"github.com/prometheus/client_golang": "v1.25.0"}
	baseImported := map[string]struct{}{"github.com/prometheus/client_golang": {}}
	baseRootReqs := map[string]string{"github.com/klauspost/compress": "v1.20.4"}
	baseRootSums := map[string]struct{}{
		testRootCompressEntry:    {},
		testRootCompressModEntry: {},
	}

	cases := []struct {
		name         string
		diff         string
		modReqs      map[string]string
		importedMods map[string]struct{}
		rootReqs     map[string]string
		rootSums     map[string]struct{}
		wantErr      string
	}{
		{
			name:         "allows root-leaked unused test checksum bump",
			diff:         validDiff,
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
		},
		{
			name:         "rejects go.mod diff",
			diff:         "diff current/go.mod tidy/go.mod\n--- current/go.mod\n+++ tidy/go.mod\n",
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
			wantErr:      "go.mod requires tidying",
		},
		{
			name:         "rejects empty diff",
			diff:         "",
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
			wantErr:      "valid go.sum hunk",
		},
		{
			name:         "rejects unknown diff target",
			diff:         "diff current/go.work tidy/go.work\n",
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
			wantErr:      "unexpected diff target",
		},
		{
			name:         "rejects unrecognized diff line",
			diff:         "--- current/go.sum\n+++ tidy/go.sum\n?!bogus\n",
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
			wantErr:      "unrecognized diff line",
		},
		{
			name:         "rejects malformed go.sum line",
			diff:         "--- current/go.sum\n+++ tidy/go.sum\n+only twofields\n",
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
			wantErr:      "malformed go.sum diff line",
		},
		{
			name:         "rejects module declared in example go.mod",
			diff:         validDiff,
			modReqs:      map[string]string{"github.com/klauspost/compress": "v1.20.4"},
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
			wantErr:      "example module requirement",
		},
		{
			name:         "rejects module imported by example",
			diff:         validDiff,
			modReqs:      baseModReqs,
			importedMods: map[string]struct{}{"github.com/klauspost/compress": {}},
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
			wantErr:      "imported module",
		},
		{
			name:         "rejects module absent from root go.mod",
			diff:         validDiff,
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     map[string]string{},
			rootSums:     baseRootSums,
			wantErr:      "not declared in root go.mod",
		},
		{
			name:         "rejects version mismatch vs root go.mod",
			diff:         validDiff,
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     map[string]string{"github.com/klauspost/compress": "v1.20.9"},
			rootSums:     baseRootSums,
			wantErr:      "!= root version",
		},
		{
			name:         "rejects missing checksum in root go.sum",
			diff:         validDiff,
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     map[string]struct{}{testRootCompressEntry: {}},
			wantErr:      "missing from root go.sum",
		},
		{
			name:         "rejects orphaned removal without paired addition",
			diff:         "--- current/go.sum\n+++ tidy/go.sum\n-github.com/klauspost/compress v1.20.5 h1:old=\n",
			modReqs:      baseModReqs,
			importedMods: baseImported,
			rootReqs:     baseRootReqs,
			rootSums:     baseRootSums,
			wantErr:      "removed for github.com/klauspost/compress without replacement",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateTidyDiff(tc.diff, tc.modReqs, tc.importedMods, tc.rootReqs, tc.rootSums)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			}
		})
	}
}

func TestRunInputAndManifestErrors(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	err := Run(ctx, "", "", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "repository root")

	emptyDir := t.TempDir()
	err = Run(ctx, emptyDir, "go", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading root go.mod")

	require.NoError(t, os.WriteFile(filepath.Join(emptyDir, goModFileName), []byte("module m\n"), 0o600))
	err = Run(ctx, emptyDir, "go", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading root go.sum")

	repoRoot := findRepoRoot(t)
	err = Run(ctx, repoRoot, "definitely-missing-go-binary", []string{"examples/runtimeinfo/prometheus"})
	require.Error(t, err)

	fakeBin := filepath.Join(t.TempDir(), "fake-go")
	writeFakeGo := func(failCmd string) {
		script := "#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"$*\" == *\"" + failCmd + "\"* ]]; then echo 'boom' >&2; exit 1; fi\n"
		require.NoError(t, os.WriteFile(fakeBin, []byte(script), 0o755))
	}
	for _, tc := range []struct {
		failCmd string
		wantErr string
	}{
		{"mod verify", "go mod verify failed"},
		{"test -race", "go test -race failed"},
		{"run . -once", "smoke run failed"},
	} {
		writeFakeGo(tc.failCmd)
		err = Run(ctx, repoRoot, fakeBin, []string{"examples/runtimeinfo/prometheus"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), tc.wantErr)
	}
	writeFakeGo("run .")
	err = Run(ctx, repoRoot, fakeBin, []string{"examples/runtimeinfo/opentelemetry"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "smoke run failed")
}

func TestRunSimulatesRootGoModUpdateWithoutDriftBreakage(t *testing.T) {
	t.Parallel()
	repoRoot := findRepoRoot(t)
	ctx := t.Context()

	t.Run("current checkout passes with default modules", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, Run(ctx, repoRoot, "", nil))
	})

	t.Run("root go.mod bump on transitive test dep passes while real drift fails closed", func(t *testing.T) {
		t.Parallel()
		tmp := stageExampleTreeCopy(t, repoRoot)

		// Downgrade compress in temp root go.mod only (same scenario as PR #514 bumping root compress
		// without touching examples/runtimeinfo/prometheus/go.sum).
		rootModPath := filepath.Join(tmp, goModFileName)
		rootModData, err := os.ReadFile(rootModPath)
		require.NoError(t, err)
		updatedMod := strings.Replace(string(rootModData),
			"github.com/klauspost/compress v1.20.5",
			"github.com/klauspost/compress v1.20.4", 1)
		require.NotEqual(t, string(rootModData), updatedMod)
		require.NoError(t, os.WriteFile(rootModPath, []byte(updatedMod), 0o600))

		rootSumPath := filepath.Join(tmp, goSumFileName)
		rootSumData, err := os.ReadFile(rootSumPath)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(rootSumPath,
			append(rootSumData, []byte("\n"+testRootCompressEntry+"\n"+testRootCompressModEntry+"\n")...), 0o600))

		require.NoError(t, Run(ctx, tmp, "go", DefaultModules))

		// Real go.mod drift inside example must still fail closed.
		otelModPath := filepath.Join(tmp, "examples", "runtimeinfo", exampleOtelName, goModFileName)
		otelMod, err := os.ReadFile(otelModPath)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(otelModPath,
			append(otelMod, []byte("\nrequire github.com/beorn7/perks v1.0.1\n")...), 0o600))

		driftErr := Run(ctx, tmp, "go", []string{"examples/runtimeinfo/opentelemetry"})
		require.Error(t, driftErr)
		assert.Contains(t, driftErr.Error(), "real module drift")
	})

	t.Run("tampered example go.sum hash fails verify", func(t *testing.T) {
		t.Parallel()
		tmp := stageExampleTreeCopy(t, repoRoot)
		promSumPath := filepath.Join(tmp, "examples", "runtimeinfo", examplePromName, goSumFileName)
		promSum, err := os.ReadFile(promSumPath)
		require.NoError(t, err)
		tampered := strings.Replace(string(promSum),
			"github.com/beorn7/perks v1.0.1 h1:",
			"github.com/beorn7/perks v1.0.1 h1:TAMPERED", 1)
		require.NotEqual(t, string(promSum), tampered)
		require.NoError(t, os.WriteFile(promSumPath, []byte(tampered), 0o600))

		err = Run(ctx, tmp, "go", []string{"examples/runtimeinfo/prometheus"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "checksum mismatch")
	})
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func stageExampleTreeCopy(t *testing.T, repoRoot string) string {
	t.Helper()
	dst := t.TempDir()
	copyFile := func(rel string) {
		data, err := os.ReadFile(filepath.Join(repoRoot, rel))
		require.NoError(t, err)
		target := filepath.Join(dst, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o755))
		require.NoError(t, os.WriteFile(target, data, 0o600))
	}
	copyDir := func(relDir string) {
		root := filepath.Join(repoRoot, relDir)
		require.NoError(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			require.NoError(t, err)
			if d.IsDir() {
				return nil
			}
			rel, relErr := filepath.Rel(repoRoot, path)
			require.NoError(t, relErr)
			copyFile(rel)
			return nil
		}))
	}

	copyFile(goModFileName)
	copyFile(goSumFileName)
	copyDir("runtimeinfo")
	copyDir(filepath.Join("examples", "runtimeinfo", examplePromName))
	copyDir(filepath.Join("examples", "runtimeinfo", exampleOtelName))
	return dst
}

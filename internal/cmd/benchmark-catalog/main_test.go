package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/benchcatalog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunVerifyRepository(t *testing.T) {
	t.Parallel()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"verify", "--root", filepath.Join("..", "..", "..")}, &out, &errBuf)
	require.Equal(t, 0, code, errBuf.String())
	assert.Contains(t, out.String(), "benchmark-catalog: OK")
	assert.Empty(t, errBuf.String())
}

func TestRunRefreshSuccess(t *testing.T) {
	t.Parallel()

	var gotOpts benchcatalog.Options
	stubRefresh := func(_ context.Context, opts benchcatalog.Options) (*benchcatalog.Catalog, error) {
		gotOpts = opts
		return &benchcatalog.Catalog{
			SchemaVersion: benchcatalog.SchemaVersion,
			Runs:          make([]benchcatalog.Run, 6),
		}, nil
	}

	var out, errBuf bytes.Buffer
	code := runWith(
		context.Background(),
		[]string{"refresh", "--root", "/tmp/repo", "--archive-dir", "/tmp/archives"},
		&out,
		&errBuf,
		stubRefresh,
	)
	require.Equal(t, 0, code, errBuf.String())
	assert.Equal(t, "/tmp/repo", gotOpts.RepoRoot)
	assert.Equal(t, "/tmp/archives", gotOpts.ArchiveDir)
	assert.Contains(t, out.String(), "benchmark-catalog: refreshed 6 runs")
	assert.Empty(t, errBuf.String())
}

func TestRunUsageAndErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "no_args",
			args:    nil,
			wantErr: "usage: benchmark-catalog",
		},
		{
			name:    "unknown_subcommand",
			args:    []string{"bogus"},
			wantErr: `unknown subcommand "bogus"`,
		},
		{
			name:    "bad_flag",
			args:    []string{"verify", "--unknown-flag"},
			wantErr: "flag provided but not defined",
		},
		{
			name:    "extra_positional_arg",
			args:    []string{"verify", "extra"},
			wantErr: "usage: benchmark-catalog",
		},
		{
			name:    "verify_missing_root",
			args:    []string{"verify", "--root", filepath.Join(t.TempDir(), "missing")},
			wantErr: "benchmark-catalog verify failed",
		},
		{
			name:    "refresh_missing_root",
			args:    []string{"refresh", "--root", filepath.Join(t.TempDir(), "missing")},
			wantErr: "benchmark-catalog refresh failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, errBuf bytes.Buffer
			code := run(context.Background(), tc.args, &out, &errBuf)
			assert.Equal(t, 1, code)
			assert.Contains(t, errBuf.String(), tc.wantErr)
		})
	}
}

func TestMainCommand(t *testing.T) {
	if os.Getenv("MICROFAT_BENCH_CATALOG_HELPER") == "1" {
		os.Args = []string{"benchmark-catalog"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainCommand$")
	cmd.Env = append(os.Environ(), "MICROFAT_BENCH_CATALOG_HELPER=1")
	output, err := cmd.CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(output), "usage: benchmark-catalog")
}

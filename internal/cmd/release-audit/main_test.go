package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/benchmarks/process"
	"github.com/EpicBlackWolfZ/microfat/internal/releaseaudit"
	"github.com/stretchr/testify/require"
)

const (
	runCommand = "run"
	flagDist   = "--dist"
)

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("output failed") }

func TestCommandModes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, args := range [][]string{nil, {"unknown"}, {"validate-tag"}, {"validate-tag", "bad"}, {"metadata"},
		{"metadata", "bad", "missing", "missing"},
		{runCommand, "--unknown"}, {runCommand}, {runCommand, flagDist, "dist", "--output", "out", "extra"},
		{runCommand, flagDist, "dist", "--output", "out", "--version", "bad"},
		{"prepare-advisory"}, {"prepare-advisory", "--arch", "amd64"},
		{"verify-slsa"}, {"verify-slsa", "--unknown"}, {"verify-slsa", flagDist, "dist", "extra"}} {
		require.Error(t, run(ctx, args, io.Discard, nil))
	}
	require.NoError(t, run(ctx, []string{"validate-tag", "v0.2.5"}, io.Discard, nil))
	directory := t.TempDir()
	release := filepath.Join(directory, "release.json")
	source := filepath.Join(directory, "source.txt")
	args := []string{"metadata", "v0.2.4", release, source}
	require.Error(t, run(ctx, args, io.Discard, nil))
	require.NoError(t, os.WriteFile(release, []byte(`{"tagName":"v0.2.4","isDraft":false,"isImmutable":true,"publishedAt":"date"}`), 0o600))
	require.Error(t, run(ctx, args, io.Discard, nil))
	require.NoError(t, os.WriteFile(source, []byte("bad"), 0o600))
	require.Error(t, run(ctx, args, io.Discard, nil))
	require.NoError(t, os.WriteFile(source, []byte(strings.Repeat("a", 40)), 0o600))
	var output strings.Builder
	require.NoError(t, run(ctx, args, &output, nil))
	require.Contains(t, output.String(), "version=0.2.4\n")
	require.Error(t, run(ctx, args, brokenWriter{}, nil))
	args = []string{runCommand, flagDist, directory, "--output", filepath.Join(directory, "out"), "--version", "0.2.4",
		"--source", strings.Repeat("a", 40), "--arch", runtime.GOARCH}
	called := false
	require.ErrorContains(t, run(ctx, args, io.Discard, func(context.Context, process.Spec) (releaseaudit.Result, error) {
		called = true
		return releaseaudit.Result{}, errors.New("authentication rejected")
	}), "authentication rejected")
	require.True(t, called)

	slsaErr := run(ctx, []string{"verify-slsa", flagDist, directory, "--version", "0.5.0", "--source", strings.Repeat("a", 40)},
		io.Discard, nil)
	require.Error(t, slsaErr)
}

func TestPrepareAdvisoryRejectsUnauthenticatedRelease(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	output := filepath.Join(directory, "prepared")
	args := []string{"prepare-advisory", "--dist", directory, "--output", output, "--version", "0.3.1",
		"--source", strings.Repeat("a", 40)}
	calls := 0
	execute := func(_ context.Context, spec process.Spec) (releaseaudit.Result, error) {
		calls++
		require.Equal(t, "cosign", spec.Path)
		return releaseaudit.Result{ExitCode: 1, Stderr: "invalid signature"}, nil
	}
	require.ErrorContains(t, run(context.Background(), args, io.Discard, execute), "authenticating published assets")
	require.Equal(t, 1, calls)
	require.FileExists(t, filepath.Join(output, "commands.jsonl"))
	require.NoDirExists(t, filepath.Join(output, "amd64"))
	require.NoDirExists(t, filepath.Join(output, "arm64"))
}

func TestMain(t *testing.T) {
	if os.Getenv("MICROFAT_AUDIT_HELPER") == "1" {
		os.Args = []string{"release-audit"}
		main()
		return
	}
	t.Parallel()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMain$")
	cmd.Env = append(os.Environ(), "MICROFAT_AUDIT_HELPER=1")
	output, err := cmd.CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(output), "usage: release-audit")
}

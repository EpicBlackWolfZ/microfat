package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/licensecheck"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	flagRoot = "--root"
	flagJSON = "--json"
)

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, os.ErrInvalid }

func TestLicenseCheckCommand(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "..")

	var out, errBuf bytes.Buffer
	code := run(t.Context(), []string{flagRoot, root}, &out, &errBuf)
	require.Equal(t, 0, code, errBuf.String())
	assert.Contains(t, out.String(), "license-check OK:")
	assert.Contains(t, out.String(), "Apache-2.0, MIT")

	out.Reset()
	errBuf.Reset()
	code = run(t.Context(), []string{flagRoot, root, flagJSON}, &out, &errBuf)
	require.Equal(t, 0, code, errBuf.String())
	var report licensecheck.Report
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	assert.NotEmpty(t, report.Modules)
	assert.Empty(t, report.Findings)

	// Invalid invocations & broken writer fail cleanly with non-zero exit status.
	assert.Equal(t, 1, run(t.Context(), []string{flagRoot, root, flagJSON}, errWriter{}, &errBuf))
	assert.Equal(t, 1, run(t.Context(), []string{"--unknown"}, &out, &errBuf))
	assert.Equal(t, 1, run(t.Context(), []string{"extra"}, &out, &errBuf))
	assert.Equal(t, 1, run(t.Context(), []string{flagRoot, t.TempDir()}, &out, &errBuf))

	// Broken root license triggers findings non-zero exit.
	badRoot := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(badRoot, "rust"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(badRoot, "LICENSE"), []byte("empty custom"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(badRoot, "rust", "deny.toml"), []byte("[licenses]\nallow = [\"MIT\"]\n"), 0o600))
	assert.Equal(t, 1, run(t.Context(), []string{flagRoot, badRoot}, &out, &errBuf))
}

func TestMainInvocation(t *testing.T) {
	if os.Getenv("MICROFAT_LICENSE_CHECK_HELPER") == "1" {
		os.Args = []string{"license-check", "extra-positional"}
		main()
		return
	}
	t.Parallel()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMainInvocation$")
	cmd.Env = append(os.Environ(), "MICROFAT_LICENSE_CHECK_HELPER=1")
	out, err := cmd.CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(out), "usage: license-check")
}

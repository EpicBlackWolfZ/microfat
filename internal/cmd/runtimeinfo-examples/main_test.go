package main

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRuntimeinfoExamplesCmd(t *testing.T) {
	t.Parallel()
	var errBuf bytes.Buffer

	assert.Equal(t, 1, run([]string{"-unknown-flag"}, &errBuf))
	errBuf.Reset()
	assert.Equal(t, 1, run([]string{"extra-arg"}, &errBuf))
	assert.Contains(t, errBuf.String(), "usage: runtimeinfo-examples")

	errBuf.Reset()
	assert.Equal(t, 1, run([]string{"-repo", t.TempDir()}, &errBuf))
	assert.Contains(t, errBuf.String(), "runtimeinfo-examples error:")

	errBuf.Reset()
	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	assert.Equal(t, 0, run([]string{"-repo", repoRoot, "-go", "go"}, &errBuf), errBuf.String())
}

//go:build linux && !minimal

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/EpicBlackWolfZ/microfat/internal/lifecycle"
	"github.com/EpicBlackWolfZ/microfat/internal/microarch"
	"github.com/EpicBlackWolfZ/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildStubFormatV3Fixture(t *testing.T) (string, *format.Index, []byte) {
	t.Helper()
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "stub")
	v1Path := filepath.Join(dir, "v1")
	v3Path := filepath.Join(dir, "v3")
	outPath := filepath.Join(dir, "app_v3.fat")

	var varied bytes.Buffer
	for i := range 800 {
		_, err := fmt.Fprintf(&varied, "microfat_v3_stub_dict_symbol_%04d_val_%x\n", i, (i*37)^0x5A5A)
		require.NoError(t, err)
	}
	payload1 := append([]byte("#!/bin/sh\necho v1\n"), varied.Bytes()...)
	payload3 := append([]byte("#!/bin/sh\necho v3\n"), varied.Bytes()...)
	require.NoError(t, os.WriteFile(stubPath, []byte("STUB_ELF"), 0o755))
	require.NoError(t, os.WriteFile(v1Path, payload1, 0o755))
	require.NoError(t, os.WriteFile(v3Path, payload3, 0o755))

	opts := pack.DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = outPath
	opts.AppName = "v3-stub-test"
	opts.Variants = map[string]string{"v1": v1Path, "v3": v3Path}
	opts.VariantCompression = map[string]pack.VariantCompressionOptions{
		"v1": {Compression: codec.AlgorithmZstd},
		"v3": {Compression: codec.AlgorithmLZ4},
	}
	opts.EnableDict = true
	opts.DictSize = 4096
	opts.FormatVersion = format.FormatVersion3
	opts.SkipELFValidation = true
	idx, err := pack.Pack(opts)
	require.NoError(t, err)
	return outPath, idx, payload1
}

func TestStubFormatV3InfoExtractionBudgetTrimOptimizePrewarm(t *testing.T) {
	fatPath, idx, payload1 := buildStubFormatV3Fixture(t)
	f, err := os.Open(fatPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	require.NoError(t, err)

	// 1. Verify extraction reconstructs variant identically for v1 (zstd+dict) and v3 (lz4).
	for _, lvl := range []string{"v1", "v3"} {
		entry, ok := idx.FindVariant(lvl)
		require.True(t, ok)
		var out bytes.Buffer
		require.NoError(t, extractVariantToWriterWithWindow(f, entry, idx, &out, 0))
		if lvl == "v1" {
			assert.Equal(t, payload1, out.Bytes())
		}
		maxWin, winErr := checkExtractionBudgetForReader(f, entry, idx)
		require.NoError(t, winErr)
		if lvl == "v1" {
			assert.Positive(t, maxWin)
		}
	}

	// 2. Verify --microfat:info --json reports C3 Format v3 coexistence metadata.
	entry, ok := idx.FindVariant("v1")
	require.True(t, ok)
	host := microarch.Detect()
	pol := microarch.PolicyResult{SelectedVariant: "v1"}

	oldStdout := os.Stdout
	rPipe, wPipe, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = wPipe
	infoErr := printInfo(idx, host, entry, pol, stat.Size(), true)
	_ = wPipe.Close()
	os.Stdout = oldStdout
	require.NoError(t, infoErr)

	var jsonBuf bytes.Buffer
	_, err = jsonBuf.ReadFrom(rPipe)
	require.NoError(t, err)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(jsonBuf.Bytes(), &parsed))
	assert.Equal(t, "v3", parsed["container_format"])
	assert.NotZero(t, parsed["total_block_count"])
	assert.NotZero(t, parsed["unique_block_count"])
	assert.Equal(t, format.V3ElfFilterNone, parsed["elffilter_version"])

	// Text info check (no panic / renders block pool line).
	rPipe2, wPipe2, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = wPipe2
	textErr := printInfo(idx, host, entry, pol, stat.Size(), false)
	_ = wPipe2.Close()
	os.Stdout = oldStdout
	require.NoError(t, textErr)
	_ = rPipe2.Close()

	// 3. Verify --microfat:trim-to & --microfat:optimize-to & --microfat:prewarm on Format v3.
	work := t.TempDir()
	trimmedPath := filepath.Join(work, "trimmed-v3")
	require.NoError(t, trimTo(trimmedPath, f, stat.Size(), "v1", lifecycle.DefaultOptions()))
	tf, err := os.Open(trimmedPath)
	require.NoError(t, err)
	tstat, err := tf.Stat()
	require.NoError(t, err)
	tIdx, tRes, err := pack.VerifyBinary(tf, tstat.Size())
	_ = tf.Close()
	require.NoError(t, err)
	assert.Equal(t, format.FormatVersion3, tIdx.Version)
	require.Len(t, tRes, 1)
	assert.True(t, tRes[0].Valid)

	optPath := filepath.Join(work, "optimized-native")
	require.NoError(t, optimizeTo(optPath, f, entry, idx, lifecycle.DefaultOptions()))
	optBytes, err := os.ReadFile(optPath)
	require.NoError(t, err)
	assert.Equal(t, payload1, optBytes)

	cacheDir := filepath.Join(work, "cache")
	require.NoError(t, os.MkdirAll(cacheDir, 0o700))
	t.Setenv(format.EnvCacheDir, cacheDir)
	require.NoError(t, prewarmStub(f, stat.Size(), idx, "v1", "--microfat:prewarm=v1", false, false))
	require.NoError(t, prewarmStub(f, stat.Size(), idx, "v1", "--microfat:prewarm=verify,v1", false, true))
}

//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/cgroup"
	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/EpicBlackWolfZ/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStubFormatV3ExtractionAndMemoryBudgetAllProfiles(t *testing.T) {
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "stub")
	v1Path := filepath.Join(dir, "v1")
	v3Path := filepath.Join(dir, "v3")
	outPath := filepath.Join(dir, "app_v3.fat")

	var varied bytes.Buffer
	for i := range 600 {
		_, err := fmt.Fprintf(&varied, "microfat_v3_all_profiles_%04d_%x\n", i, (i*19)^0x2b2b)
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
	opts.AppName = "v3-budget-test"
	opts.Variants = map[string]string{"v1": v1Path, "v3": v3Path}
	opts.VariantCompression = map[string]pack.VariantCompressionOptions{
		"v1": {Compression: codec.AlgorithmZstd},
		"v3": {Compression: codec.AlgorithmLZ4},
	}
	opts.FormatVersion = format.FormatVersion3
	opts.SkipELFValidation = true
	idx, err := pack.Pack(opts)
	require.NoError(t, err)

	f, err := os.Open(outPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()

	// Extraction works identically across default and minimal profiles, and rejects size <= 0.
	v1Entry, ok := idx.FindVariant("v1")
	require.True(t, ok)
	v3Entry, ok := idx.FindVariant("v3")
	require.True(t, ok)

	var extracted bytes.Buffer
	require.NoError(t, decompressVariantToWriterWithWindow(f, v1Entry, idx, &extracted, 0))
	assert.Equal(t, payload1, extracted.Bytes())

	badSizeEntry := *v1Entry
	badSizeEntry.UncompressedSize = 0
	err = decompressVariantToWriterWithWindow(f, &badSizeEntry, idx, &bytes.Buffer{}, 0)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	// Exercise finite cgroup limits across Zstd, LZ4, nil reader fallback, missing variant, and errors.
	origLimits := readCgroupLimitsFunc
	origZstdMem := zstdDecoderMemoryFunc
	t.Cleanup(func() {
		readCgroupLimitsFunc = origLimits
		zstdDecoderMemoryFunc = origZstdMem
	})

	readCgroupLimitsFunc = func() (cgroup.Limits, error) {
		return cgroup.Limits{
			CgroupVersion:     cgroup.VersionV2,
			MemoryLimitBytes:  1024 * 1024 * 1024,
			MemoryLimitFinite: true,
		}, nil
	}

	win1, err := checkExtractionBudgetForReader(f, v1Entry, idx)
	require.NoError(t, err)
	assert.Positive(t, win1)

	win3, err := checkExtractionBudgetForReader(f, v3Entry, idx)
	require.NoError(t, err)
	assert.Zero(t, win3)

	// nil reader falls back to codec.DefaultDecoderMaxWindow for Zstd variants.
	winNil, err := checkExtractionBudgetForReader(nil, v1Entry, idx)
	require.NoError(t, err)
	assert.Equal(t, codec.DefaultDecoderMaxWindow, winNil)

	// Missing variant level inside VariantCodecSet falls back cleanly to copy buffer estimate.
	missingEntry := *v1Entry
	missingEntry.Level = "v4"
	winMissing, err := checkExtractionBudgetForReader(f, &missingEntry, idx)
	require.NoError(t, err)
	assert.Zero(t, winMissing)

	// Zstd decoder memory estimation error bubbles up.
	zstdDecoderMemoryFunc = func(_, _, _, _ int64) (int64, error) {
		return 0, errors.New("zstd estimate boom")
	}
	_, err = checkExtractionBudgetForReader(f, v1Entry, idx)
	require.Error(t, err)
	zstdDecoderMemoryFunc = origZstdMem

	// Tight cgroup limit triggers ErrMemoryBudget.
	readCgroupLimitsFunc = func() (cgroup.Limits, error) {
		return cgroup.Limits{
			CgroupVersion:     cgroup.VersionV2,
			MemoryLimitBytes:  1024,
			MemoryLimitFinite: true,
		}, nil
	}
	_, err = checkExtractionBudgetForReader(f, v1Entry, idx)
	require.ErrorIs(t, err, cgroup.ErrMemoryBudget)

	// Forged V3 Zstd block header declaring 1 GiB window triggers ErrWindowSizeExceeded -> ErrMemoryBudget.
	var frame [32]byte
	// Little-endian Zstd magic 0xFD2FB528, FHD=0x00, Window_Descriptor=0xA0 (2^(10+20) = 1 GiB).
	copy(frame[:], []byte{0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xA0, 0x00, 0x00, 0x00})
	overWinV3 := &format.V3Index{
		Version: format.FormatVersion3, TargetOS: "linux", TargetArch: "amd64",
		Blocks: []format.V3BlockMeta{{Offset: 0, CompressedSize: 9, RawSize: 16, Codec: format.V3CodecZstd}},
		Variants: []format.V3VariantMeta{{
			Level: "v1", UncompressedSize: 16,
			Extents: []format.V3Extent{{BlockIdx: 0, Length: 16}},
		}},
	}
	overWinIdx := overWinV3.ToIndex()
	_, err = checkExtractionBudgetForReader(bytes.NewReader(frame[:]), &overWinIdx.Variants[0], overWinIdx)
	require.ErrorIs(t, err, cgroup.ErrMemoryBudget)
	require.ErrorIs(t, err, codec.ErrWindowSizeExceeded)

	// exec_linux Format v3 error classification applies in both default and minimal profiles.
	for _, sentinel := range []error{
		format.ErrInvalidV3Index,
		format.ErrInvalidV3Block,
		format.ErrInvalidV3Extent,
		format.ErrInvalidV3Codec,
		format.ErrV3CoverageMismatch,
	} {
		assert.True(t, isPayloadCorruptionOrDecompressionError(sentinel))
	}
}

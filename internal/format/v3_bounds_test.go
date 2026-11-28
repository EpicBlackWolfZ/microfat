package format

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckV3TrailerAndIndexBounds(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name                            string
		totalSize, indexOffset, indexSz int64
		wantTrailerOff                  int64
		wantErr                         error
	}{
		{"valid_minimal", TrailerSize + 1, 0, 1, 1, nil},
		{"valid_v3_large_index", 2*V3MaxIndexSize + TrailerSize, V3MaxIndexSize, V3MaxIndexSize, 2 * V3MaxIndexSize, nil},
		{"too_small", TrailerSize - 1, 0, 0, 0, ErrInvalidV3Index},
		{"v3_negative_index_offset", 4096 + TrailerSize, -1, 10, 0, ErrInvalidV3Index},
		{"offset_beyond_trailer", 4096 + TrailerSize, 4096, 0, 0, ErrInvalidV3Index},
		{"non_positive_index_size", 4096 + TrailerSize, 3072, 0, 0, ErrInvalidV3Index},
		{"oversized_index", 2*V3MaxIndexSize + TrailerSize, V3MaxIndexSize - 1, V3MaxIndexSize + 1, 0, ErrInvalidV3Index},
		{"mismatched_trailer_gap", 4096 + TrailerSize, 3072, 512, 0, ErrInvalidV3Index},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := checkV3TrailerAndIndexBounds(tc.totalSize, tc.indexOffset, tc.indexSz, TrailerSize)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Zero(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.wantTrailerOff, got)
			}
		})
	}
}

func TestCheckV3DictionaryBounds(t *testing.T) {
	t.Parallel()

	const idxOff int64 = 2 * V3MaxDictionarySize

	for _, tc := range []struct {
		name                        string
		indexOff, dictOff, dictSize int64
		hasDict                     bool
		wantEnd                     int64
		wantErr                     error
	}{
		{"no_dict", idxOff, 0, 0, false, 0, nil},
		{"valid_dict", idxOff, 4096, V3MaxDictionarySize, true, 4096 + V3MaxDictionarySize, nil},
		{"negative_index_offset", -1, 0, 0, false, 0, ErrInvalidV3Index},
		{"no_dict_nonzero_size", idxOff, 0, 128, false, 0, ErrInvalidV3Index},
		{"negative_dict_offset", idxOff, -1, 128, true, 0, ErrInvalidV3Index},
		{"zero_dict_size", idxOff, 4096, 0, true, 0, ErrInvalidV3Index},
		{"oversized_dict", idxOff, 4096, V3MaxDictionarySize + 1, true, 0, ErrInvalidV3Index},
		{"dict_overflow_int64", idxOff, math.MaxInt64 - 16, 32, true, 0, ErrInvalidV3Index},
		{"dict_past_index", idxOff, idxOff - 10, 11, true, 0, ErrInvalidV3Index},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := checkV3DictionaryBounds(tc.indexOff, tc.dictOff, tc.dictSize, tc.hasDict)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Zero(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.wantEnd, got)
			}
		})
	}
}

func TestCheckV3BlockBounds(t *testing.T) {
	t.Parallel()

	const idxOff int64 = 16 * 1024 * 1024

	for _, tc := range []struct {
		name                  string
		indexOff, lastEnd     int64
		hasPrev               bool
		offset, compSz, rawSz int64
		codec                 uint8
		wantEnd               int64
		wantErr               error
	}{
		{"valid_zstd_first", idxOff, 0, false, 1024, 512, 4096, V3CodecZstd, 1536, nil},
		{"valid_none_exact", idxOff, 1536, true, 1536, 4096, 4096, V3CodecNone, 5632, nil},
		{"valid_lz4_after_gap", idxOff, 5632, true, 8192, 1024, V3MaxBlockRawSize, V3CodecLZ4, 9216, nil},
		{"v3_blk_negative_index_offset", -1, 0, false, 1024, 512, 4096, V3CodecZstd, 0, ErrInvalidV3Block},
		{"negative_offset", idxOff, 0, false, -1, 512, 4096, V3CodecZstd, 0, ErrInvalidV3Block},
		{"non_positive_compressed", idxOff, 0, false, 1024, 0, 4096, V3CodecZstd, 0, ErrInvalidV3Block},
		{"non_positive_raw", idxOff, 0, false, 1024, 512, 0, V3CodecZstd, 0, ErrInvalidV3Block},
		{"raw_exceeds_block_cap", idxOff, 0, false, 1024, 512, V3MaxBlockRawSize + 1, V3CodecZstd, 0, ErrInvalidV3Block},
		{"unsupported_codec", idxOff, 0, false, 1024, 512, 4096, V3CodecLZ4 + 1, 0, ErrInvalidV3Codec},
		{"none_size_mismatch", idxOff, 0, false, 1024, 512, 4096, V3CodecNone, 0, ErrInvalidV3Codec},
		{"overflow_int64", idxOff, 0, false, math.MaxInt64 - 10, 11, 4096, V3CodecZstd, 0, ErrInvalidV3Block},
		{"past_index_offset", idxOff, 0, false, idxOff - 10, 11, 4096, V3CodecZstd, 0, ErrInvalidV3Block},
		{"negative_last_end", idxOff, -1, true, 1024, 512, 4096, V3CodecZstd, 0, ErrInvalidV3Block},
		{"overlapping_block", idxOff, 2000, true, 1999, 512, 4096, V3CodecZstd, 0, ErrInvalidV3Block},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := checkV3BlockBounds(
				tc.indexOff, tc.lastEnd, tc.hasPrev, tc.offset, tc.compSz, tc.rawSz, tc.codec,
			)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Zero(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.wantEnd, got)
			}
		})
	}
}

func TestCheckV3ExtentStepAndCoverage(t *testing.T) {
	t.Parallel()

	const varSize int64 = 16384
	const overBlk = V3MaxBlockRawSize + 1

	for _, tc := range []struct {
		name                                   string
		blkIdx, blkCnt, varOff, expOff, length int64
		blkRawSz, uncompSz                     int64
		filtered                               bool
		machine                                uint16
		wantNext                               int64
		wantErr                                error
	}{
		{"valid_unfiltered", 0, 4, 0, 0, 4096, 4096, varSize, false, V3MachineNone, 4096, nil},
		{"valid_x86_filtered", 1, 4, 4096, 4096, 4096, 4096, varSize, true, V3MachineX86_64, 8192, nil},
		{"valid_arm64_filtered", 2, 4, 8192, 8192, 8192, 8192, varSize, true, V3MachineAArch64, varSize, nil},
		{"zero_blocks", 0, 0, 0, 0, 4096, 4096, varSize, false, V3MachineNone, 0, ErrInvalidV3Extent},
		{"block_idx_oob", 4, 4, 0, 0, 4096, 4096, varSize, false, V3MachineNone, 0, ErrInvalidV3Extent},
		{"length_mismatch", 0, 4, 0, 0, 4095, 4096, varSize, false, V3MachineNone, 0, ErrInvalidV3Extent},
		{"raw_exceeds_block_cap", 0, 4, 0, 0, overBlk, overBlk, V3MaxPayloadSize, false, V3MachineNone, 0, ErrInvalidV3Extent},
		{"oversized_payload", 0, 4, 0, 0, 4096, 4096, V3MaxPayloadSize + 1, false, V3MachineNone, 0, ErrInvalidV3Extent},
		{"non_contiguous_offset", 0, 4, 1, 0, 4096, 4096, varSize, false, V3MachineNone, 0, ErrInvalidV3Extent},
		{"negative_expected", 0, 4, -1, -1, 4096, 4096, varSize, false, V3MachineNone, 0, ErrInvalidV3Extent},
		{"exceeds_uncompressed_size", 0, 4, varSize - 10, varSize - 10, 4096, 4096, varSize, false, V3MachineNone, 0, ErrInvalidV3Extent},
		{"filtered_bad_machine", 0, 4, 0, 0, 4096, 4096, varSize, true, V3MachineNone, 0, ErrInvalidV3Extent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := checkV3ExtentStep(
				tc.blkIdx, tc.blkCnt, tc.varOff, tc.expOff, tc.length,
				tc.blkRawSz, tc.uncompSz, tc.filtered, tc.machine,
			)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Zero(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.wantNext, got)
			}
		})
	}

	require.NoError(t, checkV3VariantCoverage(varSize, varSize, 3))
	require.ErrorIs(t, checkV3VariantCoverage(0, 0, 1), ErrV3CoverageMismatch)
	require.ErrorIs(t, checkV3VariantCoverage(V3MaxPayloadSize+1, V3MaxPayloadSize+1, 1), ErrV3CoverageMismatch)
	require.ErrorIs(t, checkV3VariantCoverage(varSize, varSize, 0), ErrV3CoverageMismatch)
	require.ErrorIs(t, checkV3VariantCoverage(varSize, varSize, V3MaxExtentsPerVariant+1), ErrV3CoverageMismatch)
	require.ErrorIs(t, checkV3VariantCoverage(varSize-1, varSize, 3), ErrV3CoverageMismatch)
}

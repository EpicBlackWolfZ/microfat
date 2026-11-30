//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/EpicBlackWolfZ/microfat/internal/cgroup"
	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
)

var (
	zstdDecoderMemoryFunc = cgroup.ZstdDecoderMemory
	extractionMemoryFunc  = cgroup.ExtractionMemory
)

func checkExtractionBudget(entry *format.VariantEntry, idx *format.Index) error {
	_, err := checkExtractionBudgetForReader(nil, entry, idx)
	return err
}

func checkExtractionBudgetForReader(selfReader io.ReaderAt, entry *format.VariantEntry, idx *format.Index) (uint64, error) {
	if entry.UncompressedSize <= 0 || entry.UncompressedSize > format.MaxPayloadSize {
		return 0, format.ErrPayloadTooLarge
	}
	dictionary := int64(0)
	if idx != nil {
		dictionary = idx.DictionarySize
	}
	if dictionary < 0 || dictionary > format.MaxDictionarySize {
		return 0, format.ErrInvalidDictionary
	}

	isV3 := idx != nil && idx.Version == format.FormatVersion3 && idx.V3 != nil
	zstdWindow, err := resolveExtractionZstdWindow(selfReader, entry, idx, isV3)
	if err != nil {
		return 0, err
	}

	limits, err := readCgroupLimitsFunc()
	if err != nil || limits.CgroupVersion == cgroup.VersionUnknown {
		return zstdWindow, nil
	}
	limit, finite := limits.EffectiveMemoryLimit()
	if !finite || limit >= cgroup.UnlimitedCgroupV1MemoryThreshold {
		return zstdWindow, nil
	}

	decoder, err := estimateExtractionDecoderMemory(entry, idx, isV3, zstdWindow)
	if err != nil {
		return 0, err
	}
	estimate, err := extractionMemoryFunc(entry.UncompressedSize, dictionary, decoder, cgroup.DefaultMinHeadroomBytes)
	if err != nil {
		return 0, err
	}
	if estimate > limit {
		return 0, fmt.Errorf("%w: estimated extraction %d bytes exceeds cgroup ceiling %d", cgroup.ErrMemoryBudget, estimate, limit)
	}
	return zstdWindow, nil
}

func resolveExtractionZstdWindow(
	selfReader io.ReaderAt,
	entry *format.VariantEntry,
	idx *format.Index,
	isV3 bool,
) (uint64, error) {
	if isV3 {
		var zstdWindow uint64
		if selfReader != nil {
			win, winErr := format.InspectV3VariantZstdMaxWindow(selfReader, idx.V3, entry.Level)
			if errors.Is(winErr, codec.ErrWindowSizeExceeded) {
				return 0, fmt.Errorf("%w: %w", cgroup.ErrMemoryBudget, winErr)
			}
			if winErr == nil {
				zstdWindow = win
			}
		}
		codecs, cErr := format.VariantCodecSet(idx.V3, entry.Level)
		if cErr == nil && zstdWindow == 0 {
			for _, cByte := range codecs {
				if cByte == format.V3CodecZstd {
					return codec.DefaultDecoderMaxWindow, nil
				}
			}
		}
		return zstdWindow, nil
	}
	if entry.Compression != codec.AlgorithmZstd {
		return 0, nil
	}
	zstdWindow := codec.DefaultDecoderMaxWindow
	if selfReader != nil && entry.Offset >= 0 && entry.CompressedSize > 0 {
		win, winErr := codec.InspectZstdFrameWindow(selfReader, entry.Offset, entry.CompressedSize)
		if errors.Is(winErr, codec.ErrWindowSizeExceeded) {
			return 0, fmt.Errorf("%w: %w", cgroup.ErrMemoryBudget, winErr)
		}
		if winErr == nil {
			zstdWindow = win
		}
	}
	return zstdWindow, nil
}

func estimateZstdDecoderMem(zstdWindow uint64) (int64, error) {
	capped := min(zstdWindow, codec.DefaultDecoderMaxWindow)
	return zstdDecoderMemoryFunc(
		int64(capped), // #nosec G115 -- capped <= codec.DefaultDecoderMaxWindow
		int64(codec.DefaultDecoderMaxWindow),
		int64(codec.DefaultZstdDecoderOverhead),
		int64(codec.DefaultDecoderMaxMemory),
	)
}

func estimateExtractionDecoderMemory(
	entry *format.VariantEntry,
	idx *format.Index,
	isV3 bool,
	zstdWindow uint64,
) (int64, error) {
	// Decoder allowances combine verified sliding-window bounds (for Zstd) or codec scratch ceilings
	// with I/O copy buffers. They are estimates and cannot account for unrelated page pressure.
	const copyBuffer = int64(32 * 1024)
	const lz4Buffers = int64(12 * 1024 * 1024)
	if isV3 {
		return estimateV3ExtractionDecoderMemory(entry, idx, zstdWindow, copyBuffer, lz4Buffers)
	}
	switch entry.Compression {
	case codec.AlgorithmNone:
		return int64(codec.NoneCopyBufferSize), nil
	case codec.AlgorithmZstd:
		zstdMem, zErr := estimateZstdDecoderMem(zstdWindow)
		if zErr != nil {
			return 0, zErr
		}
		return copyBuffer + zstdMem, nil
	case codec.AlgorithmLZ4:
		return copyBuffer + lz4Buffers, nil
	default:
		return copyBuffer, nil
	}
}

func estimateV3ExtractionDecoderMemory(
	entry *format.VariantEntry,
	idx *format.Index,
	zstdWindow uint64,
	copyBuffer, lz4Buffers int64,
) (int64, error) {
	decoder := copyBuffer
	codecs, cErr := format.VariantCodecSet(idx.V3, entry.Level)
	if cErr != nil {
		return decoder, nil
	}
	var usedZstd, usedLZ4 bool
	for _, cByte := range codecs {
		if cByte == format.V3CodecZstd && !usedZstd {
			usedZstd = true
			zstdMem, zErr := estimateZstdDecoderMem(zstdWindow)
			if zErr != nil {
				return 0, zErr
			}
			decoder += zstdMem
		} else if cByte == format.V3CodecLZ4 && !usedLZ4 {
			usedLZ4 = true
			decoder += lz4Buffers
		}
	}
	return decoder, nil
}

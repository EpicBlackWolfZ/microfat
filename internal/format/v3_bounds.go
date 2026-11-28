package format

import (
	"errors"
	"math"
)

const (
	// FormatVersion3 identifies the block-deduplicated Format v3 binary container index.
	FormatVersion3 = 3

	// V3MaxIndexSize bounds the serialized Format v3 metadata table (16 MiB).
	V3MaxIndexSize int64 = 16 * 1024 * 1024

	// V3MaxPayloadSize bounds a single reconstructed variant ELF payload (1 GiB).
	V3MaxPayloadSize int64 = 1024 * 1024 * 1024

	// V3MaxDictionarySize bounds an optional shared Zstd block dictionary (1 MiB).
	V3MaxDictionarySize int64 = 1024 * 1024

	// V3MaxBlockRawSize bounds a single deduplicated Format v3 block (4 MiB).
	V3MaxBlockRawSize int64 = 4 * 1024 * 1024

	// V3MaxBlocks bounds the total number of unique blocks in a Format v3 pool.
	V3MaxBlocks int64 = 65536

	// V3MaxVariants bounds the number of variant entries in a Format v3 index.
	V3MaxVariants int64 = 32

	// V3MaxExtentsPerVariant bounds the extent count per variant in a Format v3 index.
	V3MaxExtentsPerVariant int64 = 65536

	// V3CodecNone stores uncompressed block bytes (CompressedSize == RawSize).
	V3CodecNone uint8 = 0
	// V3CodecZstd stores Zstandard-compressed block bytes.
	V3CodecZstd uint8 = 1
	// V3CodecLZ4 stores LZ4-compressed block bytes.
	V3CodecLZ4 uint8 = 2

	// V3MachineNone designates an unfiltered/architecture-neutral binary container.
	V3MachineNone uint16 = 0
	// V3MachineX86_64 matches ELF EM_X86_64 for chunk-local BCJ+RIP unfiltering.
	V3MachineX86_64 uint16 = 62
	// V3MachineAArch64 matches ELF EM_AARCH64 for chunk-local BL/B/ADRP unfiltering.
	V3MachineAArch64 uint16 = 183
)

// Format v3 structural and bounds error sentinels.
var (
	ErrInvalidV3Index     = errors.New("invalid format v3 index or trailer bounds")
	ErrInvalidV3Block     = errors.New("invalid format v3 block offset or size")
	ErrInvalidV3Extent    = errors.New("invalid format v3 extent mapping")
	ErrInvalidV3Codec     = errors.New("unsupported format v3 block codec")
	ErrV3CoverageMismatch = errors.New("format v3 variant extents do not match uncompressed size")
)

/*@
ghost
decreases
pure func v3TrailerBoundsValid(totalSize, indexOffset, indexSize, trailerSize int64) bool {
	return trailerSize <= totalSize &&
		0 <= indexOffset &&
		integer(indexOffset) < integer(totalSize)-integer(trailerSize) &&
		0 < indexSize &&
		indexSize <= V3MaxIndexSize &&
		integer(indexOffset)+integer(indexSize) == integer(totalSize)-integer(trailerSize)
}

ghost
decreases
pure func v3DictBoundsValid(indexOffset, dictOffset, dictSize int64, hasDict bool) bool {
	return 0 <= indexOffset &&
		(hasDict ?
			(0 <= dictOffset &&
				0 < dictSize &&
				dictSize <= V3MaxDictionarySize &&
				integer(dictOffset)+integer(dictSize) <= math.MaxInt64 &&
				integer(dictOffset)+integer(dictSize) <= integer(indexOffset)) :
			dictSize == 0)
}

ghost
decreases
pure func v3CodecAllowed(codec uint8, compressedSize, rawSize int64) bool {
	return codec <= V3CodecLZ4 && (codec != V3CodecNone || compressedSize == rawSize)
}

ghost
decreases
pure func v3BlockBoundsValid(
	indexOffset, lastEnd int64,
	hasPrev bool,
	offset, compressedSize, rawSize int64,
	codec uint8,
) bool {
	return 0 <= indexOffset &&
		0 <= offset &&
		0 < compressedSize &&
		0 < rawSize &&
		rawSize <= V3MaxBlockRawSize &&
		v3CodecAllowed(codec, compressedSize, rawSize) &&
		integer(offset)+integer(compressedSize) <= math.MaxInt64 &&
		integer(offset)+integer(compressedSize) <= integer(indexOffset) &&
		(!hasPrev || (0 <= lastEnd && lastEnd <= offset))
}

ghost
decreases
pure func v3ExtentStepValid(
	blockIdx, blockCount, variantOffset, expOff, length, blkRaw, uncomp int64,
	filtered bool,
	machine uint16,
) bool {
	return 0 < blockCount &&
		0 <= blockIdx && blockIdx < blockCount &&
		0 < blkRaw && blkRaw <= V3MaxBlockRawSize &&
		length == blkRaw &&
		0 < uncomp && uncomp <= V3MaxPayloadSize &&
		0 <= expOff &&
		variantOffset == expOff &&
		integer(variantOffset)+integer(length) <= math.MaxInt64 &&
		integer(variantOffset)+integer(length) <= integer(uncomp) &&
		(!filtered || machine == V3MachineX86_64 || machine == V3MachineAArch64)
}

ghost
decreases
pure func v3CoverageValid(finalOffset, uncompressedSize, extentCount int64) bool {
	return 0 < uncompressedSize && uncompressedSize <= V3MaxPayloadSize &&
		0 < extentCount && extentCount <= V3MaxExtentsPerVariant &&
		finalOffset == uncompressedSize
}
@*/

// checkV3TrailerAndIndexBounds validates Format v3 EOF trailer offset and index bounds without overflow.
/*@
requires ErrInvalidV3Index != nil && isComparable(ErrInvalidV3Index)
requires trailerSize > 0
ensures (err == nil) == v3TrailerBoundsValid(totalSize, indexOffset, indexSize, trailerSize)
ensures err == nil ==> integer(trailerOffset) == integer(totalSize)-integer(trailerSize)
ensures err == nil ==> 0 <= indexOffset && indexOffset < trailerOffset && 0 < indexSize && indexSize <= V3MaxIndexSize
ensures err != nil ==> trailerOffset == 0 && isComparable(err) && err == ErrInvalidV3Index
decreases
@*/
func checkV3TrailerAndIndexBounds(totalSize, indexOffset, indexSize, trailerSize int64) (
	/*@ trailerOffset @*/ int64,
	/*@ err @*/ error,
) {
	if totalSize < trailerSize {
		return 0, ErrInvalidV3Index
	}
	trailerOffset := totalSize - trailerSize
	if indexOffset < 0 || indexOffset >= trailerOffset {
		return 0, ErrInvalidV3Index
	}
	if indexSize <= 0 || indexSize > V3MaxIndexSize || indexSize != trailerOffset-indexOffset {
		return 0, ErrInvalidV3Index
	}
	return trailerOffset, nil
}

// checkV3DictionaryBounds validates Format v3 optional shared dictionary bounds without integer overflow.
/*@
requires ErrInvalidV3Index != nil && isComparable(ErrInvalidV3Index)
ensures (err == nil) == v3DictBoundsValid(indexOffset, dictOffset, dictSize, hasDict)
ensures err == nil && hasDict ==> 0 < dictEnd && dictEnd <= indexOffset && integer(dictEnd) == integer(dictOffset)+integer(dictSize)
ensures err == nil && !hasDict ==> dictEnd == 0
ensures err != nil ==> dictEnd == 0 && isComparable(err) && err == ErrInvalidV3Index
decreases
@*/
func checkV3DictionaryBounds(indexOffset, dictOffset, dictSize int64, hasDict bool) (
	/*@ dictEnd @*/ int64,
	/*@ err @*/ error,
) {
	if indexOffset < 0 {
		return 0, ErrInvalidV3Index
	}
	if !hasDict {
		if dictSize != 0 {
			return 0, ErrInvalidV3Index
		}
		return 0, nil
	}
	if dictOffset < 0 || dictSize <= 0 || dictSize > V3MaxDictionarySize {
		return 0, ErrInvalidV3Index
	}
	if dictOffset > indexOffset || dictSize > math.MaxInt64-dictOffset || dictSize > indexOffset-dictOffset {
		return 0, ErrInvalidV3Index
	}
	return dictOffset + dictSize, nil
}

// checkV3BlockBounds validates a Format v3 pool block offset, codec enum, raw cap, and monotonicity.
/*@
requires ErrInvalidV3Block != nil && isComparable(ErrInvalidV3Block)
requires ErrInvalidV3Codec != nil && isComparable(ErrInvalidV3Codec)
ensures (err == nil) == v3BlockBoundsValid(indexOffset, lastEnd, hasPrev, offset, compressedSize, rawSize, codec)
ensures err == nil ==> 0 < nextEnd && nextEnd <= indexOffset && integer(nextEnd) == integer(offset)+integer(compressedSize)
ensures err == nil && hasPrev ==> lastEnd <= offset
ensures err != nil ==> nextEnd == 0 && isComparable(err) && (err == ErrInvalidV3Block || err == ErrInvalidV3Codec)
decreases
@*/
func checkV3BlockBounds(
	indexOffset, lastEnd int64,
	hasPrev bool,
	offset, compressedSize, rawSize int64,
	codec uint8,
) (
	/*@ nextEnd @*/ int64,
	/*@ err @*/ error,
) {
	if indexOffset < 0 || offset < 0 || compressedSize <= 0 || rawSize <= 0 || rawSize > V3MaxBlockRawSize {
		return 0, ErrInvalidV3Block
	}
	if codec > V3CodecLZ4 || (codec == V3CodecNone && compressedSize != rawSize) {
		return 0, ErrInvalidV3Codec
	}
	if offset > indexOffset || compressedSize > math.MaxInt64-offset || compressedSize > indexOffset-offset {
		return 0, ErrInvalidV3Block
	}
	if hasPrev && (lastEnd < 0 || offset < lastEnd) {
		return 0, ErrInvalidV3Block
	}
	return offset + compressedSize, nil
}

// checkV3ExtentStep validates a single Format v3 variant extent and returns the updated reconstructed offset.
/*@
requires ErrInvalidV3Extent != nil && isComparable(ErrInvalidV3Extent)
ensures (err == nil) == v3ExtentStepValid(blockIdx, blockCount, variantOffset, expOff, length, blkRaw, uncomp, filtered, machine)
ensures err == nil ==> integer(nextExpected) == integer(variantOffset)+integer(length) && nextExpected <= uncomp
ensures err != nil ==> nextExpected == 0 && isComparable(err) && err == ErrInvalidV3Extent
decreases
@*/
func checkV3ExtentStep(
	blockIdx, blockCount, variantOffset, expOff, length, blkRaw, uncomp int64,
	filtered bool,
	machine uint16,
) (
	/*@ nextExpected @*/ int64,
	/*@ err @*/ error,
) {
	if blockCount <= 0 || blockIdx < 0 || blockIdx >= blockCount {
		return 0, ErrInvalidV3Extent
	}
	if blkRaw <= 0 || blkRaw > V3MaxBlockRawSize || length != blkRaw {
		return 0, ErrInvalidV3Extent
	}
	if uncomp <= 0 || uncomp > V3MaxPayloadSize {
		return 0, ErrInvalidV3Extent
	}
	if expOff < 0 || variantOffset != expOff {
		return 0, ErrInvalidV3Extent
	}
	if variantOffset > uncomp || length > math.MaxInt64-variantOffset || length > uncomp-variantOffset {
		return 0, ErrInvalidV3Extent
	}
	if filtered && machine != V3MachineX86_64 && machine != V3MachineAArch64 {
		return 0, ErrInvalidV3Extent
	}
	return variantOffset + length, nil
}

// checkV3VariantCoverage verifies final contiguous variant reconstruction matches declared UncompressedSize.
/*@
requires ErrV3CoverageMismatch != nil && isComparable(ErrV3CoverageMismatch)
ensures (err == nil) == v3CoverageValid(finalOffset, uncompressedSize, extentCount)
ensures err != nil ==> isComparable(err) && err == ErrV3CoverageMismatch
decreases
@*/
func checkV3VariantCoverage(finalOffset, uncompressedSize, extentCount int64) /*@ (err @*/ error /*@ ) @*/ {
	if uncompressedSize <= 0 || uncompressedSize > V3MaxPayloadSize {
		return ErrV3CoverageMismatch
	}
	if extentCount <= 0 || extentCount > V3MaxExtentsPerVariant || finalOffset != uncompressedSize {
		return ErrV3CoverageMismatch
	}
	return nil
}

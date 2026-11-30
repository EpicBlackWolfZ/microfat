package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
)

// ReadVerifiedV3Dictionary reads and verifies the optional Format v3 shared Zstd dictionary.
func ReadVerifiedV3Dictionary(r io.ReaderAt, v3 *V3Index) ([]byte, error) {
	if v3 == nil || !v3.HasDict || v3.DictSize == 0 {
		return nil, nil
	}
	if r == nil {
		return nil, fmt.Errorf("%w: nil reader for dictionary", ErrInvalidDictionary)
	}
	if int64(v3.DictSize) > V3MaxDictionarySize || v3.DictOffset > math.MaxInt64 {
		return nil, fmt.Errorf("%w: dictionary size %d or offset %d out of bounds",
			ErrInvalidDictionary, v3.DictSize, v3.DictOffset)
	}
	dictBytes := make([]byte, v3.DictSize)
	// #nosec G115 -- checked <= math.MaxInt64 above
	if _, err := r.ReadAt(dictBytes, int64(v3.DictOffset)); err != nil {
		return nil, fmt.Errorf("reading shared dictionary: %w", err)
	}
	actual := sha256.Sum256(dictBytes)
	if !bytes.Equal(actual[:], v3.DictSHA256[:]) {
		return nil, fmt.Errorf("%w: expected %s, got %s",
			ErrDictionaryCorrupted,
			hex.EncodeToString(v3.DictSHA256[:]),
			hex.EncodeToString(actual[:]))
	}
	return dictBytes, nil
}

// InspectV3VariantZstdMaxWindow inspects unique Zstd blocks referenced by level and enforces window caps.
func InspectV3VariantZstdMaxWindow(r io.ReaderAt, v3 *V3Index, level string) (uint64, error) {
	if r == nil || v3 == nil {
		return 0, ErrInvalidV3Index
	}
	variant, found := v3.FindVariant(level)
	if !found {
		return 0, fmt.Errorf("%w: variant %q not found", ErrInvalidVariant, level)
	}
	var maxWin uint64
	seen := make(map[uint32]struct{}, len(variant.Extents))
	for _, ext := range variant.Extents {
		if int(ext.BlockIdx) >= len(v3.Blocks) {
			return 0, ErrInvalidV3Extent
		}
		if _, dup := seen[ext.BlockIdx]; dup {
			continue
		}
		seen[ext.BlockIdx] = struct{}{}
		blk := v3.Blocks[ext.BlockIdx]
		if blk.Codec != V3CodecZstd {
			continue
		}
		if blk.Offset > math.MaxInt64 {
			return 0, ErrInvalidV3Block
		}
		// #nosec G115 -- checked <= math.MaxInt64 above
		win, err := codec.InspectZstdFrameWindow(r, int64(blk.Offset), int64(blk.CompressedSize))
		if err != nil {
			return win, err
		}
		if win > maxWin {
			maxWin = win
		}
	}
	return maxWin, nil
}

// VariantCodecSet returns the distinct codec enums referenced by a Format v3 variant.
func VariantCodecSet(v3 *V3Index, level string) ([]uint8, error) {
	if v3 == nil {
		return nil, ErrInvalidV3Index
	}
	variant, found := v3.FindVariant(level)
	if !found {
		return nil, fmt.Errorf("%w: variant %q not found", ErrInvalidVariant, level)
	}
	var codecs []uint8
	var seen [V3CodecLZ4 + 1]bool
	for _, ext := range variant.Extents {
		if int(ext.BlockIdx) >= len(v3.Blocks) {
			return nil, ErrInvalidV3Extent
		}
		c := v3.Blocks[ext.BlockIdx].Codec
		if c > V3CodecLZ4 {
			return nil, ErrInvalidV3Codec
		}
		if !seen[c] {
			seen[c] = true
			codecs = append(codecs, c)
		}
	}
	return codecs, nil
}

// ReconstructV3Variant streams, verifies per-block SHA-256 hashes, unfilters, and verifies the
// full reconstructed variant payload against OrigSHA256.
func ReconstructV3Variant(
	r io.ReaderAt,
	v3 *V3Index,
	level string,
	w io.Writer,
	dict []byte,
	maxWindow uint64,
) error {
	if r == nil || v3 == nil || w == nil {
		return ErrInvalidV3Index
	}
	variant, found := v3.FindVariant(level)
	if !found {
		return fmt.Errorf("%w: variant %q not found", ErrInvalidVariant, level)
	}

	var err error
	if v3.HasDict && len(dict) == 0 {
		dict, err = ReadVerifiedV3Dictionary(r, v3)
		if err != nil {
			return err
		}
	}

	var maxRaw uint32
	for _, ext := range variant.Extents {
		if int(ext.BlockIdx) >= len(v3.Blocks) {
			return ErrInvalidV3Extent
		}
		if blkRaw := v3.Blocks[ext.BlockIdx].RawSize; blkRaw > maxRaw {
			maxRaw = blkRaw
		}
	}
	if int64(maxRaw) > V3MaxBlockRawSize {
		return ErrInvalidV3Block
	}

	var blockBuf bytes.Buffer
	blockBuf.Grow(int(maxRaw))
	origHasher := sha256.New()
	out := io.MultiWriter(w, origHasher)

	var emitted uint64
	for ei, ext := range variant.Extents {
		blk := v3.Blocks[ext.BlockIdx]
		if blk.Offset > math.MaxInt64 {
			return ErrInvalidV3Block
		}
		codecName, cErr := V3CodecName(blk.Codec)
		if cErr != nil {
			return cErr
		}
		c, lookupErr := codec.Get(codecName)
		if lookupErr != nil {
			return fmt.Errorf("lookup codec %q for block %d: %w", codecName, ext.BlockIdx, lookupErr)
		}

		blockBuf.Reset()
		// #nosec G115 -- blk.Offset checked <= math.MaxInt64 and compressedSize is uint32
		sec := io.NewSectionReader(r, int64(blk.Offset), int64(blk.CompressedSize))
		if dErr := codec.DecompressWithOptionalDictAndWindow(c, &blockBuf, sec, int64(blk.RawSize), dict, maxWindow); dErr != nil {
			return fmt.Errorf("decompressing block %d (extent %d): %w", ext.BlockIdx, ei, dErr)
		}
		raw := blockBuf.Bytes()
		if uint32(len(raw)) != blk.RawSize { // #nosec G115 -- bounded by V3MaxBlockRawSize
			return fmt.Errorf("%w: block %d raw length %d != %d", codec.ErrSizeMismatch, ext.BlockIdx, len(raw), blk.RawSize)
		}
		blkSum := sha256.Sum256(raw)
		if !bytes.Equal(blkSum[:], blk.SHA256[:]) {
			return fmt.Errorf("%w: block %d expected %s, got %s",
				ErrPayloadCorrupted,
				ext.BlockIdx,
				hex.EncodeToString(blk.SHA256[:]),
				hex.EncodeToString(blkSum[:]))
		}
		if ext.Filtered {
			if fErr := ApplyExtentFilterInPlace(raw, v3.Machine, ext.FilterBasePos, false); fErr != nil {
				return fmt.Errorf("unfiltering extent %d: %w", ei, fErr)
			}
		}
		if _, wErr := out.Write(raw); wErr != nil {
			return wErr
		}
		emitted += uint64(len(raw))
	}

	if emitted != variant.UncompressedSize {
		return fmt.Errorf("%w: emitted %d bytes, expected %d", ErrV3CoverageMismatch, emitted, variant.UncompressedSize)
	}
	var sum [HashLen]byte
	origSum := origHasher.Sum(sum[:0])
	if !bytes.Equal(origSum, variant.OrigSHA256[:]) {
		return fmt.Errorf("%w: variant %s expected %s, got %s",
			ErrPayloadCorrupted,
			variant.Level,
			hex.EncodeToString(variant.OrigSHA256[:]),
			hex.EncodeToString(origSum))
	}
	return nil
}

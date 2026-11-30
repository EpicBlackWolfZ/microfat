//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
)

// extractHashStartedFunc observes the streaming SHA-256 pass used by sealed
// memfd extraction. Cold cache materialization owns its hash in internal/cache.
var extractHashStartedFunc func()

// decompressVariantToWriter validates optional shared-dictionary metadata and checksums, checks
// variant bounds and checksum format, and streams the decompressed payload into w without wrapping
// w in an extra SHA-256 pass. Callers MUST either wrap w in a streaming SHA-256 check (memfd via
// extractVariantToWriter) or delegate to cache.MaterializeAndOpenVariantAtFDWithOpener (cold cache).
func decompressVariantToWriter(selfFile *os.File, entry *format.VariantEntry, idx *format.Index, w io.Writer) error {
	return decompressVariantToWriterWithWindow(selfFile, entry, idx, w, 0)
}

func decompressVariantToWriterWithWindow(
	selfFile *os.File,
	entry *format.VariantEntry,
	idx *format.Index,
	w io.Writer,
	zstdMaxWindow uint64,
) error {
	if idx != nil && idx.Version == format.FormatVersion3 && idx.V3 != nil {
		if entry.UncompressedSize <= 0 || entry.UncompressedSize > format.V3MaxPayloadSize {
			return fmt.Errorf("%w: variant %s uncompressed size %d invalid", format.ErrPayloadTooLarge, entry.Level, entry.UncompressedSize)
		}
		return format.ReconstructV3Variant(selfFile, idx.V3, entry.Level, w, nil, zstdMaxWindow)
	}
	var dictBytes []byte
	if idx != nil && idx.DictionarySize > 0 {
		if idx.DictionarySize > format.MaxDictionarySize || idx.DictionaryOffset < 0 {
			return fmt.Errorf("%w: dictionary size %d or offset %d out of bounds",
				format.ErrInvalidDictionary, idx.DictionarySize, idx.DictionaryOffset)
		}
		if idx.DictionarySHA256 == "" || !format.ValidateChecksum(idx.DictionarySHA256) {
			return fmt.Errorf("%w: dictionary missing or invalid sha256 checksum", format.ErrInvalidChecksum)
		}
		dictBytes = make([]byte, idx.DictionarySize)
		if _, err := selfFile.ReadAt(dictBytes, idx.DictionaryOffset); err != nil {
			return fmt.Errorf("reading shared dictionary: %w", err)
		}
		h := sha256.Sum256(dictBytes)
		var dictHex [sha256HexDigestLen]byte
		hex.Encode(dictHex[:], h[:])
		if string(dictHex[:]) != idx.DictionarySHA256 {
			return fmt.Errorf("%w: expected %s, got %s", format.ErrDictionaryCorrupted, idx.DictionarySHA256, string(dictHex[:]))
		}
	}

	if entry.UncompressedSize <= 0 || entry.UncompressedSize > format.MaxPayloadSize {
		return fmt.Errorf("%w: variant %s uncompressed size %d invalid", format.ErrPayloadTooLarge, entry.Level, entry.UncompressedSize)
	}
	if entry.SHA256 == "" || !format.ValidateChecksum(entry.SHA256) {
		return fmt.Errorf("%w: variant %s missing or invalid sha256 checksum", format.ErrInvalidChecksum, entry.Level)
	}

	c, err := codec.Get(entry.Compression)
	if err != nil {
		return fmt.Errorf("lookup codec %q for variant %s: %w", entry.Compression, entry.Level, err)
	}

	secReader := io.NewSectionReader(selfFile, entry.Offset, entry.CompressedSize)
	if err := codec.DecompressWithOptionalDictAndWindow(c, w, secReader, entry.UncompressedSize, dictBytes, zstdMaxWindow); err != nil {
		return fmt.Errorf("decompressing variant payload: %w", err)
	}

	return nil
}

// extractVariantToWriter seeks to the variant offset and streams decompressed bytes to w,
// verifying the payload SHA-256 digest concurrently during decompression.
func extractVariantToWriter(selfFile *os.File, entry *format.VariantEntry, idx *format.Index, w io.Writer) error {
	return extractVariantToWriterWithWindow(selfFile, entry, idx, w, 0)
}

func extractVariantToWriterWithWindow(
	selfFile *os.File,
	entry *format.VariantEntry,
	idx *format.Index,
	w io.Writer,
	zstdMaxWindow uint64,
) error {
	hasher := sha256.New()
	if extractHashStartedFunc != nil {
		extractHashStartedFunc()
	}
	mw := io.MultiWriter(w, hasher)
	if err := decompressVariantToWriterWithWindow(selfFile, entry, idx, mw, zstdMaxWindow); err != nil {
		return err
	}

	var sum [sha256.Size]byte
	var hexBuf [sha256HexDigestLen]byte
	hex.Encode(hexBuf[:], hasher.Sum(sum[:0]))
	if string(hexBuf[:]) != entry.SHA256 {
		return fmt.Errorf("%w: expected %s, got %s", format.ErrPayloadCorrupted, entry.SHA256, string(hexBuf[:]))
	}

	return nil
}

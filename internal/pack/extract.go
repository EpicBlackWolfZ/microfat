package pack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
)

func extractVariantWithDict(
	r io.ReaderAt,
	idx *format.Index,
	entry format.VariantEntry,
	dictBytes []byte,
	w io.Writer,
) error {
	if !format.ValidateChecksum(entry.SHA256) {
		return fmt.Errorf("%w: invalid checksum for variant %s", format.ErrInvalidChecksum, entry.Level)
	}
	if entry.UncompressedSize <= 0 || entry.UncompressedSize > format.MaxPayloadSize {
		return fmt.Errorf("%w: invalid uncompressed size %d for variant %s",
			format.ErrPayloadTooLarge, entry.UncompressedSize, entry.Level)
	}

	if idx.Version == format.FormatVersion3 && idx.V3 != nil {
		return format.ReconstructV3Variant(r, idx.V3, entry.Level, w, dictBytes, 0)
	}

	c, err := codec.Get(entry.Compression)
	if err != nil {
		return fmt.Errorf("lookup codec %q for variant %s: %w", entry.Compression, entry.Level, err)
	}

	hasher := sha256.New()
	mw := io.MultiWriter(w, hasher)
	secReader := io.NewSectionReader(r, entry.Offset, entry.CompressedSize)
	if err := codec.DecompressWithOptionalDict(c, mw, secReader, entry.UncompressedSize, dictBytes); err != nil {
		return fmt.Errorf("decompressing variant %s: %w", entry.Level, err)
	}

	actual := hex.EncodeToString(hasher.Sum(nil))
	expected := strings.ToLower(entry.SHA256)
	if actual != expected {
		return fmt.Errorf("%w: variant %s expected %s, got %s", ErrChecksumMismatch, entry.Level, expected, actual)
	}
	return nil
}

// ExtractVariant decompresses (or reconstructs for Format v3) and SHA-256-verifies
// the requested embedded variant into w without modifying the source fat binary.
func ExtractVariant(r io.ReaderAt, totalSize int64, level string, w io.Writer) (*format.Index, format.VariantEntry, error) {
	idx, err := format.ReadTrailerAndIndex(r, totalSize)
	if err != nil {
		return nil, format.VariantEntry{}, fmt.Errorf("reading index: %w", err)
	}

	entry, found := idx.FindVariant(level)
	if !found {
		return nil, format.VariantEntry{}, fmt.Errorf("variant level %q not found in binary manifest", level)
	}

	dictBytes, err := readVerifiedDictionary(r, idx)
	if err != nil {
		return nil, format.VariantEntry{}, err
	}

	if err := extractVariantWithDict(r, idx, *entry, dictBytes, w); err != nil {
		return nil, format.VariantEntry{}, err
	}
	return idx, *entry, nil
}

// ExtractVariantBytes fully extracts and SHA-256-verifies the requested embedded variant
// before returning its bytes, ensuring callers (such as stdout pipes) never observe partial or unverified output.
func ExtractVariantBytes(r io.ReaderAt, totalSize int64, level string) (*format.Index, format.VariantEntry, []byte, error) {
	var buf bytes.Buffer
	idx, entry, err := ExtractVariant(r, totalSize, level, &buf)
	if err != nil {
		return nil, format.VariantEntry{}, nil, err
	}
	return idx, entry, buf.Bytes(), nil
}

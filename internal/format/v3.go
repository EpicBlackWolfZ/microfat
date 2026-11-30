package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/microarch"
)

const (
	// IndexMagicV3 is the 4-byte magic signature at the start of Format v3 binary indices.
	IndexMagicV3 = "\x00\xFAM3"

	// V3FlagHasDict indicates an embedded shared Zstd dictionary precedes the block pool.
	V3FlagHasDict uint8 = 0x01

	// V3VariantFlagFiltered indicates at least one extent in the variant uses ISA filtering.
	V3VariantFlagFiltered uint8 = 0x01

	// V3ExtentFlagFiltered indicates an extent requires inverse ISA filtering after block decode.
	V3ExtentFlagFiltered uint8 = 0x01

	// V3BlockMetaWireSize is the canonical serialized byte width of one V3BlockMeta entry.
	V3BlockMetaWireSize = 49

	v3U16Len       = 2
	v3U32Len       = 4
	v3U64Len       = 8
	v3ExecRangeLen = 16
	v3MinExtentLen = 17
	v3MaxUint8     = 255
	v3MaxUint16    = 65535
	v3DictHdrLen   = 48
	v3HeaderMinLen = 4 + 2 + 2 + 1 + 1 + 8 + 2 + 1
	v3MixedCodec   = "mixed"
)

// V3BlockMeta describes one unique content-addressed block frame in the Format v3 pool.
type V3BlockMeta struct {
	Offset         uint64
	CompressedSize uint32
	RawSize        uint32
	Codec          uint8
	SHA256         [HashLen]byte
}

// V3Extent maps a block pool entry into a variant's reconstructed byte layout.
type V3Extent struct {
	BlockIdx      uint32
	VariantOffset uint64
	Length        uint32
	Filtered      bool
	FilterBasePos uint32
}

// V3VariantMeta describes one microarchitecture variant inside a Format v3 container.
type V3VariantMeta struct {
	Level            string
	Filtered         bool
	UncompressedSize uint64
	OrigSHA256       [HashLen]byte
	ExecRanges       []V3ExecRange
	Extents          []V3Extent
}

// V3Index represents a canonical Format v3 block-deduplicated metadata table.
type V3Index struct {
	Version     int
	AppName     string
	TargetOS    string
	TargetArch  string
	CreatedUnix int64
	Machine     uint16
	HasDict     bool
	DictOffset  uint64
	DictSize    uint32
	DictID      uint32
	DictSHA256  [HashLen]byte
	Blocks      []V3BlockMeta
	Variants    []V3VariantMeta
}

// V3Diagnostics exposes additive Format v2/v3 coexistence metadata for CLI JSON reports.
type V3Diagnostics struct {
	ContainerFormat        string `json:"container_format"`
	TotalBlockCount        int    `json:"total_block_count,omitempty"`
	UniqueBlockCount       int    `json:"unique_block_count,omitempty"`
	DeduplicatedBlockCount int    `json:"deduplicated_block_count,omitempty"`
	ElfFilterVersion       string `json:"elffilter_version,omitempty"`
}

// V3CodecName maps a Format v3 1-byte codec enum to its canonical algorithm string.
func V3CodecName(c uint8) (string, error) {
	switch c {
	case V3CodecNone:
		return codec.AlgorithmNone, nil
	case V3CodecZstd:
		return codec.AlgorithmZstd, nil
	case V3CodecLZ4:
		return codec.AlgorithmLZ4, nil
	default:
		return "", fmt.Errorf("%w: codec %d", ErrInvalidV3Codec, c)
	}
}

// V3CodecFromName maps an algorithm string to its Format v3 1-byte codec enum.
func V3CodecFromName(name string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case codec.AlgorithmNone:
		return V3CodecNone, nil
	case codec.AlgorithmZstd, "":
		return V3CodecZstd, nil
	case codec.AlgorithmLZ4:
		return V3CodecLZ4, nil
	default:
		return 0, fmt.Errorf("%w: codec %q", ErrInvalidV3Codec, name)
	}
}

func v3MachineValid(machine uint16) bool {
	return machine == V3MachineNone || machine == V3MachineX86_64 || machine == V3MachineAArch64
}

// VariantLevels returns a slice of all variant level strings present in the Format v3 index.
func (idx *V3Index) VariantLevels() []string {
	levels := make([]string, len(idx.Variants))
	for i, v := range idx.Variants {
		levels[i] = v.Level
	}
	return levels
}

// FindVariant returns the V3VariantMeta corresponding to level via normalized comparison.
func (idx *V3Index) FindVariant(level string) (*V3VariantMeta, bool) {
	norm := NormalizeVariant(level)
	for i := range idx.Variants {
		if NormalizeVariant(idx.Variants[i].Level) == norm {
			return &idx.Variants[i], true
		}
	}
	return nil, false
}

// StubEndOffset returns the first byte offset after the launcher stub (dict or first block).
func (idx *V3Index) StubEndOffset() (int64, error) {
	if idx == nil || len(idx.Blocks) == 0 {
		return 0, ErrInvalidV3Index
	}
	stubEnd := idx.Blocks[0].Offset
	if idx.HasDict {
		stubEnd = idx.DictOffset
	}
	if stubEnd == 0 || stubEnd > math.MaxInt64 {
		return 0, ErrInvalidV3Index
	}
	// #nosec G115 -- checked <= math.MaxInt64 above
	return int64(stubEnd), nil
}

// Diagnostics computes Format v2/v3 coexistence counters and ELF filter version metadata.
func (idx *Index) ContainerFormat() string {
	if idx != nil && idx.Version == FormatVersion3 {
		return "v3"
	}
	return "v2"
}

// Diagnostics returns structured Format v2/v3 block deduplication and filter telemetry.
func (idx *Index) Diagnostics() V3Diagnostics {
	diag := V3Diagnostics{
		ContainerFormat: idx.ContainerFormat(),
	}
	if idx == nil || idx.Version != FormatVersion3 || idx.V3 == nil {
		return diag
	}
	v3 := idx.V3
	totalRefs := 0
	anyFiltered := false
	for _, v := range v3.Variants {
		totalRefs += len(v.Extents)
		if v.Filtered {
			anyFiltered = true
		}
		for _, ext := range v.Extents {
			if ext.Filtered {
				anyFiltered = true
				break
			}
		}
	}
	unique := len(v3.Blocks)
	dedup := max(totalRefs-unique, 0)
	diag.TotalBlockCount = totalRefs
	diag.UniqueBlockCount = unique
	diag.DeduplicatedBlockCount = dedup
	if anyFiltered && (v3.Machine == V3MachineX86_64 || v3.Machine == V3MachineAArch64) {
		diag.ElfFilterVersion = V3ElfFilterVersion
	} else {
		diag.ElfFilterVersion = V3ElfFilterNone
	}
	return diag
}

// ToIndex converts a validated V3Index into the unified format.Index view used across CLI and pack.
func (v3 *V3Index) ToIndex() *Index {
	idx := &Index{
		Version:     FormatVersion3,
		AppName:     v3.AppName,
		TargetOS:    v3.TargetOS,
		TargetArch:  v3.TargetArch,
		CreatedUnix: v3.CreatedUnix,
		Variants:    make([]VariantEntry, len(v3.Variants)),
		V3:          v3,
	}
	if v3.HasDict {
		// #nosec G115 -- validated by checkV3DictionaryBounds <= math.MaxInt64
		idx.DictionaryOffset = int64(v3.DictOffset)
		idx.DictionarySize = int64(v3.DictSize)
		idx.DictionarySHA256 = hex.EncodeToString(v3.DictSHA256[:])
		idx.DictionaryID = v3.DictID
	}

	for i, v := range v3.Variants {
		idx.Variants[i] = v3.summarizeVariant(v)
	}
	return idx
}

func (v3 *V3Index) summarizeVariant(v V3VariantMeta) VariantEntry {
	var (
		minOffset      int64
		hasBlock       bool
		compressedSize int64
		compName       string
	)
	seen := make(map[uint32]struct{}, len(v.Extents))
	for _, ext := range v.Extents {
		if int(ext.BlockIdx) >= len(v3.Blocks) {
			continue
		}
		blk := v3.Blocks[ext.BlockIdx]
		if !hasBlock || int64(blk.Offset) < minOffset { // #nosec G115 -- validated <= math.MaxInt64
			minOffset = int64(blk.Offset) // #nosec G115 -- validated <= math.MaxInt64
			hasBlock = true
		}
		if _, dup := seen[ext.BlockIdx]; !dup {
			seen[ext.BlockIdx] = struct{}{}
			compressedSize += int64(blk.CompressedSize)
		}
		blkCodec, err := V3CodecName(blk.Codec)
		if err == nil {
			switch compName {
			case "":
				compName = blkCodec
			case blkCodec:
			default:
				compName = v3MixedCodec
			}
		}
	}
	if compName == "" {
		compName = defaultCompressionAlgorithm
	}
	var uncomp int64
	if v.UncompressedSize <= math.MaxInt64 {
		// #nosec G115 -- bounded <= V3MaxPayloadSize <= math.MaxInt64
		uncomp = int64(v.UncompressedSize)
	}
	return VariantEntry{
		Level:            NormalizeVariant(v.Level),
		Offset:           minOffset,
		CompressedSize:   compressedSize,
		UncompressedSize: uncomp,
		SHA256:           hex.EncodeToString(v.OrigSHA256[:]),
		Compression:      compName,
	}
}

func validateMarshalV3Header(idx *V3Index) error {
	if idx == nil {
		return fmt.Errorf("%w: nil index", ErrInvalidV3Index)
	}
	if idx.Version != 0 && idx.Version != FormatVersion3 {
		return fmt.Errorf("%w: got version %d, expected %d", ErrUnsupportedVersion, idx.Version, FormatVersion3)
	}
	if !v3MachineValid(idx.Machine) {
		return fmt.Errorf("%w: invalid machine %d", ErrInvalidV3Index, idx.Machine)
	}
	if len(idx.AppName) > v3MaxUint16 || len(idx.TargetOS) == 0 || len(idx.TargetOS) > v3MaxUint8 ||
		len(idx.TargetArch) == 0 || len(idx.TargetArch) > v3MaxUint8 {
		return fmt.Errorf("%w: invalid header string lengths", ErrInvalidV3Index)
	}
	if len(idx.Blocks) == 0 || int64(len(idx.Blocks)) > V3MaxBlocks {
		return fmt.Errorf("%w: invalid block count %d", ErrInvalidV3Index, len(idx.Blocks))
	}
	if len(idx.Variants) == 0 || int64(len(idx.Variants)) > V3MaxVariants {
		return fmt.Errorf("%w: invalid variant count %d", ErrInvalidV3Index, len(idx.Variants))
	}
	if !idx.HasDict && (idx.DictOffset != 0 || idx.DictSize != 0 || idx.DictID != 0 || idx.DictSHA256 != [HashLen]byte{}) {
		return fmt.Errorf("%w: dictionary metadata must be zero when HasDict is false", ErrInvalidV3Index)
	}
	return nil
}

// MarshalV3Index serializes a canonical Format v3 metadata table matching SPEC-0010 and FormatV3.lean.
func MarshalV3Index(idx *V3Index) ([]byte, error) {
	if err := validateMarshalV3Header(idx); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	buf.WriteString(IndexMagicV3)
	writeU16(&buf, uint16(FormatVersion3))
	writeU16(&buf, uint16(len(idx.AppName))) // #nosec G115 -- checked <= v3MaxUint16
	buf.WriteString(idx.AppName)
	buf.WriteByte(byte(len(idx.TargetOS))) // #nosec G115 -- checked 1..255
	buf.WriteString(idx.TargetOS)
	buf.WriteByte(byte(len(idx.TargetArch))) // #nosec G115 -- checked 1..255
	buf.WriteString(idx.TargetArch)
	writeU64(&buf, uint64(idx.CreatedUnix)) // #nosec G115 -- preserves signed Unix timestamps
	writeU16(&buf, idx.Machine)

	var flags byte
	if idx.HasDict {
		flags |= V3FlagHasDict
	}
	buf.WriteByte(flags)
	if idx.HasDict {
		writeU64(&buf, idx.DictOffset)
		writeU32(&buf, idx.DictSize)
		writeU32(&buf, idx.DictID)
		buf.Write(idx.DictSHA256[:])
	}

	writeU32(&buf, uint32(len(idx.Blocks))) // #nosec G115 -- bounded by V3MaxBlocks
	for _, blk := range idx.Blocks {
		if blk.Codec > V3CodecLZ4 {
			return nil, fmt.Errorf("%w: invalid block codec %d", ErrInvalidV3Codec, blk.Codec)
		}
		writeU64(&buf, blk.Offset)
		writeU32(&buf, blk.CompressedSize)
		writeU32(&buf, blk.RawSize)
		buf.WriteByte(blk.Codec)
		buf.Write(blk.SHA256[:])
	}

	writeU32(&buf, uint32(len(idx.Variants))) // #nosec G115 -- bounded by V3MaxVariants
	for _, v := range idx.Variants {
		if err := marshalV3Variant(&buf, idx.Machine, v); err != nil {
			return nil, err
		}
	}

	if int64(buf.Len()) > V3MaxIndexSize {
		return nil, fmt.Errorf("%w: serialized index size %d exceeds %d", ErrInvalidV3Index, buf.Len(), V3MaxIndexSize)
	}
	return buf.Bytes(), nil
}

func marshalV3Variant(buf *bytes.Buffer, machine uint16, v V3VariantMeta) error {
	if len(v.Level) == 0 || len(v.Level) > v3MaxUint8 {
		return fmt.Errorf("%w: variant level %q length out of range", ErrInvalidV3Index, v.Level)
	}
	if len(v.Extents) == 0 || int64(len(v.Extents)) > V3MaxExtentsPerVariant {
		return fmt.Errorf("%w: variant %q extent count %d out of range", ErrInvalidV3Index, v.Level, len(v.Extents))
	}
	buf.WriteByte(byte(len(v.Level))) // #nosec G115 -- checked 1..255
	buf.WriteString(v.Level)
	var vFlags byte
	if v.Filtered {
		vFlags |= V3VariantFlagFiltered
	}
	buf.WriteByte(vFlags)
	writeU64(buf, v.UncompressedSize)
	buf.Write(v.OrigSHA256[:])

	writeU32(buf, uint32(len(v.ExecRanges))) // #nosec G115 -- slice length fits uint32 in <=16MiB index
	for _, er := range v.ExecRanges {
		writeU64(buf, er.Start)
		writeU64(buf, er.End)
	}

	writeU32(buf, uint32(len(v.Extents))) // #nosec G115 -- checked <= V3MaxExtentsPerVariant
	for _, ext := range v.Extents {
		writeU32(buf, ext.BlockIdx)
		writeU64(buf, ext.VariantOffset)
		writeU32(buf, ext.Length)
		if ext.Filtered {
			if machine == V3MachineNone {
				return fmt.Errorf("%w: filtered extent not permitted for machine EM_NONE", ErrInvalidV3Extent)
			}
			buf.WriteByte(V3ExtentFlagFiltered)
			writeU32(buf, ext.FilterBasePos)
		} else {
			if ext.FilterBasePos != 0 {
				return fmt.Errorf("%w: unfiltered extent must have zero FilterBasePos", ErrInvalidV3Extent)
			}
			buf.WriteByte(0)
		}
	}
	return nil
}

// UnmarshalV3Index parses a canonical Format v3 metadata table and rejects trailing bytes.
func UnmarshalV3Index(data []byte) (*V3Index, error) {
	if len(data) < v3HeaderMinLen {
		return nil, fmt.Errorf("%w: %w (%d bytes)", ErrTruncatedIndex, ErrInvalidV3Index, len(data))
	}
	if int64(len(data)) > V3MaxIndexSize {
		return nil, fmt.Errorf("%w: %w (%d bytes > %d)", ErrInvalidIndexSize, ErrInvalidV3Index, len(data), V3MaxIndexSize)
	}
	off := 0
	magic, err := v3ReadBytes(data, &off, len(IndexMagicV3))
	if err != nil {
		return nil, err
	}
	if string(magic) != IndexMagicV3 {
		return nil, fmt.Errorf("%w: bad v3 index magic %q", ErrInvalidMagic, string(magic))
	}
	ver, err := v3ReadU16(data, &off)
	if err != nil {
		return nil, err
	}
	if int(ver) != FormatVersion3 {
		return nil, fmt.Errorf("%w: got version %d, expected %d", ErrUnsupportedVersion, ver, FormatVersion3)
	}
	idx, err := parseV3HeaderBody(data, &off)
	if err != nil {
		return nil, err
	}
	if err := parseV3BlockPool(data, &off, idx); err != nil {
		return nil, err
	}
	if err := parseV3Variants(data, &off, idx); err != nil {
		return nil, err
	}
	if off != len(data) {
		return nil, fmt.Errorf("%w: %w: unexpected trailing bytes (%d remaining)", ErrInvalidIndexSize, ErrInvalidV3Index, len(data)-off)
	}
	return idx, nil
}

func parseV3HeaderBody(data []byte, off *int) (*V3Index, error) {
	appLen, err := v3ReadU16(data, off)
	if err != nil {
		return nil, err
	}
	appBytes, err := v3ReadBytes(data, off, int(appLen))
	if err != nil {
		return nil, err
	}
	targetOS, err := v3ReadNonEmptyU8String(data, off, "target os")
	if err != nil {
		return nil, err
	}
	targetArch, err := v3ReadNonEmptyU8String(data, off, "target arch")
	if err != nil {
		return nil, err
	}
	createdU64, err := v3ReadU64(data, off)
	if err != nil {
		return nil, err
	}
	machine, err := v3ReadU16(data, off)
	if err != nil {
		return nil, err
	}
	if !v3MachineValid(machine) {
		return nil, fmt.Errorf("%w: unsupported machine %d", ErrInvalidV3Index, machine)
	}
	flags, err := v3ReadU8(data, off)
	if err != nil {
		return nil, err
	}
	if (flags &^ V3FlagHasDict) != 0 {
		return nil, fmt.Errorf("%w: nonzero reserved index flags 0x%02x", ErrInvalidV3Index, flags)
	}

	idx := &V3Index{
		Version:     FormatVersion3,
		AppName:     string(appBytes),
		TargetOS:    targetOS,
		TargetArch:  targetArch,
		CreatedUnix: int64(createdU64), // #nosec G115 -- preserves signed Unix timestamps
		Machine:     machine,
		HasDict:     (flags & V3FlagHasDict) != 0,
	}
	if idx.HasDict {
		if len(data)-*off < v3DictHdrLen {
			return nil, fmt.Errorf("%w: truncated v3 dictionary metadata", ErrTruncatedIndex)
		}
		if idx.DictOffset, err = v3ReadU64(data, off); err != nil {
			return nil, err
		}
		if idx.DictSize, err = v3ReadU32(data, off); err != nil {
			return nil, err
		}
		if idx.DictID, err = v3ReadU32(data, off); err != nil {
			return nil, err
		}
		shaBytes, shaErr := v3ReadBytes(data, off, HashLen)
		if shaErr != nil {
			return nil, shaErr
		}
		copy(idx.DictSHA256[:], shaBytes)
	}
	return idx, nil
}

func parseV3BlockPool(data []byte, off *int, idx *V3Index) error {
	blockCount, err := v3ReadU32(data, off)
	if err != nil {
		return err
	}
	if blockCount == 0 || int64(blockCount) > V3MaxBlocks {
		return fmt.Errorf("%w: block count %d out of range", ErrInvalidV3Index, blockCount)
	}
	poolBytes := int64(blockCount) * V3BlockMetaWireSize
	if poolBytes > int64(len(data)-*off) {
		return fmt.Errorf("%w: %w: truncated block pool", ErrTruncatedIndex, ErrInvalidV3Index)
	}
	idx.Blocks = make([]V3BlockMeta, blockCount)
	for i := range int(blockCount) {
		blk := V3BlockMeta{}
		blk.Offset, _ = v3ReadU64(data, off)
		blk.CompressedSize, _ = v3ReadU32(data, off)
		blk.RawSize, _ = v3ReadU32(data, off)
		blkCodec, _ := v3ReadU8(data, off)
		if blkCodec > V3CodecLZ4 {
			return fmt.Errorf("%w: block %d codec %d", ErrInvalidV3Codec, i, blkCodec)
		}
		blk.Codec = blkCodec
		shaBytes, _ := v3ReadBytes(data, off, HashLen)
		copy(blk.SHA256[:], shaBytes)
		idx.Blocks[i] = blk
	}
	return nil
}

func parseV3Variants(data []byte, off *int, idx *V3Index) error {
	variantCount, err := v3ReadU32(data, off)
	if err != nil {
		return err
	}
	if variantCount == 0 || int64(variantCount) > V3MaxVariants {
		return fmt.Errorf("%w: variant count %d out of range", ErrInvalidV3Index, variantCount)
	}
	idx.Variants = make([]V3VariantMeta, 0, variantCount)
	for range int(variantCount) {
		lvl, err := v3ReadNonEmptyU8String(data, off, "variant level")
		if err != nil {
			return err
		}
		vFlags, err := v3ReadU8(data, off)
		if err != nil {
			return err
		}
		if (vFlags &^ V3VariantFlagFiltered) != 0 {
			return fmt.Errorf("%w: nonzero reserved variant flags 0x%02x", ErrInvalidV3Index, vFlags)
		}
		uncompSize, err := v3ReadU64(data, off)
		if err != nil {
			return err
		}
		origSHA, err := v3ReadBytes(data, off, HashLen)
		if err != nil {
			return err
		}

		execRanges, err := parseV3ExecRanges(data, off)
		if err != nil {
			return err
		}
		extents, err := parseV3Extents(data, off, idx.Machine)
		if err != nil {
			return err
		}

		vm := V3VariantMeta{
			Level:            lvl,
			Filtered:         (vFlags & V3VariantFlagFiltered) != 0,
			UncompressedSize: uncompSize,
			ExecRanges:       execRanges,
			Extents:          extents,
		}
		copy(vm.OrigSHA256[:], origSHA)
		idx.Variants = append(idx.Variants, vm)
	}
	return nil
}

func parseV3ExecRanges(data []byte, off *int) ([]V3ExecRange, error) {
	rangeCount, err := v3ReadU32(data, off)
	if err != nil {
		return nil, err
	}
	if rangeCount == 0 {
		return nil, nil
	}
	remaining := int64(len(data) - *off)
	if int64(rangeCount) > remaining/v3ExecRangeLen {
		return nil, fmt.Errorf("%w: %w: truncated exec ranges", ErrTruncatedIndex, ErrInvalidV3Index)
	}
	ranges := make([]V3ExecRange, rangeCount)
	for i := range int(rangeCount) {
		start, _ := v3ReadU64(data, off)
		end, _ := v3ReadU64(data, off)
		ranges[i] = V3ExecRange{Start: start, End: end}
	}
	return ranges, nil
}

func parseV3Extents(data []byte, off *int, machine uint16) ([]V3Extent, error) {
	extCount, err := v3ReadU32(data, off)
	if err != nil {
		return nil, err
	}
	if extCount == 0 || int64(extCount) > V3MaxExtentsPerVariant {
		return nil, fmt.Errorf("%w: extent count %d out of range", ErrInvalidV3Extent, extCount)
	}
	remaining := int64(len(data) - *off)
	if int64(extCount) > remaining/v3MinExtentLen {
		return nil, fmt.Errorf("%w: %w: truncated extents", ErrTruncatedIndex, ErrInvalidV3Extent)
	}
	extents := make([]V3Extent, 0, extCount)
	for range int(extCount) {
		bIdx, err := v3ReadU32(data, off)
		if err != nil {
			return nil, err
		}
		vOff, err := v3ReadU64(data, off)
		if err != nil {
			return nil, err
		}
		length, err := v3ReadU32(data, off)
		if err != nil {
			return nil, err
		}
		extFlags, err := v3ReadU8(data, off)
		if err != nil {
			return nil, err
		}
		if (extFlags &^ V3ExtentFlagFiltered) != 0 {
			return nil, fmt.Errorf("%w: nonzero reserved extent flags 0x%02x", ErrInvalidV3Extent, extFlags)
		}
		filtered := (extFlags & V3ExtentFlagFiltered) != 0
		var filterBase uint32
		if filtered {
			if machine != V3MachineX86_64 && machine != V3MachineAArch64 {
				return nil, fmt.Errorf("%w: filtered extent requires x86-64 or aarch64 machine", ErrInvalidV3Extent)
			}
			filterBase, err = v3ReadU32(data, off)
			if err != nil {
				return nil, err
			}
		}
		extents = append(extents, V3Extent{
			BlockIdx:      bIdx,
			VariantOffset: vOff,
			Length:        length,
			Filtered:      filtered,
			FilterBasePos: filterBase,
		})
	}
	return extents, nil
}

// ValidateBounds enforces all SPEC-0010 invariants and Gobra-verified Format v3 arithmetic bounds.
func (idx *V3Index) ValidateBounds(indexOffset int64) error {
	if idx == nil {
		return ErrInvalidV3Index
	}
	if idx.Version != FormatVersion3 {
		return fmt.Errorf("%w: got version %d, expected %d", ErrUnsupportedVersion, idx.Version, FormatVersion3)
	}
	if indexOffset < 0 {
		return fmt.Errorf("%w: negative index offset %d", ErrInvalidV3Index, indexOffset)
	}
	if !v3MachineValid(idx.Machine) {
		return fmt.Errorf("%w: invalid machine %d", ErrInvalidV3Index, idx.Machine)
	}
	targetArch := strings.ToLower(strings.TrimSpace(idx.TargetArch))
	if targetArch != microarch.ArchAMD64 && targetArch != microarch.ArchARM64 {
		return fmt.Errorf("%w: unrecognized target arch %q", ErrInvalidVariant, idx.TargetArch)
	}
	if len(idx.Blocks) == 0 || int64(len(idx.Blocks)) > V3MaxBlocks {
		return fmt.Errorf("%w: invalid block count %d", ErrInvalidV3Index, len(idx.Blocks))
	}
	if len(idx.Variants) == 0 || int64(len(idx.Variants)) > V3MaxVariants {
		return fmt.Errorf("%w: invalid variant count %d", ErrInvalidV3Index, len(idx.Variants))
	}

	if idx.DictOffset > math.MaxInt64 {
		return ErrInvalidV3Index
	}
	// #nosec G115 -- checked <= math.MaxInt64 above
	dictEnd, err := checkV3DictionaryBounds(indexOffset, int64(idx.DictOffset), int64(idx.DictSize), idx.HasDict)
	if err != nil {
		return err
	}

	lastEnd := dictEnd
	for i, blk := range idx.Blocks {
		if blk.Offset > math.MaxInt64 {
			return ErrInvalidV3Block
		}
		// #nosec G115 -- checked <= math.MaxInt64 above
		blkOff := int64(blk.Offset)
		if idx.HasDict && blkOff < dictEnd {
			return fmt.Errorf("%w: block %d overlaps dictionary ending at %d", ErrInvalidV3Block, i, dictEnd)
		}
		nextEnd, bErr := checkV3BlockBounds(
			indexOffset,
			lastEnd,
			i > 0,
			blkOff,
			int64(blk.CompressedSize),
			int64(blk.RawSize),
			blk.Codec,
		)
		if bErr != nil {
			return fmt.Errorf("%w: block %d", bErr, i)
		}
		lastEnd = nextEnd
	}

	return idx.validateV3Variants(targetArch)
}

func (idx *V3Index) validateV3Variants(targetArch string) error {
	blockCount := int64(len(idx.Blocks))
	seen := make(map[string]struct{}, len(idx.Variants))
	for i, v := range idx.Variants {
		if strings.TrimSpace(v.Level) == "" {
			return fmt.Errorf("%w: variant %d has empty level", ErrInvalidVariant, i)
		}
		norm := NormalizeVariant(v.Level)
		if microarch.Rank(targetArch, norm) <= 0 {
			return fmt.Errorf("%w: variant %q invalid for %s", ErrInvalidVariant, v.Level, targetArch)
		}
		if _, dup := seen[norm]; dup {
			return fmt.Errorf("%w: duplicate variant %q", ErrDuplicateVariant, norm)
		}
		seen[norm] = struct{}{}

		if v.UncompressedSize == 0 || v.UncompressedSize > uint64(V3MaxPayloadSize) {
			return ErrV3CoverageMismatch
		}
		// #nosec G115 -- bounded <= V3MaxPayloadSize <= math.MaxInt64
		uncomp := int64(v.UncompressedSize)
		for _, er := range v.ExecRanges {
			if er.Start >= er.End || er.End > v.UncompressedSize {
				return fmt.Errorf("%w: exec range [%d,%d) outside variant %s size %d",
					ErrInvalidV3Index, er.Start, er.End, v.Level, v.UncompressedSize)
			}
		}

		expectedOff := int64(0)
		for ei, ext := range v.Extents {
			if ext.VariantOffset > math.MaxInt64 {
				return ErrInvalidV3Extent
			}
			var blkRaw int64
			if int64(ext.BlockIdx) < blockCount {
				blkRaw = int64(idx.Blocks[ext.BlockIdx].RawSize)
			}
			// #nosec G115 -- checked VariantOffset <= math.MaxInt64 above
			nextOff, stepErr := checkV3ExtentStep(
				int64(ext.BlockIdx),
				blockCount,
				int64(ext.VariantOffset),
				expectedOff,
				int64(ext.Length),
				blkRaw,
				uncomp,
				ext.Filtered,
				idx.Machine,
			)
			if stepErr != nil {
				return fmt.Errorf("%w: variant %s extent %d", stepErr, v.Level, ei)
			}
			expectedOff = nextOff
		}
		if covErr := checkV3VariantCoverage(expectedOff, uncomp, int64(len(v.Extents))); covErr != nil {
			return fmt.Errorf("%w: variant %s", covErr, v.Level)
		}
	}
	return nil
}

// CompactV3BlockPool compacts blocks for a single trimmed variant, preserving ascending order and
// returning the compacted block pool, reindexed extents, and kept original block indices.
func CompactV3BlockPool(blocks []V3BlockMeta, variant V3VariantMeta) ([]V3BlockMeta, []V3Extent, []int, error) {
	if len(blocks) == 0 || len(variant.Extents) == 0 {
		return nil, nil, nil, ErrInvalidV3Index
	}
	used := make([]bool, len(blocks))
	for _, ext := range variant.Extents {
		if int(ext.BlockIdx) >= len(blocks) {
			return nil, nil, nil, fmt.Errorf("%w: block index %d out of range %d", ErrInvalidV3Extent, ext.BlockIdx, len(blocks))
		}
		used[ext.BlockIdx] = true
	}

	remap := make([]int, len(blocks))
	var keptBlocks []V3BlockMeta
	var keptOrigIndices []int
	for i, blk := range blocks {
		if !used[i] {
			continue
		}
		remap[i] = len(keptBlocks)
		keptBlocks = append(keptBlocks, blk)
		keptOrigIndices = append(keptOrigIndices, i)
	}

	reindexed := make([]V3Extent, len(variant.Extents))
	for i, ext := range variant.Extents {
		ext.BlockIdx = uint32(remap[ext.BlockIdx]) // #nosec G115 -- bounded by len(keptBlocks)
		reindexed[i] = ext
	}
	return keptBlocks, reindexed, keptOrigIndices, nil
}

// WriteV3IndexAndTrailer serializes idx cleanly and appends the unified 56-byte EOF trailer.
func WriteV3IndexAndTrailer(w io.Writer, idx *V3Index, currentOffset int64) (int64, error) {
	if currentOffset < 0 {
		return 0, fmt.Errorf("invalid negative offset %d", currentOffset)
	}
	if err := idx.ValidateBounds(currentOffset); err != nil {
		return 0, fmt.Errorf("validating v3 index: %w", err)
	}
	idxBytes, err := MarshalV3Index(idx)
	if err != nil {
		return 0, fmt.Errorf("marshaling v3 index: %w", err)
	}
	indexSize := int64(len(idxBytes))
	n, err := w.Write(idxBytes)
	if err != nil {
		return 0, fmt.Errorf("writing v3 index: %w", err)
	}

	indexHash := sha256.Sum256(idxBytes)
	var trailer [TrailerSize]byte
	// #nosec G115 -- validated currentOffset >= 0 and indexSize > 0
	binary.LittleEndian.PutUint64(trailer[0:OffsetLen], uint64(currentOffset))
	// #nosec G115 -- validated indexSize > 0
	binary.LittleEndian.PutUint64(trailer[OffsetLen:OffsetLen*2], uint64(indexSize))
	copy(trailer[OffsetLen*2:OffsetLen*2+HashLen], indexHash[:])
	copy(trailer[OffsetLen*2+HashLen:], []byte(MagicString))

	tn, err := w.Write(trailer[:])
	if err != nil {
		return 0, fmt.Errorf("writing v3 trailer: %w", err)
	}
	return int64(n + tn), nil
}

// ReadTrailerAndV3Index reads the unified EOF trailer, verifies index SHA-256, and unmarshals a Format v3 index.
func ReadTrailerAndV3Index(r io.ReaderAt, totalSize int64) (*V3Index, error) {
	idx, err := ReadTrailerAndIndex(r, totalSize)
	if err != nil {
		return nil, err
	}
	if idx.Version != FormatVersion3 || idx.V3 == nil {
		return nil, fmt.Errorf("%w: got version %d, expected %d", ErrUnsupportedVersion, idx.Version, FormatVersion3)
	}
	return idx.V3, nil
}

func writeU16(buf *bytes.Buffer, v uint16) {
	var tmp [v3U16Len]byte
	binary.LittleEndian.PutUint16(tmp[:], v)
	buf.Write(tmp[:])
}

func writeU32(buf *bytes.Buffer, v uint32) {
	var tmp [v3U32Len]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	buf.Write(tmp[:])
}

func writeU64(buf *bytes.Buffer, v uint64) {
	var tmp [v3U64Len]byte
	binary.LittleEndian.PutUint64(tmp[:], v)
	buf.Write(tmp[:])
}

func v3ReadBytes(data []byte, off *int, n int) ([]byte, error) {
	if n < 0 || n > len(data)-*off {
		return nil, fmt.Errorf("%w: %w", ErrTruncatedIndex, ErrInvalidV3Index)
	}
	out := data[*off : *off+n]
	*off += n
	return out, nil
}

func v3ReadU8(data []byte, off *int) (byte, error) {
	b, err := v3ReadBytes(data, off, 1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func v3ReadU16(data []byte, off *int) (uint16, error) {
	b, err := v3ReadBytes(data, off, v3U16Len)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func v3ReadU32(data []byte, off *int) (uint32, error) {
	b, err := v3ReadBytes(data, off, v3U32Len)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func v3ReadU64(data []byte, off *int) (uint64, error) {
	b, err := v3ReadBytes(data, off, v3U64Len)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

func v3ReadNonEmptyU8String(data []byte, off *int, field string) (string, error) {
	n, err := v3ReadU8(data, off)
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", fmt.Errorf("%w: empty %s", ErrInvalidV3Index, field)
	}
	b, err := v3ReadBytes(data, off, int(n))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

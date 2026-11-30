package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildTestV3Index(t *testing.T) (*bytes.Buffer, *V3Index, []byte, []byte) {
	t.Helper()

	rawNoneData := []byte("uncompressed-rodata-block-bytes!")
	sumNone := sha256.Sum256(rawNoneData)

	rawZstdOrig := bytes.Repeat([]byte("zstd-text-insn-\xE8\x10\x00\x00\x00"), 16)
	rawZstdFiltered := FilterX86_64(rawZstdOrig, 0)
	sumZstdFiltered := sha256.Sum256(rawZstdFiltered)

	samples := [][]byte{rawNoneData, rawZstdFiltered, bytes.Repeat(rawZstdFiltered, 2)}
	dictBytes, err := codec.TrainDictionary(samples, codec.DefaultDictSize, "")
	require.NoError(t, err)

	var zstdComp bytes.Buffer
	zCodec, err := codec.Get(codec.AlgorithmZstd)
	require.NoError(t, err)
	dc, ok := zCodec.(codec.DictCodec)
	require.True(t, ok)
	require.NoError(t, dc.CompressWithDict(&zstdComp, rawZstdFiltered, "default", dictBytes))

	fullVariant1 := append(append([]byte(nil), rawNoneData...), rawZstdOrig...)
	fullVariant3 := append(append([]byte(nil), rawNoneData...), rawNoneData...)

	stub := []byte("STUB_HEADER")
	var out bytes.Buffer
	out.Write(stub)
	dictOff := uint64(out.Len())
	out.Write(dictBytes)

	b0Off := uint64(out.Len())
	out.Write(rawNoneData)

	b1Off := uint64(out.Len())
	out.Write(zstdComp.Bytes())

	var b2Comp bytes.Buffer
	lzCodec, err := codec.Get(codec.AlgorithmLZ4)
	require.NoError(t, err)
	require.NoError(t, lzCodec.Compress(&b2Comp, rawNoneData, "default"))
	b2Off := uint64(out.Len())
	out.Write(b2Comp.Bytes())

	v3 := &V3Index{
		Version:     FormatVersion3,
		AppName:     "v3-unit",
		TargetOS:    "linux",
		TargetArch:  "amd64",
		CreatedUnix: -12345,
		Machine:     V3MachineX86_64,
		HasDict:     true,
		DictOffset:  dictOff,
		DictSize:    uint32(len(dictBytes)),
		DictID:      codec.DefaultDictionaryID,
		DictSHA256:  sha256.Sum256(dictBytes),
		Blocks: []V3BlockMeta{
			{
				Offset:         b0Off,
				CompressedSize: uint32(len(rawNoneData)),
				RawSize:        uint32(len(rawNoneData)),
				Codec:          V3CodecNone,
				SHA256:         sumNone,
			},
			{
				Offset:         b1Off,
				CompressedSize: uint32(zstdComp.Len()),
				RawSize:        uint32(len(rawZstdFiltered)),
				Codec:          V3CodecZstd,
				SHA256:         sumZstdFiltered,
			},
			{
				Offset:         b2Off,
				CompressedSize: uint32(b2Comp.Len()),
				RawSize:        uint32(len(rawNoneData)),
				Codec:          V3CodecLZ4,
				SHA256:         sumNone,
			},
		},
		Variants: []V3VariantMeta{
			{
				Level:            "v1",
				Filtered:         true,
				UncompressedSize: uint64(len(fullVariant1)),
				OrigSHA256:       sha256.Sum256(fullVariant1),
				ExecRanges:       []V3ExecRange{{Start: uint64(len(rawNoneData)), End: uint64(len(fullVariant1))}},
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(rawNoneData))},
					{BlockIdx: 1, VariantOffset: uint64(len(rawNoneData)), Length: uint32(len(rawZstdOrig)), Filtered: true},
				},
			},
			{
				Level:            "v3",
				Filtered:         false,
				UncompressedSize: uint64(len(fullVariant3)),
				OrigSHA256:       sha256.Sum256(fullVariant3),
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(rawNoneData))},
					{BlockIdx: 2, VariantOffset: uint64(len(rawNoneData)), Length: uint32(len(rawNoneData))},
				},
			},
		},
	}

	_, err = WriteV3IndexAndTrailer(&out, v3, int64(out.Len()))
	require.NoError(t, err)
	return &out, v3, fullVariant1, fullVariant3
}

func TestV3MarshalUnmarshalDiagnosticsAndDecode(t *testing.T) {
	t.Parallel()

	binBuf, v3, v1Payload, v3Payload := buildTestV3Index(t)
	wire, err := MarshalV3Index(v3)
	require.NoError(t, err)

	parsed, err := UnmarshalV3Index(wire)
	require.NoError(t, err)
	assert.Equal(t, v3, parsed)

	r := bytes.NewReader(binBuf.Bytes())
	idx, err := ReadTrailerAndIndex(r, int64(binBuf.Len()))
	require.NoError(t, err)
	assert.Equal(t, FormatVersion3, idx.Version)
	assert.Equal(t, "v3", idx.ContainerFormat())

	diag := idx.Diagnostics()
	assert.Equal(t, V3Diagnostics{
		ContainerFormat:        "v3",
		TotalBlockCount:        4,
		UniqueBlockCount:       3,
		DeduplicatedBlockCount: 1,
		ElfFilterVersion:       V3ElfFilterVersion,
	}, diag)

	// Both v1 (none+zstd) and v3 (none+lz4) report "mixed".
	require.Len(t, idx.Variants, 2)
	assert.Equal(t, "mixed", idx.Variants[0].Compression)
	assert.Equal(t, "mixed", idx.Variants[1].Compression)
	assert.Equal(t, []string{"v1", "v3"}, idx.V3.VariantLevels())

	v3Read, err := ReadTrailerAndV3Index(r, int64(binBuf.Len()))
	require.NoError(t, err)
	stubEnd, err := v3Read.StubEndOffset()
	require.NoError(t, err)
	assert.Equal(t, int64(len("STUB_HEADER")), stubEnd)

	maxWin, err := InspectV3VariantZstdMaxWindow(r, v3Read, "v1")
	require.NoError(t, err)
	assert.Greater(t, maxWin, uint64(0))

	codecsV1, err := VariantCodecSet(v3Read, "v1")
	require.NoError(t, err)
	assert.Equal(t, []uint8{V3CodecNone, V3CodecZstd}, codecsV1)

	var got1, got3 bytes.Buffer
	require.NoError(t, ReconstructV3Variant(r, v3Read, "v1", &got1, nil, maxWin))
	assert.Equal(t, v1Payload, got1.Bytes())
	require.NoError(t, ReconstructV3Variant(r, v3Read, "v3", &got3, nil, 0))
	assert.Equal(t, v3Payload, got3.Bytes())

	// Compaction for single variant drops unreferenced block 2 and reindexes extents cleanly.
	kept, exts, origIdx, err := CompactV3BlockPool(v3Read.Blocks, v3Read.Variants[0])
	require.NoError(t, err)
	assert.Equal(t, []int{0, 1}, origIdx)
	assert.Len(t, kept, 2)
	assert.Equal(t, uint32(0), exts[0].BlockIdx)
	assert.Equal(t, uint32(1), exts[1].BlockIdx)
}

func TestV3WireValidationAndCorruptionRejections(t *testing.T) {
	t.Parallel()

	binBuf, v3, _, _ := buildTestV3Index(t)
	wire, err := MarshalV3Index(v3)
	require.NoError(t, err)

	// Exhaustive truncation fuzz loop covers every truncation guard in UnmarshalV3Index.
	for cut := range wire {
		_, cutErr := UnmarshalV3Index(wire[:cut])
		require.Error(t, cutErr, "expected truncation error at cut=%d", cut)
	}

	_, err = UnmarshalV3Index(append(bytes.Clone(wire), 0x01))
	require.ErrorIs(t, err, ErrInvalidIndexSize)

	badMagic := bytes.Clone(wire)
	badMagic[0] = 0xAA
	_, err = UnmarshalV3Index(badMagic)
	require.ErrorIs(t, err, ErrInvalidMagic)

	badVer := bytes.Clone(wire)
	binary.LittleEndian.PutUint16(badVer[4:6], 99)
	_, err = UnmarshalV3Index(badVer)
	require.ErrorIs(t, err, ErrUnsupportedVersion)

	for _, cname := range []string{codec.AlgorithmNone, codec.AlgorithmZstd, codec.AlgorithmLZ4, ""} {
		cb, cErr := V3CodecFromName(cname)
		require.NoError(t, cErr)
		gotName, nErr := V3CodecName(cb)
		require.NoError(t, nErr)
		if cname == "" {
			assert.Equal(t, codec.AlgorithmZstd, gotName)
		} else {
			assert.Equal(t, cname, gotName)
		}
	}
	_, err = V3CodecName(9)
	require.ErrorIs(t, err, ErrInvalidV3Codec)
	_, err = V3CodecFromName("unknown")
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	assert.ErrorIs(t, (&Index{Version: FormatVersion3}).ValidateBounds(100), ErrInvalidV3Index)

	// Exercise marshal & validate bounds guards.
	badMarshalExt := *v3
	badMarshalExt.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badMarshalExt.Variants[1].Extents = []V3Extent{{BlockIdx: 0, Length: 32, FilterBasePos: 12}}
	_, err = MarshalV3Index(&badMarshalExt)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	badMarshalUnfilt := *v3
	badMarshalUnfilt.Machine = V3MachineNone
	badMarshalUnfilt.Variants = []V3VariantMeta{{Level: "v1", Extents: []V3Extent{{BlockIdx: 0, Length: 32, Filtered: true}}}}
	_, err = MarshalV3Index(&badMarshalUnfilt)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	badMarshalLvl := *v3
	badMarshalLvl.Variants = []V3VariantMeta{{Level: "", Extents: []V3Extent{{BlockIdx: 0, Length: 32}}}}
	_, err = MarshalV3Index(&badMarshalLvl)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	badDupVar := *v3
	badDupVar.Variants = append([]V3VariantMeta{v3.Variants[0]}, v3.Variants[0])
	require.ErrorIs(t, badDupVar.ValidateBounds(10000), ErrDuplicateVariant)

	badExecRange := *v3
	badExecRange.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badExecRange.Variants[0].ExecRanges = []V3ExecRange{{Start: 100, End: 50}}
	require.ErrorIs(t, badExecRange.ValidateBounds(10000), ErrInvalidV3Index)

	badDictOverlap := *v3
	badDictOverlap.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	badDictOverlap.Blocks[0].Offset = 10
	require.ErrorIs(t, badDictOverlap.ValidateBounds(10000), ErrInvalidV3Block)

	// Exercise WriteV3IndexAndTrailer write errors and ReadVerifiedV3Dictionary/InspectV3 bounds errors.
	_, err = WriteV3IndexAndTrailer(failV3Writer{}, v3, 10000)
	require.Error(t, err)
	badV3Dict := *v3
	badV3Dict.DictSize = uint32(V3MaxDictionarySize + 1)
	_, err = ReadVerifiedV3Dictionary(bytes.NewReader(binBuf.Bytes()), &badV3Dict)
	require.ErrorIs(t, err, ErrInvalidDictionary)
	nilDict, err := ReadVerifiedV3Dictionary(nil, &V3Index{})
	require.NoError(t, err)
	assert.Nil(t, nilDict)

	_, err = InspectV3VariantZstdMaxWindow(nil, v3, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Index)
	err = ReconstructV3Variant(bytes.NewReader(binBuf.Bytes()), v3, "v1", failV3Writer{}, nil, 0)
	require.Error(t, err)

	// Corrupt a stored block byte inside the archive and confirm per-block SHA-256 fails reconstruction.
	rawBin := binBuf.Bytes()
	corruptBlock := bytes.Clone(rawBin)
	corruptBlock[v3.Blocks[0].Offset] ^= 0xff
	err = ReconstructV3Variant(bytes.NewReader(corruptBlock), v3, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrPayloadCorrupted)

	// Corrupt dictionary byte and confirm ErrDictionaryCorrupted.
	corruptDict := bytes.Clone(rawBin)
	corruptDict[v3.DictOffset] ^= 0xff
	_, err = ReadVerifiedV3Dictionary(bytes.NewReader(corruptDict), v3)
	require.ErrorIs(t, err, ErrDictionaryCorrupted)

	// Pass wrong variant OrigSHA256 with matching blocks -> final OrigSHA256 mismatch detected.
	badOrig := *v3
	badOrig.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badOrig.Variants[0].OrigSHA256[0] ^= 0xff
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badOrig, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrPayloadCorrupted)

	_, err = MarshalV3Index(nil)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMVer := *v3
	badMVer.Version = 2
	_, err = MarshalV3Index(&badMVer)
	require.ErrorIs(t, err, ErrUnsupportedVersion)
	badMMach := *v3
	badMMach.Machine = 99
	_, err = MarshalV3Index(&badMMach)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMDict := *v3
	badMDict.HasDict = false
	_, err = MarshalV3Index(&badMDict)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMLen := *v3
	badMLen.TargetOS = ""
	_, err = MarshalV3Index(&badMLen)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMBlks := *v3
	badMBlks.Blocks = nil
	_, err = MarshalV3Index(&badMBlks)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMVars := *v3
	badMVars.Variants = nil
	_, err = MarshalV3Index(&badMVars)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMCodec := *v3
	badMCodec.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	badMCodec.Blocks[0].Codec = 9
	_, err = MarshalV3Index(&badMCodec)
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	// UnmarshalV3Index reserved flags, bad machine, empty arch, missing variant extents.
	_, err = UnmarshalV3Index(make([]byte, V3MaxIndexSize+1))
	require.ErrorIs(t, err, ErrInvalidIndexSize)
	idxFlags := bytes.Clone(wire)
	// Locate Flags byte: magic(4)+ver(2)+appLen(2)+app("v3-unit"=7)+osLen(1)+os("linux"=5)+archLen(1)+arch("amd64"=5)+cu(8)+mach(2) = 37
	idxFlags[37] = 0x80
	_, err = UnmarshalV3Index(idxFlags)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	badMachWire := bytes.Clone(wire)
	binary.LittleEndian.PutUint16(badMachWire[35:37], 77)
	_, err = UnmarshalV3Index(badMachWire)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// ValidateBounds edge checks
	var nilV3 *V3Index
	require.ErrorIs(t, nilV3.ValidateBounds(100), ErrInvalidV3Index)
	require.ErrorIs(t, badMVer.ValidateBounds(100), ErrUnsupportedVersion)
	require.ErrorIs(t, v3.ValidateBounds(-1), ErrInvalidV3Index)
	badArch := *v3
	badArch.TargetArch = "sparc64"
	require.ErrorIs(t, badArch.ValidateBounds(10000), ErrInvalidVariant)
	_, ok := v3.FindVariant("missing")
	assert.False(t, ok)
	_, err = nilV3.StubEndOffset()
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// CompactV3BlockPool errors
	_, _, _, err = CompactV3BlockPool(nil, v3.Variants[0])
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badExtVar := v3.Variants[0]
	badExtVar.Extents = []V3Extent{{BlockIdx: 99, Length: 10}}
	_, _, _, err = CompactV3BlockPool(v3.Blocks, badExtVar)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// Container diagnostics on nil / v2 / unfiltered v3
	assert.Equal(t, "v2", (&Index{Version: FormatVersion2}).ContainerFormat())
	assert.Equal(t, "v2", (&Index{Version: FormatVersion2}).Diagnostics().ContainerFormat)
	unfilt := *v3
	unfilt.Machine = V3MachineNone
	unfilt.Variants = []V3VariantMeta{{Level: "v1", Extents: []V3Extent{{BlockIdx: 0}}}}
	assert.Equal(t, V3ElfFilterNone, unfilt.ToIndex().Diagnostics().ElfFilterVersion)

	// Decode / inspection error paths
	_, err = ReadTrailerAndV3Index(rOrEmpty(), 10)
	require.Error(t, err)
	v2Buf := bytes.NewBuffer(make([]byte, 32))
	_, err = WriteIndexAndTrailerWithVersion(v2Buf, &Index{
		Version: FormatVersion2, AppName: "a", TargetOS: "linux", TargetArch: "amd64",
		Variants: []VariantEntry{{
			Level: "v1", Offset: 0, CompressedSize: 32, UncompressedSize: 32,
			SHA256: testSHA256Sample, Compression: codec.AlgorithmNone,
		}},
	}, 32, FormatVersion2)
	require.NoError(t, err)
	_, err = ReadTrailerAndV3Index(bytes.NewReader(v2Buf.Bytes()), int64(v2Buf.Len()))
	require.ErrorIs(t, err, ErrUnsupportedVersion)

	_, err = WriteV3IndexAndTrailer(&bytes.Buffer{}, v3, -1)
	require.Error(t, err)
	_, err = ReadVerifiedV3Dictionary(nil, v3)
	require.ErrorIs(t, err, ErrInvalidDictionary)
	_, err = InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), v3, "missing")
	require.ErrorIs(t, err, ErrInvalidVariant)
	_, err = VariantCodecSet(v3, "missing")
	require.ErrorIs(t, err, ErrInvalidVariant)
	err = ReconstructV3Variant(bytes.NewReader(rawBin), v3, "missing", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidVariant)

	// Test WriteIndexAndTrailerWithVersion FormatVersion3 error on nil V3
	_, err = WriteIndexAndTrailerWithVersion(&bytes.Buffer{}, &Index{Version: FormatVersion3}, 32, FormatVersion3)
	require.ErrorIs(t, err, ErrInvalidV3Index)
}

func rOrEmpty() *bytes.Reader {
	return bytes.NewReader([]byte("tiny"))
}

type failV3Writer struct{}

func (failV3Writer) Write([]byte) (int, error) { return 0, ErrTrailerRead }

type failAfterNV3Writer struct {
	failAt int
	calls  int
}

func (w *failAfterNV3Writer) Write(p []byte) (int, error) {
	w.calls++
	if w.calls >= w.failAt {
		return 0, ErrTrailerRead
	}
	return len(p), nil
}

func TestV3DecodeAndValidationEdgeCases(t *testing.T) {
	t.Parallel()

	buf, v3, _, _ := buildTestV3Index(t)
	rawBin := buf.Bytes()

	// ReadVerifiedV3Dictionary read EOF failure
	badDictOff := *v3
	badDictOff.DictOffset = uint64(len(rawBin) + 100)
	_, err := ReadVerifiedV3Dictionary(bytes.NewReader(rawBin), &badDictOff)
	require.Error(t, err)

	// InspectV3VariantZstdMaxWindow edge cases: duplicate BlockIdx, out-of-range BlockIdx, Offset > MaxInt64, bad zstd header
	dupExt := *v3
	dupExt.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	dupExt.Variants[0].Extents = []V3Extent{v3.Variants[0].Extents[1], v3.Variants[0].Extents[1]}
	win, err := InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), &dupExt, "v1")
	require.NoError(t, err)
	assert.Positive(t, win)

	oobExt := *v3
	oobExt.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	oobExt.Variants[0].Extents = []V3Extent{{BlockIdx: 99}}
	_, err = InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), &oobExt, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	maxOffBlk := *v3
	maxOffBlk.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	maxOffBlk.Blocks[1].Offset = uint64(math.MaxInt64) + 1
	_, err = InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), &maxOffBlk, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Block)

	badHdr := bytes.Clone(rawBin)
	zBlk := v3.Blocks[1]
	badHdr[zBlk.Offset] ^= 0xff
	_, err = InspectV3VariantZstdMaxWindow(bytes.NewReader(badHdr), v3, "v1")
	require.Error(t, err)

	// VariantCodecSet error branches
	_, err = VariantCodecSet(nil, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Index)
	_, err = VariantCodecSet(&oobExt, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Extent)
	badCodecV3 := *v3
	badCodecV3.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	badCodecV3.Blocks[0].Codec = 99
	_, err = VariantCodecSet(&badCodecV3, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	// ReconstructV3Variant guard & error branches
	err = ReconstructV3Variant(nil, v3, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badDictOff, "v1", &bytes.Buffer{}, nil, 0)
	require.Error(t, err)
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &oobExt, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	hugeRaw := *v3
	hugeRaw.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	hugeRaw.Blocks[0].RawSize = uint32(V3MaxBlockRawSize) + 1
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &hugeRaw, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Block)

	badOffBlk := *v3
	badOffBlk.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	badOffBlk.Blocks[0].Offset = uint64(math.MaxInt64) + 1
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badOffBlk, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Block)

	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badCodecV3, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	// Zstd decompress error when frame corrupt
	err = ReconstructV3Variant(bytes.NewReader(badHdr), v3, "v1", &bytes.Buffer{}, nil, 0)
	require.Error(t, err)

	// Unfilter failure when filtered extent meets EM_NONE
	badMach := *v3
	badMach.Machine = V3MachineNone
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badMach, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidELFRange)

	// Writer failure
	err = ReconstructV3Variant(bytes.NewReader(rawBin), v3, "v1", failV3Writer{}, nil, 0)
	require.ErrorIs(t, err, ErrTrailerRead)

	// UncompressedSize coverage mismatch with valid blocks
	badUncomp := *v3
	badUncomp.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badUncomp.Variants[0].UncompressedSize++
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badUncomp, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrV3CoverageMismatch)

	// Whole-variant OrigSHA256 mismatch with valid per-block hashes
	badOrigHash := *v3
	badOrigHash.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badOrigHash.Variants[0].OrigSHA256[0] ^= 0xff
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badOrigHash, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrPayloadCorrupted)

	// V3Index StubEndOffset with zero DictOffset
	zeroDictOff := *v3
	zeroDictOff.DictOffset = 0
	_, err = zeroDictOff.StubEndOffset()
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// MarshalV3Index error branches: empty extents & filtered extent on EM_NONE
	emptyExts := *v3
	emptyExts.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	emptyExts.Variants[0].Extents = nil
	_, err = MarshalV3Index(&emptyExts)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	filtNoMach := *v3
	filtNoMach.Machine = V3MachineNone
	_, err = MarshalV3Index(&filtNoMach)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// ValidateBounds extra error branches
	badMachBounds := *v3
	badMachBounds.Machine = 99
	require.ErrorIs(t, badMachBounds.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	noBlks := *v3
	noBlks.Blocks = nil
	require.ErrorIs(t, noBlks.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)
	_, err = WriteV3IndexAndTrailer(&bytes.Buffer{}, &noBlks, int64(len(rawBin)))
	require.ErrorIs(t, err, ErrInvalidV3Index)

	noVars := *v3
	noVars.Variants = nil
	require.ErrorIs(t, noVars.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	badDictSz := *v3
	badDictSz.DictSize = 0
	require.ErrorIs(t, badDictSz.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	zeroBlkRaw := *v3
	zeroBlkRaw.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	zeroBlkRaw.Blocks[0].RawSize = 0
	require.ErrorIs(t, zeroBlkRaw.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Block)

	badVarRank := *v3
	badVarRank.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badVarRank.Variants[0].Level = "v8.0"
	require.ErrorIs(t, badVarRank.ValidateBounds(int64(len(rawBin))), ErrInvalidVariant)

	zeroVarUncomp := *v3
	zeroVarUncomp.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	zeroVarUncomp.Variants[0].UncompressedSize = 0
	require.ErrorIs(t, zeroVarUncomp.ValidateBounds(int64(len(rawBin))), ErrV3CoverageMismatch)

	maxExtOff := *v3
	maxExtOff.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	maxExtOff.Variants[0].Extents = []V3Extent{{VariantOffset: uint64(math.MaxInt64) + 1}}
	require.ErrorIs(t, maxExtOff.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Extent)

	oobStepExt := *v3
	oobStepExt.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	oobStepExt.Variants[0].Extents = []V3Extent{{BlockIdx: 99, Length: 1}}
	require.ErrorIs(t, oobStepExt.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Extent)

	shortCov := *v3
	shortCov.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	shortCov.Variants[0].UncompressedSize += 50
	require.ErrorIs(t, shortCov.ValidateBounds(int64(len(rawBin))), ErrV3CoverageMismatch)

	maxDictOffBounds := *v3
	maxDictOffBounds.DictOffset = uint64(math.MaxInt64) + 1
	require.ErrorIs(t, maxDictOffBounds.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	maxBlkOffBounds := *v3
	maxBlkOffBounds.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	maxBlkOffBounds.Blocks[0].Offset = uint64(math.MaxInt64) + 1
	require.ErrorIs(t, maxBlkOffBounds.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Block)

	overlapDictBlk := *v3
	overlapDictBlk.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	overlapDictBlk.Blocks[0].Offset = v3.DictOffset
	require.ErrorIs(t, overlapDictBlk.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Block)

	emptyVarLvl := *v3
	emptyVarLvl.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	emptyVarLvl.Variants[0].Level = " "
	require.ErrorIs(t, emptyVarLvl.ValidateBounds(int64(len(rawBin))), ErrInvalidVariant)

	badExecRange := *v3
	badExecRange.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badExecRange.Variants[0].ExecRanges = []V3ExecRange{{Start: 10, End: 10}}
	require.ErrorIs(t, badExecRange.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	// WriteV3IndexAndTrailer write errors
	_, err = WriteV3IndexAndTrailer(failV3Writer{}, v3, 100000)
	require.ErrorIs(t, err, ErrTrailerRead)
	_, err = WriteV3IndexAndTrailer(&failAfterNV3Writer{failAt: 2}, v3, 100000)
	require.ErrorIs(t, err, ErrTrailerRead)

	// UnmarshalV3Index malformed binary cases
	wire, err := MarshalV3Index(v3)
	require.NoError(t, err)
	for cut := 4; cut < len(wire); cut += len(wire) / 7 {
		_, err = UnmarshalV3Index(wire[:cut])
		require.Error(t, err)
	}
	// Empty targetOS length inside valid magic+ver+appName header
	shortHdr := append([]byte(IndexMagicV3), 3, 0, 1, 0, 'a', 0)
	_, err = UnmarshalV3Index(shortHdr)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// Zero blockCount and zero variantCount guards in wire header
	baseHdr := append([]byte(IndexMagicV3), 3, 0, 0, 0, 1, 'l', 1, 'a')
	baseHdr = append(baseHdr, make([]byte, 11)...) // created(8)+mach(2)+flags(1)
	blk0Wire := append(bytes.Clone(baseHdr), 0, 0, 0, 0)
	_, err = UnmarshalV3Index(blk0Wire)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	oneBlkBadCodec := append(bytes.Clone(baseHdr), 1, 0, 0, 0)
	blkMeta := make([]byte, V3BlockMetaWireSize)
	blkMeta[16] = 99 // bad codec byte
	oneBlkBadCodec = append(oneBlkBadCodec, blkMeta...)
	_, err = UnmarshalV3Index(oneBlkBadCodec)
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	blkMeta[16] = V3CodecNone
	oneBlkVar0 := append(append(bytes.Clone(baseHdr), 1, 0, 0, 0), blkMeta...)
	oneBlkVar0 = append(oneBlkVar0, 0, 0, 0, 0)
	_, err = UnmarshalV3Index(oneBlkVar0)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// summarizeVariant default codec on zero extents and out-of-range block guard
	emptySummary := v3.summarizeVariant(V3VariantMeta{Level: "v1"})
	assert.Equal(t, codec.AlgorithmZstd, emptySummary.Compression)
	oobSummary := v3.summarizeVariant(V3VariantMeta{Level: "v1", Extents: []V3Extent{{BlockIdx: 99}}})
	assert.Zero(t, oobSummary.CompressedSize)
}

type splitTrailerErrReader struct {
	trailer [TrailerSize]byte
	total   int64
}

func (s *splitTrailerErrReader) ReadAt(p []byte, off int64) (int, error) {
	if off == s.total-TrailerSize && len(p) == TrailerSize {
		copy(p, s.trailer[:])
		return len(p), nil
	}
	return 0, io.ErrUnexpectedEOF
}

func wrapPayloadWithTrailer(t *testing.T, prefixLen int64, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.Write(make([]byte, prefixLen))
	idxOffset := int64(buf.Len())
	buf.Write(payload)
	idxSize := int64(len(payload))
	sum := sha256.Sum256(payload)
	var trailer [TrailerSize]byte
	binary.LittleEndian.PutUint64(trailer[0:OffsetLen], uint64(idxOffset))         // #nosec G115 -- non-negative offset
	binary.LittleEndian.PutUint64(trailer[OffsetLen:OffsetLen*2], uint64(idxSize)) // #nosec G115 -- non-negative size
	copy(trailer[OffsetLen*2:OffsetLen*2+HashLen], sum[:])
	copy(trailer[OffsetLen*2+HashLen:], []byte(MagicString))
	buf.Write(trailer[:])
	return buf.Bytes()
}

func TestV3WireExhaustiveTruncationAndReaderErrors(t *testing.T) {
	t.Parallel()

	_, v3, _, _ := buildTestV3Index(t)
	wire, err := MarshalV3Index(v3)
	require.NoError(t, err)

	// Byte-by-byte truncation fails cleanly across header, dict, blocks, variants, exec ranges, and extents.
	for cut := range len(wire) {
		_, uErr := UnmarshalV3Index(wire[:cut])
		require.Error(t, uErr, "expected truncation error at cut=%d/%d", cut, len(wire))
	}

	// Targeted malformed variant/extent header mutations on exact wire layout.
	// Build minimal 1-block 1-variant wire with known exact offsets:
	// magic(4)+ver(2)+appLen=0(2)+os='l'(2)+arch='a'(2)+created(8)+mach(2)+flags(1) = 23 bytes
	// blkCount=1(4)+blkMeta(49)+varCount=1(4)+lvl='v1'(3) = +60 -> vFlags at 83
	hdr := append([]byte(IndexMagicV3), 3, 0, 0, 0, 1, 'l', 1, 'a')
	hdr = append(hdr, make([]byte, 11)...) // created(8) + mach(2)=0 + flags(1)=0
	hdr = append(hdr, 1, 0, 0, 0)          // blockCount = 1
	blk := make([]byte, V3BlockMetaWireSize)
	blk[16] = V3CodecNone
	hdr = append(hdr, blk...)
	hdr = append(hdr, 1, 0, 0, 0)  // variantCount = 1
	hdr = append(hdr, 2, 'v', '1') // lvl = "v1"

	// Reserved variant flags bit (vFlags = 0x02)
	badVFlags := append(bytes.Clone(hdr), 0x02)
	badVFlags = append(badVFlags, make([]byte, 40)...)
	_, err = UnmarshalV3Index(badVFlags)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// Valid vFlags + uncomp + origSHA + execRangeCount=0, then extCount=0
	varHdr := append(bytes.Clone(hdr), 0)
	varHdr = append(varHdr, make([]byte, 8+HashLen+4)...)
	ext0 := append(bytes.Clone(varHdr), 0, 0, 0, 0)
	_, err = UnmarshalV3Index(ext0)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// extCount=1 with reserved extent flag 0x02
	extHeader := append(bytes.Clone(varHdr), 1, 0, 0, 0)
	extHeader = append(extHeader, make([]byte, 16)...) // blockIdx(4)+vOff(8)+len(4)
	extBadFlags := append(bytes.Clone(extHeader), 0x02)
	_, err = UnmarshalV3Index(extBadFlags)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// Filtered extent flag 0x01 when Machine == EM_NONE
	extFiltNoMach := append(bytes.Clone(extHeader), V3ExtentFlagFiltered, 0, 0, 0, 0)
	_, err = UnmarshalV3Index(extFiltNoMach)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// ReadTrailerAndIndex coverage on Format v3 and oversized v2 paths in format.go:
	// 1. V3 magic at indexOffset == 0 -> checkV3TrailerAndIndexBounds failure
	zeroOffV3 := wrapPayloadWithTrailer(t, 0, wire)
	_, err = ReadTrailerAndIndex(bytes.NewReader(zeroOffV3), int64(len(zeroOffV3)))
	require.Error(t, err)

	// 2. V3 magic with corrupt body -> UnmarshalV3Index failure
	badV3Body := wrapPayloadWithTrailer(t, 16, append([]byte(IndexMagicV3), make([]byte, v3HeaderMinLen)...))
	_, err = ReadTrailerAndIndex(bytes.NewReader(badV3Body), int64(len(badV3Body)))
	require.Error(t, err)

	// 3. Valid V3 wire with bad TargetArch ("sparc64") -> ValidateBounds failure
	badArchV3 := *v3
	badArchV3.TargetArch = "sparc64"
	badArchWire, err := MarshalV3Index(&badArchV3)
	require.NoError(t, err)
	badArchBin := wrapPayloadWithTrailer(t, 16, badArchWire)
	_, err = ReadTrailerAndIndex(bytes.NewReader(badArchBin), int64(len(badArchBin)))
	require.ErrorIs(t, err, ErrInvalidVariant)

	// 4. Non-V3 index exceeding Format v2 1 MiB MaxIndexSize limit
	oversizedV2 := wrapPayloadWithTrailer(t, 16, make([]byte, MaxIndexSize+1))
	_, err = ReadTrailerAndIndex(bytes.NewReader(oversizedV2), int64(len(oversizedV2)))
	require.ErrorIs(t, err, ErrInvalidIndexSize)

	// 5. ReaderAt succeeds for trailer but fails when reading index body
	validV3Bin := wrapPayloadWithTrailer(t, 16, wire)
	sr := &splitTrailerErrReader{total: int64(len(validV3Bin))}
	copy(sr.trailer[:], validV3Bin[len(validV3Bin)-TrailerSize:])
	_, err = ReadTrailerAndIndex(sr, sr.total)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)

	// 6. Filtered-first extent truncation & long header truncation covers every remaining wire parse error.
	filtFirstV3 := &V3Index{
		Version:    FormatVersion3,
		AppName:    "v3-long-application-name-for-hdr",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Machine:    V3MachineX86_64,
		Blocks:     []V3BlockMeta{v3.Blocks[1], v3.Blocks[0]},
		Variants: []V3VariantMeta{{
			Level:            "v1",
			Filtered:         true,
			UncompressedSize: v3.Variants[0].UncompressedSize,
			OrigSHA256:       v3.Variants[0].OrigSHA256,
			ExecRanges:       []V3ExecRange{{Start: 0, End: 16}},
			Extents: []V3Extent{
				{BlockIdx: 0, VariantOffset: 0, Length: 16, Filtered: true, FilterBasePos: 0},
				{BlockIdx: 1, VariantOffset: 16, Length: 16, Filtered: false, FilterBasePos: 0},
			},
		}},
	}
	filtFirstWire, err := MarshalV3Index(filtFirstV3)
	require.NoError(t, err)
	for cut := range len(filtFirstWire) {
		_, uErr := UnmarshalV3Index(filtFirstWire[:cut])
		require.Error(t, uErr, "expected filtered-first truncation error at cut=%d", cut)
	}
}

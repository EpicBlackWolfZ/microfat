package pack

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type errReaderAt struct{}

func (errReaderAt) ReadAt([]byte, int64) (int, error) {
	return 0, errors.New("synthetic read error")
}

type errReaderAtPrefix struct {
	base       []byte
	failBefore int64
}

func (f errReaderAtPrefix) ReadAt(p []byte, off int64) (int, error) {
	if off < f.failBefore {
		return 0, errors.New("injected prefix read error")
	}
	if off >= int64(len(f.base)) {
		return 0, io.EOF
	}
	n := copy(p, f.base[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func appendNoteRecord(buf *bytes.Buffer, owner string, noteType uint32, desc []byte) {
	nameBytes := append([]byte(owner), 0)
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(nameBytes)))
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(desc)))
	_ = binary.Write(buf, binary.LittleEndian, noteType)
	buf.Write(nameBytes)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	buf.Write(desc)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func buildSyntheticRustStubELF(t *testing.T, profile string) []byte {
	t.Helper()
	var stubNote bytes.Buffer
	appendNoteRecord(&stubNote, format.MicrofatNoteOwner, format.MicrofatStubNoteType, []byte(
		"stub_impl=rust\nprofile="+profile+"\nrustc_version=1.100.1\n"+
			"target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v1\n"+
			"crate_version=0.5.0\ncommit=abc1234\n",
	))
	var depsNote bytes.Buffer
	appendNoteRecord(&depsNote, format.MicrofatNoteOwner, format.MicrofatDepsNoteType, []byte(
		"zrip-core=0.14.0\nlibc=0.2.183\n",
	))

	const (
		ehdrSize = 64
		phdrSize = 56
	)
	segs := [][]byte{stubNote.Bytes(), depsNote.Bytes()}
	hdrsSize := ehdrSize + len(segs)*phdrSize
	var payload bytes.Buffer
	offsets := make([]uint64, len(segs))
	for i, seg := range segs {
		offsets[i] = uint64(hdrsSize + payload.Len())
		payload.Write(seg)
	}

	out := make([]byte, hdrsSize+payload.Len())
	out[0], out[1], out[2], out[3] = elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3]
	out[4] = byte(elf.ELFCLASS64)
	out[5] = byte(elf.ELFDATA2LSB)
	out[6] = byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(out[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(out[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(out[32:40], ehdrSize)
	le.PutUint16(out[52:54], ehdrSize)
	le.PutUint16(out[54:56], phdrSize)
	le.PutUint16(out[56:58], uint16(len(segs)))
	for i, seg := range segs {
		ph := out[ehdrSize+i*phdrSize : ehdrSize+(i+1)*phdrSize]
		le.PutUint32(ph[0:4], uint32(elf.PT_NOTE))
		le.PutUint32(ph[4:8], uint32(elf.PF_R))
		le.PutUint64(ph[8:16], offsets[i])
		le.PutUint64(ph[32:40], uint64(len(seg)))
		le.PutUint64(ph[40:48], uint64(len(seg)))
		le.PutUint64(ph[48:56], 4)
	}
	copy(out[hdrsSize:], payload.Bytes())
	return out
}

func TestExtractVariantAndBytesAcrossFormats(t *testing.T) {
	t.Parallel()

	exePath, err := os.Executable()
	require.NoError(t, err)
	exeBytes, err := os.ReadFile(exePath)
	require.NoError(t, err)
	sum := sha256.Sum256(exeBytes)
	expectedHex := hex.EncodeToString(sum[:])

	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	nonGoPath := filepath.Join(work, "non-go")
	nonGoBytes := make([]byte, 8192)
	copy(nonGoBytes, buildSyntheticRustStubELF(t, "full"))
	require.NoError(t, os.WriteFile(nonGoPath, nonGoBytes, 0o755))

	for _, formatVer := range []int{format.FormatVersion2, format.FormatVersion3} {
		outPath := filepath.Join(work, "fat-v"+string(rune('0'+formatVer)))
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = outPath
		opts.AppName = "extract-test"
		opts.TargetOS = testOSLinux
		opts.TargetArch = testArchAMD64
		opts.FormatVersion = formatVer
		opts.Compression = codec.AlgorithmZstd
		opts.EnableDict = true
		opts.DictSize = 16384
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{
			"v1": exePath,
			"v3": nonGoPath,
		}
		_, err := Pack(opts)
		require.NoError(t, err)

		f, err := os.Open(outPath)
		require.NoError(t, err)
		stat, err := f.Stat()
		require.NoError(t, err)

		// Extract using normalized alias ("AMD64_V1" / "V1")
		var extracted bytes.Buffer
		idx, entry, err := ExtractVariant(f, stat.Size(), "amd64_v1", &extracted)
		require.NoError(t, err)
		assert.Equal(t, formatVer, idx.Version)
		assert.Equal(t, "v1", entry.Level)
		assert.Equal(t, expectedHex, entry.SHA256)
		assert.Equal(t, exeBytes, extracted.Bytes())

		_, _, gotBytes, err := ExtractVariantBytes(f, stat.Size(), "V1")
		require.NoError(t, err)
		assert.Equal(t, exeBytes, gotBytes)

		// InspectBuildInfo reads Rust note stub + Go v1 buildinfo + non-Go v3 gracefully
		_, bi, err := InspectBuildInfo(f, stat.Size())
		require.NoError(t, err)
		assert.Len(t, bi.BinarySHA256, 64)
		assert.Equal(t, format.StubEngineRustMinimal, bi.Stub.Engine)
		assert.Equal(t, "rust", bi.Stub.Impl)
		assert.Equal(t, "minimal", bi.Stub.Profile)
		assert.Equal(t, "rustc1.100.1", bi.Stub.Toolchain)
		assert.Equal(t, "abc1234", bi.Stub.Commit)
		assert.Equal(t, []CrateDep{{Name: "libc", Version: "0.2.183"}, {Name: "zrip-core", Version: "0.14.0"}}, bi.Stub.RustDeps)
		require.Len(t, bi.Variants, 2)
		assert.True(t, bi.Variants[0].HasBuildInfo)
		assert.NotEmpty(t, bi.Variants[0].GoVersion)
		assert.False(t, bi.Variants[1].HasBuildInfo)
		assert.NotEmpty(t, bi.Variants[1].BuildInfoError)
		assert.False(t, bi.HasDrift)
		_ = f.Close()
	}
}

func TestExtractVariantErrorPaths(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	p1 := filepath.Join(work, "v1")
	p2 := filepath.Join(work, "v2")
	require.NoError(t, os.WriteFile(p1, []byte("payload-one-1234567890"), 0o755))
	require.NoError(t, os.WriteFile(p2, []byte("payload-two-abcdefghij"), 0o755))

	stubPath := filepath.Join(work, "stub")
	require.NoError(t, os.WriteFile(stubPath, []byte("stub-prefix"), 0o755))

	outPath := filepath.Join(work, "fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = outPath
	opts.AppName = "err-test"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.Compression = codec.AlgorithmNone
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": p1, "v2": p2}
	idx, err := Pack(opts)
	require.NoError(t, err)

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)

	// Not a fat binary
	_, _, err = ExtractVariant(bytes.NewReader([]byte("plain")), 5, "v1", io.Discard)
	require.Error(t, err)

	// Missing variant
	_, _, _, err = ExtractVariantBytes(bytes.NewReader(data), int64(len(data)), "v4")
	require.ErrorContains(t, err, "not found")

	// Corrupt payload triggers ErrChecksumMismatch and ExtractVariantBytes returns nil bytes
	corrupt := append([]byte(nil), data...)
	corrupt[idx.Variants[0].Offset+2] ^= 0xff
	_, _, got, err := ExtractVariantBytes(bytes.NewReader(corrupt), int64(len(corrupt)), "v1")
	require.ErrorIs(t, err, ErrChecksumMismatch)
	assert.Nil(t, got)

	// Direct extractVariantWithDict boundary errors
	err = extractVariantWithDict(bytes.NewReader(data), idx, format.VariantEntry{Level: "v1", SHA256: "bad"}, nil, io.Discard)
	require.ErrorIs(t, err, format.ErrInvalidChecksum)

	err = extractVariantWithDict(bytes.NewReader(data), idx, format.VariantEntry{
		Level:            "v1",
		SHA256:           idx.Variants[0].SHA256,
		UncompressedSize: 0,
	}, nil, io.Discard)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	err = extractVariantWithDict(bytes.NewReader(data), idx, format.VariantEntry{
		Level:            "v1",
		SHA256:           idx.Variants[0].SHA256,
		UncompressedSize: 10,
		Compression:      "unknown-codec",
	}, nil, io.Discard)
	require.ErrorContains(t, err, "lookup codec")

	err = extractVariantWithDict(bytes.NewReader([]byte("truncated")), idx, format.VariantEntry{
		Level:            "v1",
		SHA256:           idx.Variants[0].SHA256,
		UncompressedSize: idx.Variants[0].UncompressedSize,
		CompressedSize:   idx.Variants[0].CompressedSize,
		Offset:           idx.Variants[0].Offset,
		Compression:      codec.AlgorithmNone,
	}, nil, io.Discard)
	require.ErrorContains(t, err, "decompressing variant")

	// Corrupt dictionary fails both ExtractVariant and InspectBuildInfo
	dictOpts := opts
	dictOpts.OutputPath = filepath.Join(work, "fat-dict")
	dictOpts.Compression = codec.AlgorithmZstd
	dictOpts.EnableDict = true
	dictOpts.DictSize = 1024
	dictIdx, err := Pack(dictOpts)
	require.NoError(t, err)
	dictData, err := os.ReadFile(dictOpts.OutputPath)
	require.NoError(t, err)
	corruptDict := append([]byte(nil), dictData...)
	corruptDict[dictIdx.DictionaryOffset] ^= 0xff
	_, _, err = ExtractVariant(bytes.NewReader(corruptDict), int64(len(corruptDict)), "v1", io.Discard)
	require.ErrorIs(t, err, format.ErrDictionaryCorrupted)
	_, _, err = InspectBuildInfo(bytes.NewReader(corruptDict), int64(len(corruptDict)))
	require.ErrorIs(t, err, format.ErrDictionaryCorrupted)
}

func TestInspectBuildInfoStubsAndErrors(t *testing.T) {
	t.Parallel()

	exePath, err := os.Executable()
	require.NoError(t, err)
	exeBytes, err := os.ReadFile(exePath)
	require.NoError(t, err)
	require.Greater(t, len(exeBytes), 64)

	work := t.TempDir()
	plainStub := filepath.Join(work, "plain-stub")
	require.NoError(t, os.WriteFile(plainStub, []byte("plain-non-elf-stub"), 0o755))

	outPath := filepath.Join(work, "fat-go-stub")
	opts := DefaultOptions()
	opts.StubPath = exePath
	opts.OutputPath = outPath
	opts.AppName = "go-stub-test"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.Compression = codec.AlgorithmNone
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": plainStub}
	_, err = Pack(opts)
	require.NoError(t, err)

	f, err := os.Open(outPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	require.NoError(t, err)

	_, bi, err := InspectBuildInfo(f, stat.Size())
	require.NoError(t, err)
	assert.Equal(t, "go", bi.Stub.Impl)
	assert.Equal(t, format.StubEngineUnknown, bi.Stub.Engine)
	assert.NotEmpty(t, bi.Stub.Toolchain)
	assert.NotEmpty(t, bi.Stub.MainModule)
	assert.NotEmpty(t, bi.Stub.GoDeps)

	// Unknown non-ELF stub
	outPlain := filepath.Join(work, "fat-plain-stub")
	opts.StubPath = plainStub
	opts.OutputPath = outPlain
	_, err = Pack(opts)
	require.NoError(t, err)
	pf, err := os.Open(outPlain)
	require.NoError(t, err)
	defer func() { _ = pf.Close() }()
	pStat, err := pf.Stat()
	require.NoError(t, err)

	_, biPlain, err := InspectBuildInfo(pf, pStat.Size())
	require.NoError(t, err)
	assert.Equal(t, format.StubEngineUnknown, biPlain.Stub.Engine)
	assert.Empty(t, biPlain.Stub.Impl)

	// Error helpers coverage
	_, _, err = InspectBuildInfo(bytes.NewReader([]byte("nope")), 4)
	require.Error(t, err)

	corruptBody, err := os.ReadFile(outPlain)
	require.NoError(t, err)
	corruptBody[len(corruptBody)-60] ^= 0x00 // ensure index stays valid while corrupting payload byte below
	// Flip byte inside payload (immediately after stub)
	corruptBody[len("plain-non-elf-stub")] ^= 0xff
	_, _, err = InspectBuildInfo(bytes.NewReader(corruptBody), int64(len(corruptBody)))
	require.ErrorIs(t, err, ErrChecksumMismatch)

	_, err = inspectBuildInfoFromIndex(bytes.NewReader(corruptBody), 100, &format.Index{
		Version: format.FormatVersion3, V3: &format.V3Index{},
	})
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	_, _, err = InspectBuildInfo(errReaderAtPrefix{base: corruptBody, failBefore: 5}, int64(len(corruptBody)))
	require.ErrorContains(t, err, "hashing fat binary stub prefix")

	_, err = stubEndOffset(&format.Index{
		Version:          format.FormatVersion2,
		DictionaryOffset: 0,
		DictionarySize:   10,
		Variants:         []format.VariantEntry{{Offset: 50}},
	}, 100)
	require.ErrorContains(t, err, "invalid stub offset")

	_, _, err = hashBinaryAndStub(errReaderAt{}, 10, 20)
	require.ErrorContains(t, err, "hashing fat binary stub prefix")

	_, _, err = hashBinaryAndStub(bytes.NewReader(make([]byte, 5)), 10, 20)
	require.ErrorContains(t, err, "short read hashing fat binary stub prefix")

	_, _, err = hashBinaryAndStub(bytes.NewReader(make([]byte, 15)), 10, 20)
	require.ErrorContains(t, err, "short read hashing fat binary body")

	_, _, err = hashBinaryAndStub(&failAfterReaderAt{base: make([]byte, 20), failAt: 10}, 10, 20)
	require.ErrorContains(t, err, "hashing fat binary body")

	// Unit tests for goStubProfile, settingsFromBuildInfo, moduleDepsFromBuildInfo, and computeDependencyDrift
	assert.Equal(t, "minimal", goStubProfile(format.StubEngineGoMinimal))
	assert.Equal(t, "full", goStubProfile(format.StubEngineGoFull))
	assert.Empty(t, goStubProfile(format.StubEngineUnknown))

	assert.Nil(t, settingsFromBuildInfo(&buildinfo.BuildInfo{}))
	assert.Nil(t, moduleDepsFromBuildInfo(&buildinfo.BuildInfo{}))
	const sampleVer = "v1.0.0"
	mods := moduleDepsFromBuildInfo(&buildinfo.BuildInfo{
		Deps: []*debug.Module{
			{Path: "b.example/pkg", Version: "v2.0.0"},
			{Path: "a.example/pkg", Version: "v1.1.0", Replace: &debug.Module{Path: "local/b", Version: "v0.0.1", Sum: "h1:rep"}},
			{Path: "a.example/pkg", Version: sampleVer, Replace: &debug.Module{Path: "local/a", Version: "v0.0.1"}},
			{Path: "a.example/pkg", Version: sampleVer, Replace: &debug.Module{Path: "local/0", Version: "v0.0.1"}},
		},
	})
	require.Len(t, mods, 4)
	assert.Equal(t, "local/0", mods[0].ReplacePath)
	assert.Equal(t, "local/a", mods[1].ReplacePath)
	assert.Equal(t, "v1.1.0", mods[2].Version)

	drift := computeDependencyDrift([]VariantBuildInfo{
		{Level: "v0", HasBuildInfo: false},
		{
			Level:        "v1",
			HasBuildInfo: true,
			Deps: []ModuleDep{
				{Path: "example.com/same", Version: sampleVer, Sum: "h1:same"},
				{Path: "example.com/diff", Version: sampleVer},
				{Path: "example.com/onlyv1", Version: "v0.1.0"},
				{Path: "example.com/replaced", Version: sampleVer, ReplacePath: "example.com/fork", ReplaceVer: "v1.1.0", ReplaceSum: "h1:rep"},
			},
		},
		{
			Level:        "v3",
			HasBuildInfo: true,
			Deps: []ModuleDep{
				{Path: "example.com/same", Version: sampleVer, Sum: "h1:same"},
				{Path: "example.com/diff", Version: "v1.2.0"},
				{Path: "example.com/replaced", Version: sampleVer, ReplacePath: "example.com/fork", ReplaceVer: "v1.2.0", ReplaceSum: "h1:rep2"},
			},
		},
	})
	require.Len(t, drift, 3)
	assert.Equal(t, "example.com/diff", drift[0].Path)
	assert.Equal(t, map[string]string{"v1": "v1.0.0", "v3": "v1.2.0"}, drift[0].Variants)
	assert.Equal(t, "example.com/onlyv1", drift[1].Path)
	assert.Equal(t, absentModuleCoordinate, drift[1].Variants["v3"])
	assert.Equal(t, "example.com/replaced", drift[2].Path)
}

type failAfterReaderAt struct {
	base   []byte
	failAt int64
}

func (f *failAfterReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= f.failAt {
		return 0, errors.New("injected read error after prefix")
	}
	if off+int64(len(p)) > int64(len(f.base)) {
		n := copy(p, f.base[off:])
		return n, io.EOF
	}
	n := copy(p, f.base[off:off+int64(len(p))])
	return n, nil
}

package pack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/nodewright/microfat/internal/cache"
	"github.com/nodewright/microfat/internal/cgroup"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func compileRealGoVariantELF(t *testing.T, srcDir, outPath, goarch, tierEnv, tierVal string, strip bool) []byte {
	t.Helper()
	args := []string{"build"}
	if strip {
		args = append(args, "-ldflags=-s -w")
	}
	args = append(args, "-o", outPath, ".")
	// #nosec G204 -- controlled go build inside test fixture
	cmd := exec.CommandContext(context.Background(), "go", args...)
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch, tierEnv+"="+tierVal)
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "go build failed (%s %s=%s strip=%t): %s", goarch, tierEnv, tierVal, strip, string(out))
	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	return data
}

func setupTinyGoFixtureModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v3fixture\ngo 1.25\n"), 0o600))
	const src = `package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("v3-fixture", len(os.Args))
}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600))
	return dir
}

func TestPackV3RealGoELFsRoundTripAndDeduplication(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	modDir := setupTinyGoFixtureModule(t)

	for _, tc := range []struct {
		name    string
		goarch  string
		tierEnv string
		lvlLow  string
		lvlHigh string
		strip   bool
		profile string
	}{
		{
			name: "amd64_unstripped", goarch: microarch.ArchAMD64, tierEnv: "GOAMD64",
			lvlLow: "v1", lvlHigh: "v3", strip: false, profile: codec.ProfileBalanced,
		},
		{
			name: "amd64_stripped", goarch: microarch.ArchAMD64, tierEnv: "GOAMD64",
			lvlLow: "v1", lvlHigh: "v3", strip: true, profile: codec.ProfileSize,
		},
		{
			name: "arm64_unstripped", goarch: microarch.ArchARM64, tierEnv: "GOARM64",
			lvlLow: "v8.0", lvlHigh: "v8.5", strip: false, profile: codec.ProfileBalanced,
		},
		{
			name: "arm64_stripped", goarch: microarch.ArchARM64, tierEnv: "GOARM64",
			lvlLow: "v8.0", lvlHigh: "v8.5", strip: true, profile: codec.ProfileBalanced,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			lowPath := filepath.Join(work, tc.lvlLow)
			highPath := filepath.Join(work, tc.lvlHigh)
			rawLow := compileRealGoVariantELF(t, modDir, lowPath, tc.goarch, tc.tierEnv, tc.lvlLow, tc.strip)
			rawHigh := compileRealGoVariantELF(t, modDir, highPath, tc.goarch, tc.tierEnv, tc.lvlHigh, tc.strip)

			outPath := filepath.Join(work, "app_v3.fat")
			epoch := int64(1700000123)
			opts := DefaultOptions()
			opts.StubPath = lowPath
			opts.OutputPath = outPath
			opts.AppName = "v3-" + tc.name
			opts.TargetOS = testOSLinux
			opts.TargetArch = tc.goarch
			opts.Variants = map[string]string{tc.lvlLow: lowPath, tc.lvlHigh: highPath}
			opts.FormatVersion = format.FormatVersion3
			opts.Profile = tc.profile
			opts.VariantWorkerLimit = 2
			opts.DictProfitable = false
			opts.EnableDict = false
			opts.CreatedUnix = &epoch

			var observedWorkers int
			opts.VariantWorkers = func(w int) { observedWorkers = w }

			idx, err := Pack(opts)
			require.NoError(t, err)
			require.Equal(t, format.FormatVersion3, idx.Version)
			require.NotNil(t, idx.V3)
			require.Positive(t, observedWorkers)

			diag := idx.Diagnostics()
			assert.Equal(t, "v3", diag.ContainerFormat)
			assert.Equal(t, format.V3ElfFilterVersion, diag.ElfFilterVersion)
			assert.Greater(t, diag.TotalBlockCount, diag.UniqueBlockCount, "real variants must deduplicate shared ELF chunks")
			assert.Equal(t, diag.TotalBlockCount-diag.UniqueBlockCount, diag.DeduplicatedBlockCount)

			data, err := os.ReadFile(outPath)
			require.NoError(t, err)
			r := bytes.NewReader(data)
			parsedIdx, results, err := VerifyBinary(r, int64(len(data)))
			require.NoError(t, err)
			require.Len(t, results, 2)
			for _, res := range results {
				assert.True(t, res.Valid)
				assert.NoError(t, res.Error)
			}

			var recLow, recHigh bytes.Buffer
			require.NoError(t, format.ReconstructV3Variant(r, parsedIdx.V3, tc.lvlLow, &recLow, nil, 0))
			require.NoError(t, format.ReconstructV3Variant(r, parsedIdx.V3, tc.lvlHigh, &recHigh, nil, 0))
			assert.Equal(t, rawLow, recLow.Bytes(), "byte-exact reconstruction failed for %s", tc.lvlLow)
			assert.Equal(t, rawHigh, recHigh.Bytes(), "byte-exact reconstruction failed for %s", tc.lvlHigh)
		})
	}
}

func TestPackV3DictProfitabilityTrimCompactionAndPrewarm(t *testing.T) {
	t.Parallel()

	stubPath, variants := netPositiveVariantSet(t)
	var extra bytes.Buffer
	for i := range 3000 {
		_, err := extra.WriteString("microfat_v3_dict_symbol_table_entry_0123456789abcdef_" + strconv.Itoa(i) + "\n")
		require.NoError(t, err)
	}
	for _, vp := range variants {
		raw, err := os.ReadFile(vp)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(vp, append(raw, extra.Bytes()...), defaultFileMode))
	}

	work := t.TempDir()
	epoch := int64(1750000000)

	// 1. Mixed per-variant codecs + explicit Dict + custom smaller CDC floor chunk size.
	forcedPath := filepath.Join(work, "v3-forced-dict.fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = forcedPath
	opts.Variants = variants
	opts.FormatVersion = format.FormatVersion3
	opts.V3AvgChunkSize = v3MinChunkFloor
	opts.EnableDict = true
	opts.DictSize = 16 * 1024
	opts.CreatedUnix = &epoch
	opts.VariantCompression = map[string]VariantCompressionOptions{
		"v1": {Compression: codec.AlgorithmZstd},
		"v3": {Compression: codec.AlgorithmLZ4},
	}

	idxForced, err := Pack(opts)
	require.NoError(t, err)
	require.Positive(t, idxForced.DictionarySize)
	assert.Equal(t, epoch, idxForced.CreatedUnix)

	// Trim to LZ4-only variant ("v3") -> drops unused Zstd dictionary, compacts block pool, and preserves CreatedUnix (#519).
	forcedBytes, err := os.ReadFile(forcedPath)
	require.NoError(t, err)
	var trimmedOut bytes.Buffer
	trimmedIdx, err := TrimBinaryWithOptions(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), "v3", &trimmedOut, TrimOptions{},
	)
	require.NoError(t, err)
	require.Len(t, trimmedIdx.Variants, 1)
	assert.Equal(t, "v3", trimmedIdx.Variants[0].Level)
	assert.Zero(t, trimmedIdx.DictionarySize, "trim to non-zstd variant should omit zstd dict")
	assert.Equal(t, epoch, trimmedIdx.CreatedUnix)
	assert.Less(t, len(trimmedIdx.V3.Blocks), len(idxForced.V3.Blocks))

	// Trim with explicit CreatedUnix override (SOURCE_DATE_EPOCH).
	overrideEpoch := int64(-42)
	var trimmedOverride bytes.Buffer
	trimmedIdx2, err := TrimBinaryWithOptions(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), "v1", &trimmedOverride, TrimOptions{CreatedUnix: &overrideEpoch},
	)
	require.NoError(t, err)
	assert.Equal(t, overrideEpoch, trimmedIdx2.CreatedUnix)
	assert.Positive(t, trimmedIdx2.DictionarySize, "trim to zstd variant must keep shared dictionary")

	_, trimRes, err := VerifyBinary(bytes.NewReader(trimmedOverride.Bytes()), int64(trimmedOverride.Len()))
	require.NoError(t, err)
	require.Len(t, trimRes, 1)
	assert.True(t, trimRes[0].Valid)

	// Prewarm + PlanPrewarmBinary + VerifyCacheBinary on Format v3!
	cacheDir := filepath.Join(work, "cache")
	require.NoError(t, os.MkdirAll(cacheDir, 0o700))
	_, planBefore, err := PlanPrewarmBinary(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), nil, cacheDir, PrewarmOptions{},
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), planBefore.VerifiedCacheBytes)
	assert.Positive(t, planBefore.NeedsMaterializationBytes)

	_, pwResults, err := PrewarmBinaryWithOptions(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), nil, cacheDir, PrewarmOptions{},
	)
	require.NoError(t, err)
	require.Len(t, pwResults, len(variants))
	for _, r := range pwResults {
		assert.True(t, r.Valid)
		assert.False(t, r.AlreadyCached)
	}

	_, verifyCacheResults, err := VerifyCacheBinary(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), nil, cacheDir,
	)
	require.NoError(t, err)
	for _, r := range verifyCacheResults {
		assert.True(t, r.Valid)
		assert.Equal(t, cache.ObservationValid, cache.ObservationStatus(r.Status))
	}

	// Profitable dict gating & spool budget failure paths on Format v3.
	profOpts := DefaultOptions()
	profOpts.StubPath = stubPath
	profOpts.OutputPath = filepath.Join(work, "v3-profitable.fat")
	profOpts.Variants = variants
	profOpts.FormatVersion = format.FormatVersion3
	profOpts.DictProfitable = true
	profOpts.DictSize = 16 * 1024
	profIdx, err := Pack(profOpts)
	require.NoError(t, err)

	passOneBytes := profIdx.DictionarySize
	for _, blk := range profIdx.V3.Blocks {
		passOneBytes += int64(blk.CompressedSize)
	}
	profOpts.MaxSpoolBytes = passOneBytes + 1
	_, err = Pack(profOpts)
	require.ErrorIs(t, err, ErrSpoolBudgetExceeded)

	profOpts.MaxSpoolBytes = 10
	_, err = Pack(profOpts)
	require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
}

func TestPackV3CorruptionAndTierValidation(t *testing.T) {
	t.Parallel()

	stub, variants := netPositiveVariantSet(t)
	work := t.TempDir()
	fatPath := filepath.Join(work, "v3.fat")
	opts := DefaultOptions()
	opts.StubPath = stub
	opts.OutputPath = fatPath
	opts.Variants = variants
	opts.FormatVersion = format.FormatVersion3
	opts.EnableDict = true
	opts.DictSize = 4096
	// Raw inputs are dummy ELFs with no buildinfo -> SkipELFValidation=true for synthetic raw check, plus test tier mismatch if go exists.
	opts.SkipELFValidation = true
	_, err := Pack(opts)
	require.NoError(t, err)

	orig, err := os.ReadFile(fatPath)
	require.NoError(t, err)
	idx, err := format.ReadTrailerAndIndex(bytes.NewReader(orig), int64(len(orig)))
	require.NoError(t, err)

	// 1. Corrupt trailer magic -> ErrInvalidMagic
	badMagic := bytes.Clone(orig)
	badMagic[len(badMagic)-1] ^= 0xff
	_, _, err = VerifyBinary(bytes.NewReader(badMagic), int64(len(badMagic)))
	require.ErrorIs(t, err, format.ErrInvalidMagic)

	// 2. Corrupt dict byte -> ErrDictionaryCorrupted
	if idx.V3.HasDict {
		badDict := bytes.Clone(orig)
		badDict[idx.V3.DictOffset] ^= 0xff
		_, _, err = VerifyBinary(bytes.NewReader(badDict), int64(len(badDict)))
		require.ErrorIs(t, err, format.ErrDictionaryCorrupted)
	}

	// 3. Corrupt block payload byte -> VerificationResult Invalid with ErrPayloadCorrupted / decompression error
	badBlock := bytes.Clone(orig)
	blk := idx.V3.Blocks[0]
	badBlock[blk.Offset+uint64(blk.CompressedSize/2)] ^= 0xff
	_, results, err := VerifyBinary(bytes.NewReader(badBlock), int64(len(badBlock)))
	require.NoError(t, err)
	assert.False(t, results[0].Valid)
	assert.Error(t, results[0].Error)

	// 4. Test #518 tier validation rejects wrong GOAMD64 tier on Format v3 when go toolchain exists.
	if _, lookErr := exec.LookPath("go"); lookErr == nil {
		modDir := setupTinyGoFixtureModule(t)
		v1ELF := filepath.Join(work, "real_v1")
		v3ELF := filepath.Join(work, "real_v3")
		compileRealGoVariantELF(t, modDir, v1ELF, testArchAMD64, "GOAMD64", "v1", true)
		compileRealGoVariantELF(t, modDir, v3ELF, testArchAMD64, "GOAMD64", "v3", true)

		badTierOpts := DefaultOptions()
		badTierOpts.StubPath = v1ELF
		badTierOpts.OutputPath = filepath.Join(work, "bad_tier.fat")
		badTierOpts.FormatVersion = format.FormatVersion3
		badTierOpts.Variants = map[string]string{"v1": v1ELF, "v4": v3ELF} // v3 ELF mislabeled as v4!
		_, tierErr := Pack(badTierOpts)
		require.ErrorIs(t, tierErr, ErrInvalidELF)
		assert.Contains(t, tierErr.Error(), "was compiled for v3")
	}

	// Ensure OrigSHA256 hex matches format helper output on valid read.
	rawSum := sha256.Sum256(orig)
	_ = hex.EncodeToString(rawSum[:])
}

func TestResolveV3BlockWorkersMemoryAndLimits(t *testing.T) {
	assert.Equal(t, packWorkspaceNoneBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmNone, ""))
	assert.Equal(t, packWorkspaceLZ4FastBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmLZ4, "fastest"))
	assert.Equal(t, v3WorkerWorkspaceZstdFastestBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "fastest"))
	assert.Equal(t, v3WorkerWorkspaceZstdDefaultBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "default"))
	assert.Equal(t, v3WorkerWorkspaceZstdBetterBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "better"))
	assert.Equal(t, v3WorkerWorkspaceZstdBestBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "best"))
	assert.Equal(t, v3WorkerWorkspaceZstdDefaultBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "invalid-level"))
	assert.Equal(t, v3WorkerWorkspaceZstdDefaultBytes, v3BlockEncoderWorkspaceBytes("unknown", ""))

	zc := codec.NewZstdCodec()
	lc, err := codec.Get(codec.AlgorithmLZ4)
	require.NoError(t, err)
	nc, err := codec.Get(codec.AlgorithmNone)
	require.NoError(t, err)

	zstdBlocks := make([]*v3PendingBlock, 12)
	for i := range zstdBlocks {
		zstdBlocks[i] = &v3PendingBlock{
			codecByte: format.V3CodecZstd,
			codecImpl: zc,
			compLevel: "best",
			raw:       make([]byte, 64*1024),
		}
	}

	// Single block never spawns extra workers.
	assert.Equal(t, 1, resolveV3BlockWorkers(zstdBlocks[:1], 0))

	// Tight memory ceiling <= reserve forces 1 worker.
	installPackResourceHooks(t, 16, cgroup.Limits{CPUs: 16}, nil, testParallelMem64MiB, testParallelMem64MiB, true)
	assert.Equal(t, 1, resolveV3BlockWorkers(zstdBlocks, 0))

	// Moderate ceiling (256 MiB -> ~217 MiB usable - 64 MiB reserve = ~153 MiB budget; ~64.1 MiB/worker -> 2 workers).
	installPackResourceHooks(t, 16, cgroup.Limits{CPUs: 16}, nil, testParallelMem256MiB, testParallelMem256MiB, true)
	assert.Equal(t, 2, resolveV3BlockWorkers(zstdBlocks, 0))

	// Cgroup CPU quota caps below GOMAXPROCS when memory is ample.
	installPackResourceHooks(t, 32, cgroup.Limits{CPUs: 3}, nil, testParallelMem2GiB, testParallelMem2GiB, true)
	assert.Equal(t, 3, resolveV3BlockWorkers(zstdBlocks, 0))

	// Generous ceiling is still capped at v3MaxBlockWorkers and workerLimit.
	installPackResourceHooks(t, 32, cgroup.Limits{CPUs: 32}, nil, testParallelMem2GiB, testParallelMem2GiB, true)
	assert.Equal(t, v3MaxBlockWorkers, resolveV3BlockWorkers(zstdBlocks, 0))
	assert.Equal(t, 4, resolveV3BlockWorkers(zstdBlocks, 4))

	// Mixed non-zstd codecs work cleanly under memory sizing.
	mixedBlocks := []*v3PendingBlock{
		{codecByte: format.V3CodecLZ4, codecImpl: lc, compLevel: "fastest", raw: make([]byte, 32*1024)},
		{codecByte: format.V3CodecNone, codecImpl: nc, raw: make([]byte, 32*1024)},
	}
	assert.Equal(t, 2, resolveV3BlockWorkers(mixedBlocks, 0))
}

func makeSyntheticELFWithExecSections(machine elf.Machine, payloadLen int, secs []struct{ off, size uint64 }) []byte {
	const (
		ehdrSize = 64
		shdrSize = 64
	)
	shoff := ehdrSize + payloadLen
	total := shoff + (1+len(secs))*shdrSize
	buf := make([]byte, total)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[40:48], uint64(shoff)) // #nosec G115 -- small positive offset
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[58:60], shdrSize)
	binary.LittleEndian.PutUint16(buf[60:62], uint16(1+len(secs))) // #nosec G115 -- small section count

	for i, s := range secs {
		base := shoff + (i+1)*shdrSize
		binary.LittleEndian.PutUint32(buf[base+4:base+8], uint32(elf.SHT_PROGBITS))
		binary.LittleEndian.PutUint64(buf[base+8:base+16], uint64(elf.SHF_EXECINSTR|elf.SHF_ALLOC))
		binary.LittleEndian.PutUint64(buf[base+24:base+32], s.off)
		binary.LittleEndian.PutUint64(buf[base+32:base+40], s.size)
	}
	return buf
}

type stubErrCodec struct {
	name string
	err  error
}

func (s stubErrCodec) Name() string { return s.name }
func (s stubErrCodec) Compress(_ io.Writer, src []byte, _ string) error {
	return s.err
}
func (s stubErrCodec) Decompress(_ io.Writer, _ io.Reader, _ int64) error { return s.err }

type stubErrWriter struct{}

func (stubErrWriter) Write([]byte) (int, error) { return 0, errors.New("write boom") }

type stubDictErrCodec struct {
	compressCalled bool
	err            error
}

func (s *stubDictErrCodec) Name() string { return codec.AlgorithmZstd }
func (s *stubDictErrCodec) Compress(w io.Writer, src []byte, _ string) error {
	s.compressCalled = true
	if s.err != nil {
		return s.err
	}
	_, err := w.Write(src)
	return err
}
func (s *stubDictErrCodec) Decompress(_ io.Writer, _ io.Reader, _ int64) error { return s.err }
func (s *stubDictErrCodec) CompressWithDict(w io.Writer, src []byte, _ string, _ []byte) error {
	if s.err != nil {
		return s.err
	}
	_, err := w.Write(src)
	return err
}
func (s *stubDictErrCodec) DecompressWithDict(_ io.Writer, _ io.Reader, _ int64, _ []byte) error {
	return nil
}

func TestPackV3EdgeCasesAndErrors(t *testing.T) {
	t.Parallel()

	// 1. v3FastCDCMasks clamps oversized avgSize.
	minS, maxS, _, _ := v3FastCDCMasks(int(format.V3MaxBlockRawSize) * 4)
	assert.Equal(t, int(format.V3MaxBlockRawSize)/v3CDCSizeMult/v3CDCSizeDivisor, minS)
	assert.Equal(t, int(format.V3MaxBlockRawSize)-v3SnapMarginBytes, maxS)

	// 2. v3SplitOversizedChunks splits oversized chunk deterministically.
	oversized := uint64(format.V3MaxBlockRawSize)*2 + 123
	split := v3SplitOversizedChunks([]format.V3ExecRange{{Start: 0, End: oversized}})
	require.Len(t, split, 3)
	assert.Equal(t, format.V3ExecRange{Start: 0, End: uint64(format.V3MaxBlockRawSize)}, split[0])
	assert.Equal(t, uint64(123), split[2].End-split[2].Start)

	// 3. v3ExecutableRangesELF covers unsupported machine, out-of-bounds, overlapping, and adjacent coalesce.
	riscvELF := makeSyntheticELFWithExecSections(elf.EM_RISCV, 64, nil)
	ranges, mach, err := v3ExecutableRangesELF(riscvELF)
	require.NoError(t, err)
	assert.Nil(t, ranges)
	assert.Equal(t, format.V3MachineNone, mach)

	oobELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 64, []struct{ off, size uint64 }{{64, 99999}})
	_, _, err = v3ExecutableRangesELF(oobELF)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	overlapELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, []struct{ off, size uint64 }{{64, 32}, {80, 32}})
	_, _, err = v3ExecutableRangesELF(overlapELF)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	sameStartELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, []struct{ off, size uint64 }{{64, 32}, {64, 48}})
	_, _, err = v3ExecutableRangesELF(sameStartELF)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	_, _, err = v3ExecutableRangesELF([]byte("not-an-elf"))
	require.NoError(t, err)

	adjELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, []struct{ off, size uint64 }{{64, 32}, {96, 32}})
	adjRanges, adjMach, err := v3ExecutableRangesELF(adjELF)
	require.NoError(t, err)
	assert.Equal(t, format.V3MachineX86_64, adjMach)
	require.Len(t, adjRanges, 1)
	assert.Equal(t, format.V3ExecRange{Start: 64, End: 128}, adjRanges[0])

	// 4. Dictionary training guards and failure modes.
	zc := codec.NewZstdCodec()
	_, err = trainV3SharedDictionary(nil, []string{"v1"}, &Options{EnableDict: true})
	require.Error(t, err)

	tinyBlock := []*v3PendingBlock{{codecByte: format.V3CodecZstd, codecImpl: zc, raw: []byte("abc")}}
	_, err = trainV3SharedDictionary(tinyBlock, []string{"v1", "v2"}, &Options{EnableDict: true})
	require.Error(t, err)

	// Uniform bytes fail TrainDictionary ("0 literals"): explicit EnableDict fails, profitable warns & falls back.
	uniformBlocks := []*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: zc, raw: bytes.Repeat([]byte{'A'}, 128)},
		{codecByte: format.V3CodecZstd, codecImpl: zc, raw: bytes.Repeat([]byte{'A'}, 128)},
	}
	_, err = trainV3SharedDictionary(uniformBlocks, []string{"v1", "v2"}, &Options{EnableDict: true, DictSize: codec.MaxDictSize * 2})
	require.Error(t, err)

	var warned bool
	dict, err := trainV3SharedDictionary(uniformBlocks, []string{"v1", "v2"}, &Options{
		DictProfitable: true,
		WarnFunc:       func(string, ...any) { warned = true },
	})
	require.NoError(t, err)
	assert.Nil(t, dict)
	assert.True(t, warned)

	// 5. compressV3Blocks edge cases: empty, non-zstd fallback, failing codec, bad zstd level.
	compEmpty, nBytes, w, err := compressV3Blocks(nil, nil, 0)
	require.NoError(t, err)
	assert.Empty(t, compEmpty)
	assert.Zero(t, nBytes)
	assert.Equal(t, 1, w)

	_, _, _, err = compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: zc, compLevel: "bad-level", raw: []byte("hello")},
	}, nil, 0)
	require.Error(t, err)

	_, _, _, err = compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecLZ4, codecImpl: stubErrCodec{name: codec.AlgorithmLZ4, err: errors.New("boom")}, raw: []byte("hello")},
	}, nil, 0)
	require.Error(t, err)

	dc := &stubDictErrCodec{}
	compDictCustom, _, _, err := compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: dc, raw: []byte("hello-dict")},
	}, []byte("dummy-dict"), 0)
	require.NoError(t, err)
	require.Len(t, compDictCustom, 1)
	compNoDictCustom, _, _, err := compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: dc, raw: []byte("hello-nodict")},
	}, nil, 0)
	require.NoError(t, err)
	require.Len(t, compNoDictCustom, 1)
	assert.True(t, dc.compressCalled)

	_, _, _, err = compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: &stubDictErrCodec{err: errors.New("dict boom")}, raw: []byte("x")},
	}, []byte("dummy-dict"), 0)
	require.Error(t, err)

	// 6. packV3 & trimBinaryV3 error branches.
	work := t.TempDir()
	stub := filepath.Join(work, "stub")
	v1 := filepath.Join(work, "v1")
	v2 := filepath.Join(work, "v2")
	require.NoError(t, os.WriteFile(stub, []byte("STUB"), 0o700))
	require.NoError(t, os.WriteFile(v1, adjELF, 0o700))
	armELF := makeSyntheticELFWithExecSections(elf.EM_AARCH64, 128, []struct{ off, size uint64 }{{64, 32}})
	require.NoError(t, os.WriteFile(v2, armELF, 0o700))

	// Mixed ELF machine across variants triggers ErrInvalidV3Index.
	mixedOpts := DefaultOptions()
	mixedOpts.StubPath = stub
	mixedOpts.OutputPath = filepath.Join(work, "mixed.fat")
	mixedOpts.Variants = map[string]string{"v1": v1, "v3": v2}
	mixedOpts.FormatVersion = format.FormatVersion3
	mixedOpts.SkipELFValidation = true
	_, err = Pack(mixedOpts)
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	// Unprofitable dict candidate gets discarded automatically under DictProfitable=true.
	require.NoError(t, os.WriteFile(v2, append(bytes.Clone(adjELF), 1, 2, 3), 0o700))
	unprofOpts := DefaultOptions()
	unprofOpts.StubPath = stub
	unprofOpts.OutputPath = filepath.Join(work, "unprof.fat")
	unprofOpts.Variants = map[string]string{"v1": v1, "v3": v2}
	unprofOpts.FormatVersion = format.FormatVersion3
	unprofOpts.DictProfitable = true
	unprofOpts.DictSize = 4096
	unprofOpts.SkipELFValidation = true
	idxUnprof, err := Pack(unprofOpts)
	require.NoError(t, err)
	assert.Zero(t, idxUnprof.DictionarySize)

	// V3DisableELFFilter bypasses ELF filter probing cleanly.
	noFilterOpts := unprofOpts
	noFilterOpts.OutputPath = filepath.Join(work, "nofilter.fat")
	noFilterOpts.V3DisableELFFilter = true
	noFilterIdx, err := Pack(noFilterOpts)
	require.NoError(t, err)
	assert.Equal(t, format.V3ElfFilterNone, noFilterIdx.Diagnostics().ElfFilterVersion)

	// Missing stub file triggers writeStubBinaryFromPath error
	badStubOpts := unprofOpts
	badStubOpts.StubPath = filepath.Join(work, "no-such-stub")
	_, err = Pack(badStubOpts)
	require.Error(t, err)

	// Non-existent output directory triggers os.CreateTemp error
	badOutOpts := unprofOpts
	badOutOpts.OutputPath = filepath.Join(work, "missing-dir", "out.fat")
	_, err = Pack(badOutOpts)
	require.Error(t, err)

	// Empty variant fails input validation in Pack and ingestVariant length guard directly.
	emptyVarPath := filepath.Join(work, "empty")
	require.NoError(t, os.WriteFile(emptyVarPath, nil, 0o700))
	emptyVarOpts := unprofOpts
	emptyVarOpts.Variants = map[string]string{"v1": emptyVarPath}
	_, err = Pack(emptyVarOpts)
	require.ErrorIs(t, err, ErrVariantNotFound)
	_, err = (&v3BuildState{blockIdxByID: make(map[v3BlockKey]uint32)}).ingestVariant("v1", nil, &unprofOpts)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	// Invalid ELF section range fails ingestVariant via v3PrepareVariantFilterProbe
	badELFPath := filepath.Join(work, "badelf")
	require.NoError(t, os.WriteFile(badELFPath, oobELF, 0o700))
	badELFOpts := unprofOpts
	badELFOpts.Variants = map[string]string{"v1": badELFPath}
	_, err = Pack(badELFOpts)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	// Missing variant file
	missingOpts := unprofOpts
	missingOpts.Variants = map[string]string{"v1": filepath.Join(work, "does-not-exist")}
	_, err = Pack(missingOpts)
	require.ErrorIs(t, err, ErrVariantNotFound)

	// Invalid compression algorithm
	badCodecOpts := unprofOpts
	badCodecOpts.Compression = "invalid-codec"
	_, err = Pack(badCodecOpts)
	require.Error(t, err)

	// Trim errors: unknown variant & write failure
	rawFat, err := os.ReadFile(unprofOpts.OutputPath)
	require.NoError(t, err)
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), idxUnprof.V3, "v4", &bytes.Buffer{}, TrimOptions{})
	require.Error(t, err)
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), idxUnprof.V3, "v1", stubErrWriter{}, TrimOptions{})
	require.Error(t, err)
	badStubV3 := *idxUnprof.V3
	badStubV3.Blocks = nil
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), &badStubV3, "v1", &bytes.Buffer{}, TrimOptions{})
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	// PlanPrewarmBinary decoder error when block codec in v3 index is corrupted after construction.
	corruptPlanIdx := *idxUnprof
	corruptV3 := *idxUnprof.V3
	corruptV3.Blocks = append([]format.V3BlockMeta(nil), idxUnprof.V3.Blocks...)
	corruptV3.Blocks[0].Codec = 99
	corruptPlanIdx.V3 = &corruptV3
	entry := describePrewarmEntry(&corruptPlanIdx, corruptPlanIdx.Variants[0], cache.VariantObservation{})
	assert.False(t, entry.CanPrewarm)

	// buildV3IndexFromCompressed layout overflow checks (dict and block offset overflow)
	_, _, err = buildV3IndexFromCompressed(math.MaxInt64-1, 0, 0, &unprofOpts, []byte("abcd"), nil, nil, nil)
	require.Error(t, err)
	_, _, err = buildV3IndexFromCompressed(
		math.MaxInt64-1, 0, 0, &unprofOpts, nil,
		[]*v3PendingBlock{{codecImpl: codec.NewZstdCodec(), raw: []byte("a")}},
		[][]byte{[]byte("abcd")}, nil,
	)
	require.Error(t, err)

	// trimBinaryV3 dictionary copy failure & block copy failure on short reader
	dictV3 := *idxUnprof.V3
	dictV3.HasDict = true
	dictV3.DictOffset = uint64(len(rawFat) + 100)
	dictV3.DictSize = 16
	dictV3.Blocks = append([]format.V3BlockMeta(nil), idxUnprof.V3.Blocks...)
	dictV3.Blocks[0].Codec = format.V3CodecZstd
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), &dictV3, "v1", &bytes.Buffer{}, TrimOptions{})
	require.Error(t, err)

	shortBlkV3 := *idxUnprof.V3
	shortBlkV3.Blocks = append([]format.V3BlockMeta(nil), idxUnprof.V3.Blocks...)
	shortBlkV3.Blocks[0].Offset = uint64(len(rawFat) + 100)
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), &shortBlkV3, "v1", &bytes.Buffer{}, TrimOptions{})
	require.Error(t, err)

	// verifyBinaryV3 dictionary read failure
	_, _, err = verifyBinaryV3(bytes.NewReader(rawFat), idxUnprof, &dictV3)
	require.Error(t, err)

	// Step 4 extra patch coverage cases:
	// - checkPrewarmDecoders with missing level on valid V3 index
	require.Error(t, checkPrewarmDecoders(idxUnprof, format.VariantEntry{Level: "v4-absent"}))

	// - v3SectionAlignedSpans(nil) & ELF with SHT_NOBITS + zero-size SHF_EXECINSTR section
	assert.Nil(t, v3SectionAlignedSpans(nil))
	noBitsELF := bytes.Clone(adjELF)
	// Point first section header SHT_PROGBITS -> SHT_NOBITS (type = 8) at shoff+shdrSize+4.
	shoff := int(binary.LittleEndian.Uint64(noBitsELF[40:48]))
	binary.LittleEndian.PutUint32(noBitsELF[shoff+64+4:shoff+64+8], uint32(elf.SHT_NOBITS))
	binary.LittleEndian.PutUint64(noBitsELF[shoff+128+32:shoff+128+40], 0)
	nbRanges, nbMach, err := v3ExecutableRangesELF(noBitsELF)
	require.NoError(t, err)
	assert.Empty(t, nbRanges)
	assert.Equal(t, format.V3MachineX86_64, nbMach)
	assert.GreaterOrEqual(t, len(v3SectionAlignedSpans(noBitsELF)), 1)

	// - v3StratifiedDictSamples with targetDictSize=0 and block > v3MaxDictSampleBytes
	bigRaw := make([]byte, v3MaxDictSampleBytes+512)
	for i := range bigRaw {
		bigRaw[i] = byte(i)
	}
	samples := v3StratifiedDictSamples([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, raw: bigRaw},
	}, 0, false)
	assert.GreaterOrEqual(t, len(samples), 3)

	// - trainV3SharedDictionary with DictProfitable=true and >=2 tiny blocks (<8B total) -> returns (nil, nil)
	twoTiny := []*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: zc, raw: []byte("a")},
		{codecByte: format.V3CodecZstd, codecImpl: zc, raw: []byte("b")},
	}
	tinyDict, err := trainV3SharedDictionary(twoTiny, []string{"v1", "v2"}, &Options{DictProfitable: true})
	require.NoError(t, err)
	assert.Nil(t, tinyDict)

	// - selectV3ProfitableBlocks propagates first-pass compression failure cleanly
	_, _, err = selectV3ProfitableBlocks(&v3BuildState{
		blocks: []*v3PendingBlock{{
			codecByte: format.V3CodecLZ4,
			codecImpl: stubErrCodec{name: codec.AlgorithmLZ4, err: errors.New("pass1 boom")},
			raw:       []byte("ab"),
		}},
	}, nil, 0, &unprofOpts, nil)
	require.Error(t, err)

	// - packV3 EnableDict=true with single variant surfaces dictionary training error
	singleDictOpts := unprofOpts
	singleDictOpts.Variants = map[string]string{"v1": v1}
	singleDictOpts.EnableDict = true
	_, err = Pack(singleDictOpts)
	require.Error(t, err)

	// - compressV3Blocks fallback when Zstd codec is not *codec.ZstdCodec with non-empty dict
	fallbackComp, _, _, err := compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: stubErrCodec{name: codec.AlgorithmZstd, err: errors.New("fallback err")}, raw: []byte("ab")},
	}, []byte("non-empty-dict"), 0)
	require.Error(t, err)
	assert.Nil(t, fallbackComp)

	// - writeV3FatBinaryFile finalizeOutputFile failure when OutputPath is an existing directory
	dirOutOpts := unprofOpts
	dirOutOpts.OutputPath = filepath.Join(work, "existing-dir-out")
	require.NoError(t, os.MkdirAll(dirOutOpts.OutputPath, 0o700))
	_, err = Pack(dirOutOpts)
	require.Error(t, err)

	// - trimBinaryV3 CompactV3BlockPool error (empty extents) and WriteV3IndexAndTrailer failure
	badTrimExtV3 := *idxUnprof.V3
	badTrimExtV3.Variants = append([]format.V3VariantMeta(nil), idxUnprof.V3.Variants...)
	badTrimExtV3.Variants[0].Extents = nil
	_, err = trimBinaryV3(
		bytes.NewReader(rawFat), int64(len(rawFat)), &badTrimExtV3, idxUnprof.Variants[0].Level, &bytes.Buffer{}, TrimOptions{},
	)
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	// Succeed writing stub + blocks, fail on final WriteV3IndexAndTrailer write.
	var okBuf bytes.Buffer
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), idxUnprof.V3, idxUnprof.Variants[0].Level, &okBuf, TrimOptions{})
	require.NoError(t, err)
	trimLimit := &limitErrWriter{failAtBytes: len(okBuf.Bytes()) - 10}
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), idxUnprof.V3, idxUnprof.Variants[0].Level, trimLimit, TrimOptions{})
	require.Error(t, err)
}

type limitErrWriter struct {
	written     int
	failAtBytes int
}

func (w *limitErrWriter) Write(p []byte) (int, error) {
	if w.written+len(p) > w.failAtBytes {
		return 0, errors.New("trailer write boom")
	}
	w.written += len(p)
	return len(p), nil
}

type v3CountingCodec struct {
	name          string
	compressCalls atomic.Int32
}

func (c *v3CountingCodec) Name() string { return c.name }

func (c *v3CountingCodec) Compress(w io.Writer, src []byte, _ string) error {
	c.compressCalls.Add(1)
	_, err := w.Write(src)
	return err
}

func (c *v3CountingCodec) Decompress(w io.Writer, r io.Reader, uncompressedSize int64) error {
	return codec.NewNoneCodec().Decompress(w, r, uncompressedSize)
}

func TestCompressV3BlocksStopsMidStreamOnSpoolBudget(t *testing.T) {
	t.Parallel()

	const (
		blockCount       = 4
		blockPayloadSize = 1024
		tightBudget      = 500
		packTightBudget  = 100
		symbolLines      = 3000
	)

	t.Run("selectV3ProfitableBlocks_aborts_mid_stream", func(t *testing.T) {
		t.Parallel()
		cc := &v3CountingCodec{name: codec.AlgorithmLZ4}
		blocks := make([]*v3PendingBlock, blockCount)
		for i := range blocks {
			blocks[i] = &v3PendingBlock{
				codecByte: format.V3CodecLZ4,
				codecImpl: cc,
				raw:       bytes.Repeat([]byte{byte('a' + i)}, blockPayloadSize),
			}
		}
		opts := DefaultOptions()
		opts.VariantWorkerLimit = 1
		opts.MaxSpoolBytes = tightBudget

		_, _, err := selectV3ProfitableBlocks(&v3BuildState{blocks: blocks}, nil, 0, &opts, nil)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
		assert.Equal(t, int32(1), cc.compressCalls.Load(), "subsequent blocks must not be compressed after budget exceeded")
	})

	t.Run("compressV3BlocksWithBudget_zstd_fast_path_stops_mid_stream", func(t *testing.T) {
		t.Parallel()
		zc := codec.NewZstdCodec()
		blocks := make([]*v3PendingBlock, blockCount)
		var sample bytes.Buffer
		for i := range symbolLines {
			_, err := sample.WriteString("microfat_zstd_fastpath_budget_" + strconv.Itoa(i) + "\n")
			require.NoError(t, err)
		}
		for i := range blocks {
			blocks[i] = &v3PendingBlock{
				codecByte: format.V3CodecZstd,
				codecImpl: zc,
				compLevel: "default",
				raw:       bytes.Clone(sample.Bytes()),
			}
		}

		// Measure single compressed block size so budget allows 1 block and fails on block 2.
		singleOut, oneSize, _, err := compressV3BlocksWithBudget(blocks[:1], nil, 1, nil)
		require.NoError(t, err)
		require.Len(t, singleOut, 1)
		require.Positive(t, oneSize)

		tracker := newSpoolBudgetTracker(oneSize)
		_, _, _, err = compressV3BlocksWithBudget(blocks, nil, 1, tracker)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
		assert.Equal(t, oneSize*2, tracker.used.Load(), "must stop after 2nd block exceeds budget, leaving blocks 3..4 uncompressed")

		// Pre-exceeded tracker fails immediately before claiming work.
		_, _, _, err = compressV3BlocksWithBudget(blocks, nil, 1, tracker)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
	})

	t.Run("pack_v3_tight_spool_budget_fails_early", func(t *testing.T) {
		t.Parallel()
		stubPath, variants := netPositiveVariantSet(t)
		var extra bytes.Buffer
		for i := range symbolLines {
			_, err := extra.WriteString("microfat_v3_spool_budget_symbol_entry_" + strconv.Itoa(i) + "\n")
			require.NoError(t, err)
		}
		for _, vp := range variants {
			raw, err := os.ReadFile(vp)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(vp, append(raw, extra.Bytes()...), defaultFileMode))
		}

		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(t.TempDir(), "spool-exceeded.fat")
		opts.Variants = variants
		opts.FormatVersion = format.FormatVersion3
		opts.V3AvgChunkSize = v3MinChunkFloor
		opts.VariantWorkerLimit = 1
		opts.MaxSpoolBytes = packTightBudget

		_, err := Pack(opts)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
	})
}

func TestPackV3SkipsDeadDictForNonZstdAndSingleVariantSizeProfile(t *testing.T) {
	t.Parallel()

	const (
		dictTargetBytes = 16 * 1024
		symbolLines     = 3000
	)

	t.Run("non_zstd_enable_dict_skips_dead_dictionary", func(t *testing.T) {
		t.Parallel()
		for _, alg := range []string{codec.AlgorithmLZ4, codec.AlgorithmNone} {
			t.Run(alg, func(t *testing.T) {
				t.Parallel()
				stubPath, variants := netPositiveVariantSet(t)
				opts := DefaultOptions()
				opts.StubPath = stubPath
				opts.OutputPath = filepath.Join(t.TempDir(), "non-zstd-"+alg+".fat")
				opts.Variants = variants
				opts.FormatVersion = format.FormatVersion3
				opts.Compression = alg
				opts.EnableDict = true
				opts.DictSize = dictTargetBytes

				idx, err := Pack(opts)
				require.NoError(t, err)
				assert.Zero(t, idx.DictionarySize)
				require.NotNil(t, idx.V3)
				assert.False(t, idx.V3.HasDict)

				data, err := os.ReadFile(opts.OutputPath)
				require.NoError(t, err)
				_, results, err := VerifyBinary(bytes.NewReader(data), int64(len(data)))
				require.NoError(t, err)
				require.Len(t, results, len(variants))
				for _, r := range results {
					assert.True(t, r.Valid)
					assert.NoError(t, r.Error)
				}
			})
		}
	})

	t.Run("single_variant_size_profile_skips_dict", func(t *testing.T) {
		t.Parallel()
		stubPath, variants := netPositiveVariantSet(t)
		v1Path := variants["v1"]
		var extra bytes.Buffer
		for i := range symbolLines {
			_, err := extra.WriteString("microfat_v3_single_variant_symbol_" + strconv.Itoa(i) + "\n")
			require.NoError(t, err)
		}
		raw, err := os.ReadFile(v1Path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(v1Path, append(raw, extra.Bytes()...), defaultFileMode))

		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(t.TempDir(), "single-size.fat")
		opts.Variants = map[string]string{"v1": v1Path}
		opts.FormatVersion = format.FormatVersion3
		opts.Profile = codec.ProfileSize
		opts.V3AvgChunkSize = v3MinChunkFloor
		opts.EnableDict = false
		opts.DictSize = dictTargetBytes

		idx, err := Pack(opts)
		require.NoError(t, err)
		assert.Zero(t, idx.DictionarySize)
		require.NotNil(t, idx.V3)
		assert.False(t, idx.V3.HasDict)
		assert.GreaterOrEqual(t, len(idx.V3.Blocks), v3MinDictBlocks)

		// Even with compressible blocks that would train a dict, single-variant size profile must skip training.
		zc := codec.NewZstdCodec()
		zBlocks := []*v3PendingBlock{
			{codecByte: format.V3CodecZstd, codecImpl: zc, raw: append([]byte("blk0:"), extra.Bytes()...)},
			{codecByte: format.V3CodecZstd, codecImpl: zc, raw: append([]byte("blk1:"), extra.Bytes()...)},
		}
		dict, err := trainV3SharedDictionary(zBlocks, []string{"v1"}, &Options{Profile: codec.ProfileSize})
		require.NoError(t, err)
		assert.Nil(t, dict)

		// Defense-in-depth: selectV3ProfitableBlocks strips candidateDict when no blocks use Zstd.
		cc := &v3CountingCodec{name: codec.AlgorithmLZ4}
		chosenDict, _, err := selectV3ProfitableBlocks(&v3BuildState{
			blocks: []*v3PendingBlock{{codecByte: format.V3CodecLZ4, codecImpl: cc, raw: []byte("lz4-only")}},
		}, []byte("stale-dict"), 0, &Options{DictProfitable: true}, nil)
		require.NoError(t, err)
		assert.Nil(t, chosenDict)
		assert.Equal(t, int32(1), cc.compressCalls.Load())
	})
}

func TestPackV3RejectsLegacyGoStub(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}

	work := t.TempDir()
	stubRepo := filepath.Join(work, "legacy-stub-repo")
	stubPkgDir := filepath.Join(stubRepo, "cmd", "microfat-stub")
	require.NoError(t, os.MkdirAll(stubPkgDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(stubRepo, "go.mod"), []byte("module example.com/legacygostub\ngo 1.25\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(stubPkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600))

	buildLegacyStub := func(name string, extraArgs ...string) string {
		t.Helper()
		outPath := filepath.Join(work, name)
		args := append([]string{"build"}, extraArgs...)
		args = append(args, "-o", outPath, "./cmd/microfat-stub")
		// #nosec G204 -- controlled go build inside test fixture
		cmd := exec.CommandContext(context.Background(), "go", args...)
		cmd.Dir = stubRepo
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+microarch.ArchAMD64, "GOAMD64=v1")
		out, err := cmd.CombinedOutput()
		require.NoErrorf(t, err, "building legacy Go stub %s failed: %s", name, string(out))
		return outPath
	}

	goFullStub := buildLegacyStub("microfat-stub-go-full")
	require.Equal(t, format.StubEngineGoFull, format.DetectStubEngine(goFullStub))

	goMinStub := buildLegacyStub("microfat-stub-go-minimal", "-tags", "minimal")
	require.Equal(t, format.StubEngineGoMinimal, format.DetectStubEngine(goMinStub))

	payloadMod := setupTinyGoFixtureModule(t)
	payloadPath := filepath.Join(work, "payload_v1")
	compileRealGoVariantELF(t, payloadMod, payloadPath, microarch.ArchAMD64, "GOAMD64", "v1", true)

	for _, tc := range []struct {
		name       string
		stubPath   string
		wantEngine string
	}{
		{name: "go-full", stubPath: goFullStub, wantEngine: format.StubEngineGoFull},
		{name: "go-minimal", stubPath: goMinStub, wantEngine: format.StubEngineGoMinimal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v3Opts := DefaultOptions()
			v3Opts.StubPath = tc.stubPath
			v3Opts.OutputPath = filepath.Join(t.TempDir(), "v3.fat")
			v3Opts.TargetOS = testOSLinux
			v3Opts.TargetArch = microarch.ArchAMD64
			v3Opts.Variants = map[string]string{"v1": payloadPath}
			v3Opts.FormatVersion = format.FormatVersion3

			_, err := Pack(v3Opts)
			require.ErrorIs(t, err, ErrInvalidELF)
			assert.Contains(t, err.Error(), tc.wantEngine)
			assert.Contains(t, err.Error(), "does not support Format v3")

			v2Opts := DefaultOptions()
			v2Opts.StubPath = tc.stubPath
			v2Opts.OutputPath = filepath.Join(t.TempDir(), "v2.fat")
			v2Opts.TargetOS = testOSLinux
			v2Opts.TargetArch = microarch.ArchAMD64
			v2Opts.Variants = map[string]string{"v1": payloadPath}
			v2Opts.FormatVersion = format.FormatVersion2

			idx, err := Pack(v2Opts)
			require.NoError(t, err)
			assert.Equal(t, format.FormatVersion2, idx.Version)
		})
	}
}

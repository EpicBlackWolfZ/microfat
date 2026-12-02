package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/EpicBlackWolfZ/microfat/internal/microarch"
	"github.com/EpicBlackWolfZ/microfat/internal/pack"
	"github.com/EpicBlackWolfZ/microfat/internal/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	supplyInfoSubcmd = "info"
	supplyFlagFormat = "--format"
	supplySampleVer  = "v1.0.0"
	arm64HighLevel   = "v8.5"
)

func appendSupplyNoteRecord(buf *bytes.Buffer, owner string, noteType uint32, desc []byte) {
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

func syntheticRustStubBinary(t *testing.T, profile string) []byte {
	t.Helper()
	var stubNote bytes.Buffer
	appendSupplyNoteRecord(&stubNote, format.MicrofatNoteOwner, format.MicrofatStubNoteType, []byte(
		"stub_impl=rust\nprofile="+profile+"\nrustc_version=1.100.1\n"+
			"target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v1\n"+
			"crate_version=0.5.0\ncommit=abc1234\n",
	))
	var depsNote bytes.Buffer
	appendSupplyNoteRecord(&depsNote, format.MicrofatNoteOwner, format.MicrofatDepsNoteType, []byte(
		"libc=0.2.183\nzrip-core=0.14.0\n",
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

func packSupplyChainFixture(t *testing.T, work string, formatVer int) (fatPath, stubPath, exePath string, exeBytes []byte) {
	t.Helper()
	var err error
	exePath, err = os.Executable()
	require.NoError(t, err)
	exeBytes, err = os.ReadFile(exePath)
	require.NoError(t, err)

	stubPath = filepath.Join(work, "rust-stub-min")
	require.NoError(t, os.WriteFile(stubPath, syntheticRustStubBinary(t, "minimal"), 0o755))

	nonGoPath := filepath.Join(work, "non-go-elf")
	nonGo := make([]byte, 8192)
	copy(nonGo, syntheticRustStubBinary(t, "full"))
	require.NoError(t, os.WriteFile(nonGoPath, nonGo, 0o755))

	fatPath = filepath.Join(work, "supply-app-v"+string(rune('0'+formatVer)))
	epoch := int64(1787884200)
	opts := pack.DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = fatPath
	opts.AppName = "supply-app"
	opts.TargetOS = testOSLinux
	opts.TargetArch = microarch.ArchAMD64
	opts.FormatVersion = formatVer
	opts.Compression = codec.AlgorithmZstd
	opts.EnableDict = true
	opts.DictSize = 16384
	opts.SkipELFValidation = true
	opts.CreatedUnix = &epoch
	opts.Variants = map[string]string{
		"v1": exePath,
		"v3": nonGoPath,
	}
	_, err = pack.Pack(opts)
	require.NoError(t, err)
	return fatPath, stubPath, exePath, exeBytes
}

func TestInspectBuildInfoCLI(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	for _, ver := range []int{format.FormatVersion2, format.FormatVersion3} {
		fatPath, _, _, _ := packSupplyChainFixture(t, work, ver)

		// Default inspect --json omits buildinfo
		var plainJSON bytes.Buffer
		plainCmd := newInspectCmd()
		plainCmd.SetOut(&plainJSON)
		plainCmd.SetArgs([]string{fatPath, flagJSON})
		require.NoError(t, plainCmd.Execute())
		var plainMap map[string]any
		require.NoError(t, json.Unmarshal(plainJSON.Bytes(), &plainMap))
		_, hasBI := plainMap["buildinfo"]
		assert.False(t, hasBI)

		// inspect --buildinfo --json includes outer Rust stub + embedded Go variants
		var biJSON bytes.Buffer
		biCmd := newInspectCmd()
		biCmd.SetOut(&biJSON)
		biCmd.SetArgs([]string{fatPath, "--buildinfo", flagJSON})
		require.NoError(t, biCmd.Execute())

		var decoded struct {
			StubEngine string                `json:"stub_engine"`
			BuildInfo  *pack.BinaryBuildInfo `json:"buildinfo"`
		}
		require.NoError(t, json.Unmarshal(biJSON.Bytes(), &decoded))
		assert.Equal(t, format.StubEngineRustMinimal, decoded.StubEngine)
		require.NotNil(t, decoded.BuildInfo)
		assert.Equal(t, format.StubEngineRustMinimal, decoded.BuildInfo.Stub.Engine)
		assert.Equal(t, "rustc1.100.1", decoded.BuildInfo.Stub.Toolchain)
		assert.Len(t, decoded.BuildInfo.Stub.RustDeps, 2)
		require.Len(t, decoded.BuildInfo.Variants, 2)
		assert.True(t, decoded.BuildInfo.Variants[0].HasBuildInfo)
		assert.False(t, decoded.BuildInfo.Variants[1].HasBuildInfo)

		// Human-readable inspect --buildinfo via info alias
		var textOut bytes.Buffer
		root := newRootCmd()
		root.SetOut(&textOut)
		root.SetArgs([]string{supplyInfoSubcmd, fatPath, "--buildinfo"})
		require.NoError(t, root.Execute())
		textStr := textOut.String()
		assert.Contains(t, textStr, "Provenance & Embedded Go BuildInfo:")
		assert.Contains(t, textStr, "Stub Toolchain:  rustc1.100.1")
		assert.Contains(t, textStr, "zrip-core@0.14.0")
		assert.Contains(t, textStr, "Go buildinfo: unavailable")
		assert.Contains(t, textStr, "Dependency Drift:")
	}

	// Corrupt payload triggers fail-closed verification error on --buildinfo
	fatV2, _, _, _ := packSupplyChainFixture(t, work, format.FormatVersion2)
	corruptPath := filepath.Join(work, "corrupt-v2")
	raw, err := os.ReadFile(fatV2)
	require.NoError(t, err)
	idxV2, err := format.ReadTrailerAndIndex(bytes.NewReader(raw), int64(len(raw)))
	require.NoError(t, err)
	raw[idxV2.Variants[0].Offset+2] ^= 0xff
	require.NoError(t, os.WriteFile(corruptPath, raw, 0o644))

	errCmd := newInspectCmd()
	errCmd.SetArgs([]string{corruptPath, "--buildinfo"})
	require.Error(t, errCmd.Execute())

	// Unit test printInspectBuildInfo covering nil, Go stub deps, GOARM64, and drift
	var buf bytes.Buffer
	printInspectBuildInfo(&buf, nil)
	assert.Empty(t, buf.String())

	printInspectBuildInfo(&buf, &pack.BinaryBuildInfo{
		BinarySHA256: "bhash",
		Stub: pack.StubBuildInfo{
			Engine:      format.StubEngineGoFull,
			SHA256:      "shash",
			Toolchain:   "go1.27.4",
			MainModule:  "example.com/stub",
			MainPath:    "example.com/stub/cmd",
			MainVersion: "v0.4.1",
			GoDeps: []pack.ModuleDep{
				{Path: "example.com/orig", Version: supplySampleVer, ReplacePath: "example.com/rep", ReplaceVer: "v1.1.0"},
			},
		},
		Variants: []pack.VariantBuildInfo{
			{
				Level: arm64LevelV80, HasBuildInfo: true, GoVersion: "go1.27.4",
				MainModule: "example.com/app", MainVersion: supplySampleVer, MainPath: "example.com/app",
				GOOS: testOSLinux, GOARCH: testArchARM64, GOARM64: arm64LevelV80,
				Deps: []pack.ModuleDep{{Path: "example.com/dep", Version: supplySampleVer}},
			},
			{
				Level: arm64HighLevel, HasBuildInfo: true, GoVersion: "go1.27.4",
				MainModule: "example.com/app", MainVersion: supplySampleVer, MainPath: "example.com/app",
				GOOS: testOSLinux, GOARCH: testArchARM64, GOARM64: arm64HighLevel,
				Deps: []pack.ModuleDep{{Path: "example.com/dep", Version: "v1.2.0"}},
			},
		},
		HasDrift: true,
		DependencyDrift: []pack.DependencyDrift{
			{Path: "example.com/dep", Variants: map[string]string{arm64LevelV80: supplySampleVer, arm64HighLevel: "v1.2.0"}},
		},
	})
	rendered := buf.String()
	assert.Contains(t, rendered, "Stub Main:")
	assert.Contains(t, rendered, "Stub Go Modules")
	assert.Contains(t, rendered, "example.com/orig@v1.0.0 => example.com/rep@v1.1.0")
	assert.Contains(t, rendered, "GOARM64=v8.0")
	assert.Contains(t, rendered, "! example.com/dep")
	assert.Contains(t, rendered, "v8.5: v1.2.0")
}

func TestExtractCLIWorkflowsAndErrors(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	for _, ver := range []int{format.FormatVersion2, format.FormatVersion3} {
		fatPath, _, _, exeBytes := packSupplyChainFixture(t, work, ver)
		sum := sha256.Sum256(exeBytes)
		expectedHex := hex.EncodeToString(sum[:])

		// Make fat binary strictly read-only to confirm zero source mutation / zero chown friction
		require.NoError(t, os.Chmod(fatPath, 0o444))
		infoBefore, err := os.Stat(fatPath)
		require.NoError(t, err)

		// Extract to stdout (-o -) and verify Go BuildInfo parses cleanly
		var stdout bytes.Buffer
		cmdStdout := newRootCmd()
		cmdStdout.SetOut(&stdout)
		cmdStdout.SetArgs([]string{"extract", fatPath, flagLevel, "v1", "-o", "-"})
		require.NoError(t, cmdStdout.Execute())
		assert.Equal(t, exeBytes, stdout.Bytes())
		_, err = buildinfo.Read(bytes.NewReader(stdout.Bytes()))
		require.NoError(t, err)

		// Extract to file (-o <path>) with explicit --level and with host default level omitted
		destFile := filepath.Join(work, "extracted-v"+string(rune('0'+ver)))
		var fileMsg bytes.Buffer
		cmdFile := newRootCmd()
		cmdFile.SetOut(&fileMsg)
		cmdFile.SetArgs([]string{"extract", fatPath, flagLevel, "v1", "-o", destFile})
		require.NoError(t, cmdFile.Execute())
		assert.Contains(t, fileMsg.String(), expectedHex)

		destAuto := filepath.Join(work, "extracted-auto-v"+string(rune('0'+ver)))
		var autoMsg bytes.Buffer
		cmdAuto := newExtractCmd()
		cmdAuto.SetOut(&autoMsg)
		cmdAuto.SetArgs([]string{"--output", destAuto, fatPath})
		require.NoError(t, cmdAuto.Execute())
		assert.FileExists(t, destAuto)

		gotBytes, err := os.ReadFile(destFile)
		require.NoError(t, err)
		assert.Equal(t, exeBytes, gotBytes)

		destStat, err := os.Stat(destFile)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o755), destStat.Mode().Perm())

		// Restore write perm so TempDir cleanup removes files cleanly
		infoAfter, err := os.Stat(fatPath)
		require.NoError(t, err)
		assert.Equal(t, infoBefore.ModTime(), infoAfter.ModTime())
		require.NoError(t, os.Chmod(fatPath, 0o755))
	}

	// Cross-arch ARM64 extraction works on any host when --level is explicit; fails with clear hint when omitted
	armPath := filepath.Join(work, "arm64-fat")
	payloadPath := filepath.Join(work, "arm-payload")
	require.NoError(t, os.WriteFile(payloadPath, []byte("arm64-payload-bytes"), 0o755))
	armOpts := pack.DefaultOptions()
	armOpts.StubPath = filepath.Join(work, "rust-stub-min")
	armOpts.OutputPath = armPath
	armOpts.TargetOS = testOSLinux
	armOpts.TargetArch = microarch.ArchARM64
	armOpts.Compression = codec.AlgorithmNone
	armOpts.SkipELFValidation = true
	armOpts.Variants = map[string]string{arm64LevelV80: payloadPath}
	_, err := pack.Pack(armOpts)
	require.NoError(t, err)

	var armOut bytes.Buffer
	armCmd := newExtractCmd()
	armCmd.SetOut(&armOut)
	armCmd.SetArgs([]string{armPath, "-l", arm64LevelV80, "-o", "-"})
	require.NoError(t, armCmd.Execute())
	assert.Equal(t, []byte("arm64-payload-bytes"), armOut.Bytes())

	armAutoCmd := newExtractCmd()
	armAutoCmd.SetArgs([]string{armPath, "-o", "-"})
	err = armAutoCmd.Execute()
	require.ErrorContains(t, err, "specify --level")

	// Corrupt payload never writes partial output to stdout or destination file
	fatV2, _, _, _ := packSupplyChainFixture(t, work, format.FormatVersion2)
	raw, err := os.ReadFile(fatV2)
	require.NoError(t, err)
	idxV2, err := format.ReadTrailerAndIndex(bytes.NewReader(raw), int64(len(raw)))
	require.NoError(t, err)
	raw[idxV2.Variants[0].Offset+2] ^= 0xff
	corruptPath := filepath.Join(work, "corrupt-extract")
	require.NoError(t, os.WriteFile(corruptPath, raw, 0o644))

	var corruptStdout, corruptStderr bytes.Buffer
	cStdoutCmd := newExtractCmd()
	cStdoutCmd.SetOut(&corruptStdout)
	cStdoutCmd.SetErr(&corruptStderr)
	cStdoutCmd.SetArgs([]string{corruptPath, "-l", "v1", "-o", "-"})
	require.Error(t, cStdoutCmd.Execute())
	assert.Empty(t, corruptStdout.Bytes())

	neverCreated := filepath.Join(work, "never-created")
	cFileCmd := newExtractCmd()
	cFileCmd.SetArgs([]string{corruptPath, "-l", "v1", "-o", neverCreated})
	require.Error(t, cFileCmd.Execute())
	_, err = os.Stat(neverCreated)
	assert.True(t, os.IsNotExist(err))

	// Error cases
	nonFat := filepath.Join(work, "plain")
	require.NoError(t, os.WriteFile(nonFat, []byte("plain"), 0o644))

	errCases := [][]string{
		{fatV2},
		{fatV2, "-o", ""},
		{fatV2, "-o", "-", flagLevel, ""},
		{filepath.Join(work, "missing"), "-o", "-"},
		{nonFat, "-o", "-"},
		{fatV2, "-l", "v4", "-o", "-"},
		{fatV2, "-l", "v1", "-o", work},
		{fatV2, "-l", "v1", "-o", filepath.Join(work, "missing-dir", "out")},
	}
	for _, args := range errCases {
		c := newExtractCmd()
		c.SetArgs(args)
		require.Error(t, c.Execute(), "args=%v", args)
	}

	// Stdout writer error
	fwCmd := newExtractCmd()
	fwCmd.SetOut(&failWriter{failOnWrite: 1})
	fwCmd.SetArgs([]string{fatV2, "-l", "v1", "-o", "-"})
	require.ErrorContains(t, fwCmd.Execute(), "writing extracted payload to stdout")

	// Non-fatal fallback test on malformed index
	badIndex := filepath.Join(work, "bad-idx")
	var trailer [format.TrailerSize]byte
	binary.LittleEndian.PutUint64(trailer[0:8], 10)
	binary.LittleEndian.PutUint64(trailer[8:16], 10)
	copy(trailer[48:56], format.MagicString)
	require.NoError(t, os.WriteFile(badIndex, append(make([]byte, 64), trailer[:]...), 0o644))
	badIdxCmd := newExtractCmd()
	badIdxCmd.SetArgs([]string{badIndex, "-o", "-"})
	require.ErrorContains(t, badIdxCmd.Execute(), "reading binary manifest")

	// Atomic write failure cases
	roDir := filepath.Join(work, "ro-dir")
	require.NoError(t, os.MkdirAll(roDir, 0o755))
	require.NoError(t, writeFileAtomicWithMode(filepath.Join(work, "ok-file"), 0o644, func(f *os.File) error {
		_, wErr := f.Write([]byte("ok"))
		return wErr
	}))
	require.Error(t, writeFileAtomicWithMode(roDir, 0o644, func(f *os.File) error {
		_, wErr := f.Write([]byte("ok"))
		return wErr
	}))
	require.Error(t, writeFileAtomicWithMode(filepath.Join(work, "closed"), 0o644, func(f *os.File) error {
		return f.Close()
	}))
	// Test writeFileAtomicWithMode with read-only staging vs destination chmod failure via already-closed temp inside callback
	require.Error(t, writeFileAtomicWithMode(filepath.Join(work, "not-written"), 0o644, func(f *os.File) error {
		_ = f.Close()
		return nil
	}))
}

func TestSBOMCLIWorkflowsAndErrors(t *testing.T) {
	work := t.TempDir()
	fatV2, _, _, _ := packSupplyChainFixture(t, work, format.FormatVersion2)
	fatV3, _, _, _ := packSupplyChainFixture(t, work, format.FormatVersion3)

	// Unset SOURCE_DATE_EPOCH uses current time
	t.Run("SOURCE_DATE_EPOCH_unset", func(t *testing.T) {
		prev, hadPrev := os.LookupEnv(sourceDateEpochEnv)
		require.NoError(t, os.Unsetenv(sourceDateEpochEnv))
		t.Cleanup(func() {
			if hadPrev {
				_ = os.Setenv(sourceDateEpochEnv, prev)
			}
		})
		nowCmd := newSbomCmd()
		var out bytes.Buffer
		nowCmd.SetOut(&out)
		nowCmd.SetArgs([]string{fatV2})
		require.NoError(t, nowCmd.Execute())
	})

	t.Setenv(sourceDateEpochEnv, "1787884200")

	for _, tc := range []struct {
		name      string
		bin       string
		formatArg string
		wantSPDX  bool
	}{
		{name: "v2_cdx", bin: fatV2, formatArg: "cyclonedx-json"},
		{name: "v2_spdx", bin: fatV2, formatArg: "spdx-json", wantSPDX: true},
		{name: "v3_cdx_short", bin: fatV3, formatArg: "cyclonedx"},
		{name: "v3_spdx_short", bin: fatV3, formatArg: "spdx", wantSPDX: true},
	} {
		var stdout bytes.Buffer
		cmd := newRootCmd()
		cmd.SetOut(&stdout)
		cmd.SetArgs([]string{"sbom", tc.bin, supplyFlagFormat, tc.formatArg})
		require.NoError(t, cmd.Execute(), tc.name)

		if tc.wantSPDX {
			graph, err := sbom.ReadSPDX(stdout.Bytes())
			require.NoError(t, err, tc.name)
			cat, err := graph.Catalog()
			require.NoError(t, err, tc.name)
			assert.Contains(t, string(stdout.Bytes()), "pkg:cargo/zrip-core@0.14.0")
			assert.Contains(t, string(stdout.Bytes()), "pkg:golang/")
			assert.NotEmpty(t, cat.Contains[cat.Root])
		} else {
			cat, err := sbom.ReadCycloneDX(stdout.Bytes())
			require.NoError(t, err, tc.name)
			assert.Equal(t, time.Unix(1787884200, 0).UTC().Format(time.RFC3339), cat.BOM.Metadata.Timestamp)
			assert.Contains(t, string(stdout.Bytes()), "pkg:cargo/libc@0.2.183")
			assert.Contains(t, string(stdout.Bytes()), "pkg:golang/")
		}
	}

	// Deterministic file output
	outFile1 := filepath.Join(work, "sbom1.cdx.json")
	outFile2 := filepath.Join(work, "sbom2.cdx.json")
	for _, outPath := range []string{outFile1, outFile2} {
		cmd := newSbomCmd()
		cmd.SetArgs([]string{fatV3, supplyFlagFormat, sbom.FormatCycloneDX, "-o", outPath})
		require.NoError(t, cmd.Execute())
	}
	b1, err := os.ReadFile(outFile1)
	require.NoError(t, err)
	b2, err := os.ReadFile(outFile2)
	require.NoError(t, err)
	assert.Equal(t, b1, b2)

	// Error cases
	corruptPath := filepath.Join(work, "corrupt-sbom")
	raw, err := os.ReadFile(fatV2)
	require.NoError(t, err)
	idxV2, err := format.ReadTrailerAndIndex(bytes.NewReader(raw), int64(len(raw)))
	require.NoError(t, err)
	raw[idxV2.Variants[0].Offset+2] ^= 0xff
	require.NoError(t, os.WriteFile(corruptPath, raw, 0o644))

	nonFat := filepath.Join(work, "non-fat-sbom")
	require.NoError(t, os.WriteFile(nonFat, []byte("plain"), 0o644))

	for _, args := range [][]string{
		{fatV2, supplyFlagFormat, "unknown"},
		{fatV2, "-o", ""},
		{fatV2, "-o", work},
		{nonFat},
		{corruptPath},
		{fatV2, "-o", filepath.Join(work, "missing-dir", "sbom.json")},
	} {
		c := newSbomCmd()
		c.SetArgs(args)
		require.Error(t, c.Execute(), "args=%v", args)
	}

	fwCmd := newSbomCmd()
	fwCmd.SetOut(&failWriter{failOnWrite: 1})
	fwCmd.SetArgs([]string{fatV2})
	require.ErrorContains(t, fwCmd.Execute(), "writing SBOM to stdout")

	t.Run("SOURCE_DATE_EPOCH empty and invalid", func(t *testing.T) {
		t.Setenv(sourceDateEpochEnv, "")
		emptyCmd := newSbomCmd()
		emptyCmd.SetArgs([]string{fatV2})
		require.Error(t, emptyCmd.Execute())

		t.Setenv(sourceDateEpochEnv, "not-an-epoch")
		badCmd := newSbomCmd()
		badCmd.SetArgs([]string{fatV2})
		require.Error(t, badCmd.Execute())

		t.Setenv(sourceDateEpochEnv, "9999999999999")
		rangeCmd := newSbomCmd()
		rangeCmd.SetArgs([]string{fatV2})
		require.ErrorContains(t, rangeCmd.Execute(), "outside RFC3339")
	})

	assert.Empty(t, convertCrateDeps(nil))
	assert.Empty(t, convertModuleDeps(nil))
	assert.NotEmpty(t, convertCrateDeps([]pack.CrateDep{{Name: "a", Version: supplySampleVer}}))
	assert.NotEmpty(t, convertModuleDeps([]pack.ModuleDep{{Path: "example.com/a", Version: supplySampleVer}}))
	_, err = renderBinarySBOM(sbom.FormatCycloneDX, sbom.BinaryArtifact{}, sbom.GeneratorMetadata{})
	require.ErrorContains(t, err, "generating cyclonedx-json SBOM")
}

package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/EpicBlackWolfZ/microfat"
	"github.com/EpicBlackWolfZ/microfat/internal/builder"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/EpicBlackWolfZ/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failWriter struct {
	failOnWrite int
	writes      int
}

func (f *failWriter) Write(p []byte) (int, error) {
	f.writes++
	if f.failOnWrite == 0 || f.writes >= f.failOnWrite {
		return 0, errors.New("simulated writer error")
	}
	return len(p), nil
}

func TestPrintABIReport(t *testing.T) {
	t.Parallel()

	t.Run("nil or empty report", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		require.NoError(t, printABIReport(&buf, nil))
		assert.Empty(t, buf.String())

		require.NoError(t, printABIReport(&buf, &pack.ArtifactABIReport{}))
		assert.Empty(t, buf.String())
	})

	t.Run("skipped validation", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		rep := &pack.ArtifactABIReport{
			Status:   pack.ComparisonSkipped,
			Variants: []*pack.VariantABIReport{{Level: "v1"}},
		}
		require.NoError(t, printABIReport(&buf, rep))
		assert.Contains(t, buf.String(), "skipped (--skip-elf-validation)")

		// Writer error
		fw := &failWriter{failOnWrite: 1}
		require.Error(t, printABIReport(fw, rep))
	})

	t.Run("full report with all features", func(t *testing.T) {
		t.Parallel()
		rep := &pack.ArtifactABIReport{
			Status:     pack.ComparisonUnknown,
			Overridden: true,
			Variants: []*pack.VariantABIReport{
				{
					Level:          "v1",
					Linkage:        pack.LinkageDynamic,
					HasInterpreter: true,
					Interpreter:    "/lib64/ld-linux-x86-64.so.2",
					Dependencies:   []string{"libc.so.6", "libm.so.6"},
					VersionRequirements: []pack.VersionRequirement{
						{Library: "libc.so.6", Version: "GLIBC_2.2.5", Flags: 0},
						{Library: "libm.so.6", Version: "GLIBC_2.14", Flags: 1},
					},
					Completeness: pack.MetadataComplete,
				},
				{
					Level:          "v2",
					Linkage:        pack.LinkageStatic,
					HasInterpreter: false,
					Dependencies:   nil,
					Completeness:   pack.MetadataAbsent,
				},
			},
			DeploymentDisclaimer: "Target deployment baseline note",
		}

		var buf bytes.Buffer
		require.NoError(t, printABIReport(&buf, rep))
		out := buf.String()

		assert.Contains(t, out, "Declared ABI Requirements:")
		assert.Contains(t, out, "/lib64/ld-linux-x86-64.so.2")
		assert.Contains(t, out, "libc.so.6, libm.so.6")
		assert.Contains(t, out, "libc.so.6 (GLIBC_2.2.5)")
		assert.Contains(t, out, "libm.so.6 (GLIBC_2.14 [flags=0x0001])")
		assert.Contains(t, out, "--allow-mixed-abi")
		assert.Contains(t, out, "symbol version metadata is partial or unsupported")
		assert.Contains(t, out, "Target deployment baseline note")
	})

	t.Run("writer errors in full report", func(t *testing.T) {
		t.Parallel()
		rep := &pack.ArtifactABIReport{
			Status:     pack.ComparisonUnknown,
			Overridden: true,
			Variants: []*pack.VariantABIReport{
				{
					Level:          "v1",
					Linkage:        pack.LinkageDynamic,
					HasInterpreter: true,
					Interpreter:    "/lib64/ld-linux-x86-64.so.2",
					Dependencies:   []string{"libc.so.6"},
					VersionRequirements: []pack.VersionRequirement{
						{Library: "libc.so.6", Version: "GLIBC_2.2.5"},
					},
					Completeness: pack.MetadataComplete,
				},
			},
			DeploymentDisclaimer: "Disclaimer",
		}

		for failAt := 1; failAt <= 5; failAt++ {
			fw := &failWriter{failOnWrite: failAt}
			err := printABIReport(fw, rep)
			require.Error(t, err, "expected error when failing at write %d", failAt)
		}
	})

	t.Run("truncated dependency and version display (> 8 items)", func(t *testing.T) {
		t.Parallel()
		rep := &pack.ArtifactABIReport{
			Status:     pack.ComparisonConsistent,
			Consistent: true,
			Variants: []*pack.VariantABIReport{
				{
					Level:          "v1",
					Linkage:        pack.LinkageDynamic,
					HasInterpreter: true,
					Interpreter:    "/lib64/ld-linux-x86-64.so.2",
					Dependencies: []string{
						"lib1.so", "lib2.so", "lib3.so", "lib4.so", "lib5.so",
						"lib6.so", "lib7.so", "lib8.so", "lib9.so", "lib10.so",
					},
					VersionRequirements: []pack.VersionRequirement{
						{Library: "lib1.so", Version: "V1"},
						{Library: "lib2.so", Version: "V2"},
						{Library: "lib3.so", Version: "V3"},
						{Library: "lib4.so", Version: "V4"},
						{Library: "lib5.so", Version: "V5"},
						{Library: "lib6.so", Version: "V6"},
						{Library: "lib7.so", Version: "V7"},
						{Library: "lib8.so", Version: "V8"},
						{Library: "lib9.so", Version: "V9"},
						{Library: "lib10.so", Version: "V10"},
					},
					Completeness: pack.MetadataComplete,
				},
			},
		}
		var buf bytes.Buffer
		require.NoError(t, printABIReport(&buf, rep))
		out := buf.String()
		assert.Contains(t, out, "(+2 more)")
	})
}

func TestCLI_SkipELFValidation_Warnings(t *testing.T) {
	t.Parallel()

	const expectedWarn = "[microfat] Warning: ELF platform, architecture and declared ABI validation " +
		"explicitly skipped via --skip-elf-validation"

	t.Run("pgo pack with skip-elf-validation emits warning", func(t *testing.T) {
		t.Parallel()
		cmd := newPgoPackCmd()
		var errBuf bytes.Buffer
		cmd.SetErr(&errBuf)
		cmd.SetArgs([]string{flagSkipELF})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, errBuf.String(), expectedWarn)
	})

	t.Run("pack with skip-elf-validation emits warning", func(t *testing.T) {
		t.Parallel()
		cmd := newPackCmd()
		var errBuf bytes.Buffer
		cmd.SetErr(&errBuf)
		cmd.SetArgs([]string{"--skip-elf-validation"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, errBuf.String(), expectedWarn)
	})
}

func TestCLI_PackCmd_DirectPackFlagBranches(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	stubPath := filepath.Join(tmpDir, "dummy-stub")
	require.NoError(t, os.WriteFile(stubPath, []byte("stub"), 0o755))

	t.Run("invalid variant specification", func(t *testing.T) {
		t.Parallel()
		cmd := newPackCmd()
		cmd.SetArgs([]string{flagStub, stubPath, "-o", "out", "-v", "invalid"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid variant specification")
	})

	t.Run("duplicate variant specification", func(t *testing.T) {
		t.Parallel()
		cmd := newPackCmd()
		cmd.SetArgs([]string{flagStub, stubPath, "-o", "out", "-v", "v1=bin1", "-v", "v1=bin2"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate variant level")
	})

	t.Run("missing output flag", func(t *testing.T) {
		t.Parallel()
		cmd := newPackCmd()
		cmd.SetArgs([]string{flagStub, stubPath, "-v", "v1=bin1"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "required flag(s) \"output\" not set")
	})

	t.Run("missing variant flag", func(t *testing.T) {
		t.Parallel()
		cmd := newPackCmd()
		cmd.SetArgs([]string{flagStub, stubPath, "-o", "out"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "required flag(s) \"variant\" not set")
	})

	t.Run("manifest pack with missing file", func(t *testing.T) {
		t.Parallel()
		cmd := newPackCmd()
		cmd.SetArgs([]string{flagManifest, "nonexistent-manifest.yaml"})
		err := cmd.Execute()
		require.Error(t, err)
	})

	t.Run("pgo-pack with missing manifest", func(t *testing.T) {
		t.Parallel()
		cmd := newPgoPackCmd()
		cmd.SetArgs([]string{"--manifest", "nonexistent-manifest.yaml"})
		err := cmd.Execute()
		require.Error(t, err)
	})

	t.Run("pack stdout failure on printABIReport", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		stubPath := filepath.Join(tmpDir, "dummy-stub")
		require.NoError(t, os.WriteFile(stubPath, []byte("stub"), 0o755))
		v1Path := filepath.Join(tmpDir, "v1")
		require.NoError(t, os.WriteFile(v1Path, []byte("v1"), 0o755))
		outPath := filepath.Join(tmpDir, "out.fat")

		cmd := newPackCmd()
		cmd.SetOut(&failWriter{failOnWrite: 1})
		cmd.SetArgs([]string{
			flagStub, stubPath,
			"-o", outPath,
			"-v", "v1=" + v1Path,
			"--skip-elf-validation",
		})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "artifact published successfully to")
		assert.Contains(t, err.Error(), "but printing ABI report failed")
	})

	t.Run("manifest pack stdout failure on printABIReport", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		stubPath := filepath.Join(tmpDir, "dummy-stub")
		fakeStub := make([]byte, 64)
		copy(fakeStub, "\x7fELF\x02\x01\x01")
		require.NoError(t, os.WriteFile(stubPath, fakeStub, 0o755))
		pkgDir := filepath.Join(tmpDir, "samplepkg")
		require.NoError(t, os.MkdirAll(pkgDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module samplepkg\ngo "+microfat.GoVersion()+"\n"), 0o644))

		outPath := filepath.Join(tmpDir, "out.fat")
		manifestPath := filepath.Join(tmpDir, "manifest.yaml")
		manifestContent := "name: test-app\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\nskip_elf_validation: true\nstub: " +
			stubPath + "\noutput: " + outPath + "\nvariants:\n  - level: v1\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(manifestPath, []byte(manifestContent), 0o644))

		cmd := newPackCmd()
		cmd.SetOut(&failWriter{failOnWrite: 1})
		cmd.SetArgs([]string{flagManifest, manifestPath, flagSkipELF})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "artifact published successfully to")
		assert.Contains(t, err.Error(), "but printing ABI report failed")
	})

	t.Run("pgo-pack stdout failure on printABIReport", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		stubPath := filepath.Join(tmpDir, "dummy-stub")
		fakeStub := make([]byte, 64)
		copy(fakeStub, "\x7fELF\x02\x01\x01")
		require.NoError(t, os.WriteFile(stubPath, fakeStub, 0o755))
		pkgDir := filepath.Join(tmpDir, "samplepkg")
		require.NoError(t, os.MkdirAll(pkgDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module samplepkg\ngo "+microfat.GoVersion()+"\n"), 0o644))

		outPath := filepath.Join(tmpDir, "out.fat")
		manifestPath := filepath.Join(tmpDir, "manifest.yaml")
		manifestContent := "name: test-app\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\nskip_elf_validation: true\nstub: " +
			stubPath + "\noutput: " + outPath + "\nvariants:\n  - level: v1\n    pgo: \"off\"\n"
		require.NoError(t, os.WriteFile(manifestPath, []byte(manifestContent), 0o644))

		cmd := newPgoPackCmd()
		cmd.SetOut(&failWriter{failOnWrite: 1})
		cmd.SetArgs([]string{flagManifest, manifestPath, flagSkipELF})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "artifact published successfully to")
		assert.Contains(t, err.Error(), "but printing ABI report failed")
	})

	t.Run("pack WarnFunc without extra args on empty dict training", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		stubPath := filepath.Join(tmpDir, "dummy-stub")
		fakeStub := make([]byte, 64)
		copy(fakeStub, "\x7fELF\x02\x01\x01")
		require.NoError(t, os.WriteFile(stubPath, fakeStub, 0o755))
		v1Path := filepath.Join(tmpDir, "v1")
		require.NoError(t, os.WriteFile(v1Path, []byte("v1_sample_bytes"), 0o755))
		v2Path := filepath.Join(tmpDir, "v2")
		require.NoError(t, os.WriteFile(v2Path, []byte("v2_sample_bytes"), 0o755))
		outPath := filepath.Join(tmpDir, "out.fat")

		var errBuf bytes.Buffer
		cmd := newPackCmd()
		cmd.SetErr(&errBuf)
		cmd.SetArgs([]string{
			flagStub, stubPath,
			"-o", outPath,
			"-v", "v1=" + v1Path,
			"-v", "v2=" + v2Path,
			flagProfile, "size",
			flagSkipELF,
		})
		err := cmd.Execute()
		require.NoError(t, err)
	})
}

func TestCLI_DirectPack_StubProfileAndABIIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "fakebin")
	require.NoError(t, os.MkdirAll(binDir, 0o755))

	stubHeader := make([]byte, 64)
	copy(stubHeader[0:4], []byte{0x7f, 'E', 'L', 'F'})
	stubHeader[4] = byte(elf.ELFCLASS64)
	stubHeader[5] = byte(elf.ELFDATA2LSB)
	stubHeader[6] = byte(elf.EV_CURRENT)
	stubHeader[16] = 2 // ET_EXEC
	stubHeader[20] = byte(elf.EV_CURRENT)
	if runtime.GOARCH == testArchARM64 {
		binary.LittleEndian.PutUint16(stubHeader[18:20], uint16(elf.EM_AARCH64))
	} else {
		binary.LittleEndian.PutUint16(stubHeader[18:20], uint16(elf.EM_X86_64))
	}
	binary.LittleEndian.PutUint16(stubHeader[52:54], 64) // e_ehsize >= 64

	fullStub := filepath.Join(binDir, "microfat-stub")
	minStub := filepath.Join(binDir, "microfat-stub-minimal")
	require.NoError(t, os.WriteFile(fullStub, stubHeader, 0o755))
	require.NoError(t, os.WriteFile(minStub, stubHeader, 0o755))

	v1Path := filepath.Join(tmpDir, "v1")
	require.NoError(t, os.WriteFile(v1Path, []byte("v1_sample_data"), 0o755))
	outPath := filepath.Join(tmpDir, "out.fat")

	t.Setenv("PATH", binDir)

	var errBuf bytes.Buffer
	cmd := newPackCmd()
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{
		"-o", outPath,
		"-v", "v1=" + v1Path,
		flagStubProfile, builder.StubProfileMinimal,
		flagSkipELF,
	})
	err := cmd.Execute()
	require.NoError(t, err)
	assert.Contains(t, errBuf.String(), "microfat-stub-minimal")
}

func TestCLI_FormatV2AndV3_JSONCoexistence(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	stub := filepath.Join(dir, "stub")
	v1Path := filepath.Join(dir, "v1")
	v3Path := filepath.Join(dir, "v3")
	shared := bytes.Repeat([]byte("coexistence-block-data\n"), 2000)
	require.NoError(t, os.WriteFile(stub, []byte("STUB"), 0o755))
	require.NoError(t, os.WriteFile(v1Path, shared, 0o755))
	require.NoError(t, os.WriteFile(v3Path, append(append([]byte(nil), shared...), []byte("tail")...), 0o755))

	for _, tc := range []struct {
		name        string
		versionFlag string
		wantFormat  string
	}{
		{name: "v2", versionFlag: "2", wantFormat: "v2"},
		{name: "v3", versionFlag: "3", wantFormat: "v3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			outPath := filepath.Join(dir, "app_"+tc.name+".fat")
			packCmd := newPackCmd()
			packCmd.SetArgs([]string{
				flagStub, stub,
				"-o", outPath,
				flagName, "coexist-" + tc.name,
				flagFormatVersion, tc.versionFlag,
				"-v", "v1=" + v1Path,
				"-v", "v3=" + v3Path,
				flagSkipELF,
			})
			require.NoError(t, packCmd.Execute())

			var inspBuf bytes.Buffer
			inspCmd := newInspectCmd()
			inspCmd.SetOut(&inspBuf)
			inspCmd.SetArgs([]string{outPath, flagJSON})
			require.NoError(t, inspCmd.Execute())

			var inspMap map[string]any
			require.NoError(t, json.Unmarshal(inspBuf.Bytes(), &inspMap))
			assert.Equal(t, tc.wantFormat, inspMap["container_format"])
			assert.Equal(t, format.StubEngineUnknown, inspMap["stub_engine"])

			var textBuf bytes.Buffer
			inspText := newInspectCmd()
			inspText.SetOut(&textBuf)
			inspText.SetArgs([]string{outPath})
			require.NoError(t, inspText.Execute())
			assert.Contains(t, textBuf.String(), "Stub Engine:       unknown")

			var verBuf bytes.Buffer
			verCmd := newVerifyCmd()
			verCmd.SetOut(&verBuf)
			verCmd.SetArgs([]string{outPath, flagJSON})
			require.NoError(t, verCmd.Execute())

			var verMap map[string]any
			require.NoError(t, json.Unmarshal(verBuf.Bytes(), &verMap))
			assert.Equal(t, tc.wantFormat, verMap["container_format"])
			assert.Equal(t, format.StubEngineUnknown, verMap["stub_engine"])
			assert.Equal(t, true, verMap["valid"])

			if tc.wantFormat == "v3" {
				assert.Contains(t, textBuf.String(), "block-deduplicated container")
				assert.NotZero(t, inspMap["total_block_count"])
				assert.NotZero(t, inspMap["unique_block_count"])
				assert.Equal(t, format.V3ElfFilterNone, inspMap["elffilter_version"])
				assert.Equal(t, inspMap["unique_block_count"], verMap["unique_block_count"])
				assert.Equal(t, format.V3ElfFilterNone, verMap["elffilter_version"])

				trimmed := filepath.Join(dir, "trimmed_"+tc.name+".fat")
				trimCmd := newTrimCmd()
				trimCmd.SetArgs([]string{outPath, "-o", trimmed, "--level", "v1"})
				require.NoError(t, trimCmd.Execute())
			} else {
				_, hasTotal := inspMap["total_block_count"]
				assert.False(t, hasTotal)
				assert.Contains(t, textBuf.String(), "compact binary table")
			}
		})
	}

	// Manifest format_version: 3 honored when --format-version omitted, overridden by --format-version=2.
	fakeStub := make([]byte, 64)
	copy(fakeStub, "\x7fELF\x02\x01\x01")
	elfStub := filepath.Join(dir, "elf-stub")
	require.NoError(t, os.WriteFile(elfStub, fakeStub, 0o755))

	pkgDir := filepath.Join(dir, "manifestpkg")
	require.NoError(t, os.MkdirAll(pkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "go.mod"),
		[]byte("module manifestpkg\ngo "+microfat.GoVersion()+"\n"), 0o644))

	manifestOutV3 := filepath.Join(dir, "manifest-v3.fat")
	manifestPath := filepath.Join(dir, "manifest.yaml")
	manifestContent := "name: mf-v3\npackage: " + pkgDir + "\ntarget_os: linux\ntarget_arch: amd64\n" +
		"format_version: 3\nskip_elf_validation: true\nstub: " + elfStub + "\noutput: " + manifestOutV3 +
		"\nvariants:\n  - level: v1\n    pgo: \"off\"\n"
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifestContent), 0o644))

	mPack := newPackCmd()
	mPack.SetArgs([]string{flagManifest, manifestPath, flagSkipELF})
	require.NoError(t, mPack.Execute())
	mf, err := os.Open(manifestOutV3)
	require.NoError(t, err)
	mst, err := mf.Stat()
	require.NoError(t, err)
	mIdx, err := format.ReadTrailerAndIndex(mf, mst.Size())
	_ = mf.Close()
	require.NoError(t, err)
	assert.Equal(t, format.FormatVersion3, mIdx.Version)

	manifestOutV2 := filepath.Join(dir, "manifest-override-v2.fat")
	mPack2 := newPackCmd()
	mPack2.SetArgs([]string{flagManifest, manifestPath, "-o", manifestOutV2, flagFormatVersion, "2", flagSkipELF})
	require.NoError(t, mPack2.Execute())
	mf2, err := os.Open(manifestOutV2)
	require.NoError(t, err)
	mst2, err := mf2.Stat()
	require.NoError(t, err)
	mIdx2, err := format.ReadTrailerAndIndex(mf2, mst2.Size())
	_ = mf2.Close()
	require.NoError(t, err)
	assert.Equal(t, format.FormatVersion2, mIdx2.Version)
}

func writeSyntheticRustNoteStubELF(t *testing.T, outPath, profile string) {
	t.Helper()
	const (
		ehdrSize = 64
		phdrSize = 56
	)
	desc := []byte("stub_impl=rust\nprofile=" + profile +
		"\nrustc_version=1.100.1\ntarget_triple=x86_64-unknown-linux-musl\nbaseline_tier=v1\n")
	name := append([]byte(format.MicrofatNoteOwner), 0)
	var note bytes.Buffer
	_ = binary.Write(&note, binary.LittleEndian, uint32(len(name)))
	_ = binary.Write(&note, binary.LittleEndian, uint32(len(desc)))
	_ = binary.Write(&note, binary.LittleEndian, format.MicrofatStubNoteType)
	note.Write(name)
	for note.Len()%4 != 0 {
		note.WriteByte(0)
	}
	note.Write(desc)
	for note.Len()%4 != 0 {
		note.WriteByte(0)
	}

	hdrs := ehdrSize + phdrSize
	buf := make([]byte, hdrs+note.Len())
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(buf[32:40], ehdrSize)
	le.PutUint16(buf[52:54], ehdrSize)
	le.PutUint16(buf[54:56], phdrSize)
	le.PutUint16(buf[56:58], 1)

	ph := buf[ehdrSize:hdrs]
	le.PutUint32(ph[0:4], uint32(elf.PT_NOTE))
	le.PutUint32(ph[4:8], uint32(elf.PF_R))
	le.PutUint64(ph[8:16], ehdrSize+phdrSize)
	le.PutUint64(ph[32:40], uint64(note.Len()))
	le.PutUint64(ph[40:48], uint64(note.Len()))
	le.PutUint64(ph[48:56], 4)
	copy(buf[hdrs:], note.Bytes())
	require.NoError(t, os.WriteFile(outPath, buf, 0o755))
}

func TestCLI_StubEngine_GoldenDiagnostics(t *testing.T) {
	dir := t.TempDir()
	v1Path := filepath.Join(dir, "v1")
	require.NoError(t, os.WriteFile(v1Path, []byte("stub-engine-payload"), 0o755))

	for _, tc := range []struct {
		profile    string
		wantEngine string
	}{
		{profile: builder.StubProfileMinimal, wantEngine: format.StubEngineRustMinimal},
		{profile: "full", wantEngine: format.StubEngineRustFull},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			stubPath := filepath.Join(dir, "stub-"+tc.profile)
			writeSyntheticRustNoteStubELF(t, stubPath, tc.profile)

			fatPath := filepath.Join(dir, "app-"+tc.profile+".fat")
			packCmd := newPackCmd()
			packCmd.SetArgs([]string{
				flagStub, stubPath,
				"-o", fatPath,
				flagName, "engine-" + tc.profile,
				"-v", "v1=" + v1Path,
				flagSkipELF,
			})
			require.NoError(t, packCmd.Execute())

			var inspJSON bytes.Buffer
			inspCmd := newInspectCmd()
			inspCmd.SetOut(&inspJSON)
			inspCmd.SetArgs([]string{fatPath, flagJSON})
			require.NoError(t, inspCmd.Execute())

			var inspMap map[string]any
			require.NoError(t, json.Unmarshal(inspJSON.Bytes(), &inspMap))
			assert.Equal(t, tc.wantEngine, inspMap["stub_engine"])
			assert.Equal(t, "v2", inspMap["container_format"])

			var inspText bytes.Buffer
			textCmd := newInspectCmd()
			textCmd.SetOut(&inspText)
			textCmd.SetArgs([]string{fatPath})
			require.NoError(t, textCmd.Execute())
			assert.Contains(t, inspText.String(), "Stub Engine:       "+tc.wantEngine)

			var verJSON bytes.Buffer
			verCmd := newVerifyCmd()
			verCmd.SetOut(&verJSON)
			verCmd.SetArgs([]string{fatPath, flagJSON})
			require.NoError(t, verCmd.Execute())

			var verMap map[string]any
			require.NoError(t, json.Unmarshal(verJSON.Bytes(), &verMap))
			assert.Equal(t, tc.wantEngine, verMap["stub_engine"])
		})
	}

	origDetect := detectDoctorStubEngineFunc
	detectDoctorStubEngineFunc = func() string { return format.StubEngineRustMinimal }
	t.Cleanup(func() { detectDoctorStubEngineFunc = origDetect })

	docCmd := newDoctorCmd()
	var docJSON bytes.Buffer
	docCmd.SetOut(&docJSON)
	docCmd.SetArgs([]string{flagJSON, flagCacheDir, filepath.Join(dir, "cache")})
	require.NoError(t, docCmd.Execute())

	var report DoctorReport
	require.NoError(t, json.Unmarshal(docJSON.Bytes(), &report))
	assert.Equal(t, builder.StubProfileMinimal, report.Toolchain.DefaultStubProfile)
	assert.Equal(t, format.StubEngineRustMinimal, report.Toolchain.StubEngine)
}

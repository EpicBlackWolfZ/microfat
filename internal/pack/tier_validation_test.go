package pack

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/microarch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func inlineArchPlatformELF(t *testing.T, machine elf.Machine, module string) []byte {
	t.Helper()
	data := inlinePlatformELF(t, module)
	binary.LittleEndian.PutUint16(data[elfEhdrMachineOff:elfEhdrMachineEnd], uint16(machine))
	return data
}

func appendPTNoteToDummyELF(t *testing.T, machine elf.Machine, notePayload []byte, oversized bool) []byte {
	t.Helper()
	path := createDummyELF(t, t.TempDir(), "rust-stub", uint16(machine), byte(elf.ELFCLASS64))
	base, err := os.ReadFile(path)
	require.NoError(t, err)

	// Rebuild a minimal valid 64-bit ELF with PT_LOAD + PT_NOTE without section headers.
	const phoff = 64
	const phCount = 2
	const phSize = 56
	hdrEnd := phoff + phCount*phSize
	text := []byte{0xc3} // ret
	textOff := uint64(hdrEnd)
	if len(base) > hdrEnd {
		text = base[64:]
	}
	noteOff := textOff + uint64(len(text))

	out := make([]byte, noteOff+uint64(len(notePayload)))
	copy(out[0:4], "\x7fELF")
	out[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	out[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	out[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(out[elfEhdrTypeOff:elfEhdrTypeEnd], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(out[elfEhdrMachineOff:elfEhdrMachineEnd], uint16(machine))
	binary.LittleEndian.PutUint32(out[elfEhdrVersionOff:elfEhdrVersionEnd], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(out[elfEhdrEntryOff:elfEhdrEntryEnd], platformBaseAddress+textOff)
	binary.LittleEndian.PutUint64(out[elfEhdrPhoffOff:elfEhdrPhoffEnd], phoff)
	binary.LittleEndian.PutUint16(out[elfEhdrEhsizeOff:elfEhdrEhsizeEnd], phoff)
	binary.LittleEndian.PutUint16(out[elfEhdrPhentsizeOff:elfEhdrPhentsizeEnd], phSize)
	binary.LittleEndian.PutUint16(out[elfEhdrPhnumOff:elfEhdrPhnumEnd], phCount)

	loadFilesz := noteOff - textOff + uint64(len(notePayload))
	writePhdr := func(idx int, pType elf.ProgType, flags elf.ProgFlag, off, vaddr, filesz, align uint64) {
		p := out[phoff+idx*phSize : phoff+(idx+1)*phSize]
		binary.LittleEndian.PutUint32(p[0:4], uint32(pType))
		binary.LittleEndian.PutUint32(p[4:8], uint32(flags))
		binary.LittleEndian.PutUint64(p[8:16], off)
		binary.LittleEndian.PutUint64(p[16:24], vaddr)
		binary.LittleEndian.PutUint64(p[24:32], vaddr)
		binary.LittleEndian.PutUint64(p[32:40], filesz)
		binary.LittleEndian.PutUint64(p[40:48], filesz)
		binary.LittleEndian.PutUint64(p[48:56], align)
	}
	writePhdr(0, elf.PT_LOAD, elf.PF_R|elf.PF_X, 0, platformBaseAddress, textOff+loadFilesz, 0x1000)
	noteFilesz := uint64(len(notePayload))
	if oversized {
		noteFilesz = maxStubNoteSegmentBytes + 1
	}
	writePhdr(1, elf.PT_NOTE, elf.PF_R, noteOff, platformBaseAddress+noteOff, noteFilesz, 4)

	copy(out[textOff:], text)
	copy(out[noteOff:], notePayload)
	return out
}

func encodeELFNote(order binary.ByteOrder, name string, noteType uint32, desc []byte) []byte {
	nameBytes := append([]byte(name), 0)
	namePad := make([]byte, alignUp4(uint64(len(nameBytes))))
	copy(namePad, nameBytes)
	descPad := make([]byte, alignUp4(uint64(len(desc))))
	copy(descPad, desc)

	buf := make([]byte, elfNoteHeaderSize+len(namePad)+len(descPad))
	order.PutUint32(buf[0:4], uint32(len(nameBytes)))
	order.PutUint32(buf[4:8], uint32(len(desc)))
	order.PutUint32(buf[8:12], noteType)
	copy(buf[elfNoteHeaderSize:], namePad)
	copy(buf[elfNoteHeaderSize+len(namePad):], descPad)
	return buf
}

func makeInlineTierELF(t *testing.T, machine elf.Machine, goarch, tierKey, tierVal string) string {
	t.Helper()
	mod := "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARCH=" + goarch + "\n"
	if tierKey != "" {
		mod += "build\t" + tierKey + "=" + tierVal + "\n"
	}
	return writePlatformELF(t, inlineArchPlatformELF(t, machine, mod))
}

func TestPackValidateVariantAndStubTiers(t *testing.T) {
	t.Parallel()
	const preservedCanary = "preserve existing output"

	t.Run("amd64 go variants and stub tier enforcement", func(t *testing.T) {
		t.Parallel()
		stubV1 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v1")
		stubDefaultV1 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, "", "")
		stubV3 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v3")
		varV1 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v1")
		varV3 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v3")
		varV4 := makeInlineTierELF(t, elf.EM_X86_64, testArchAMD64, goBuildInfoAMD64Key, "v4")

		// Valid: v1 stub + v1/v3 variants.
		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubDefaultV1
		opts.Variants = map[string]string{"v1": varV1, "v3": varV3}
		opts.OutputPath = filepath.Join(t.TempDir(), "ok-v1-stub.fat")
		_, err := Pack(opts)
		require.NoError(t, err)

		// Valid: v3 stub + v3/v4 variants (stub <= min(variants)).
		opts.StubPath = stubV3
		opts.Variants = map[string]string{"v3": varV3, "v4": varV4}
		opts.OutputPath = filepath.Join(t.TempDir(), "ok-v3-stub.fat")
		_, err = Pack(opts)
		require.NoError(t, err)

		// Invalid: v3 stub with v1 variant (SIGILL landmine), preserves existing output.
		badStubOut := filepath.Join(t.TempDir(), "bad-stub.fat")
		require.NoError(t, os.WriteFile(badStubOut, []byte(preservedCanary), 0o600))
		opts = DefaultOptions()
		opts.StubPath = stubV3
		opts.Variants = map[string]string{"v1": stubV1, "v3": varV3}
		opts.OutputPath = badStubOut
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "launcher stub compiled for")
		got, err := os.ReadFile(badStubOut)
		require.NoError(t, err)
		assert.Equal(t, preservedCanary, string(got))

		// Invalid: mislabelled GOAMD64=v3 binary in v1 slot.
		badVarOut := filepath.Join(t.TempDir(), "bad-var.fat")
		require.NoError(t, os.WriteFile(badVarOut, []byte(preservedCanary), 0o600))
		opts = DefaultOptions()
		opts.StubPath = stubV1
		opts.Variants = map[string]string{"v1": varV3}
		opts.OutputPath = badVarOut
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "declared as v1 was compiled for v3")
		got, err = os.ReadFile(badVarOut)
		require.NoError(t, err)
		assert.Equal(t, preservedCanary, string(got))

		// SkipELFValidation bypasses tier validation cleanly.
		opts.SkipELFValidation = true
		opts.OutputPath = filepath.Join(t.TempDir(), "skip.fat")
		_, err = Pack(opts)
		require.NoError(t, err)
	})

	t.Run("arm64 DAG dominance and feature suffixes", func(t *testing.T) {
		t.Parallel()
		armArch := microarch.ArchARM64
		stubV80 := makeInlineTierELF(t, elf.EM_AARCH64, armArch, "", "")
		stubV85 := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.5")
		stubV86 := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.6")
		stubV90 := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v9.0")
		stubV80LSE := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.0,lse")
		stubV80Crypto := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.0,crypto")
		varV81LSE := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.1,lse")
		varV82Crypto := makeInlineTierELF(t, elf.EM_AARCH64, armArch, goBuildInfoARM64Key, "v8.2,crypto")

		// v8.5 satisfies both v8.6 and v9.0 in ARM64 DAG.
		opts := DefaultOptions()
		opts.TargetArch = armArch
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubV85
		opts.Variants = map[string]string{"v8.6": stubV86, "v9.0": stubV90}
		opts.OutputPath = filepath.Join(t.TempDir(), "arm-dag-ok.fat")
		_, err := Pack(opts)
		require.NoError(t, err)

		// v8.6 stub cannot satisfy v9.0 (DAG branch mismatch).
		opts.StubPath = stubV86
		opts.OutputPath = filepath.Join(t.TempDir(), "arm-dag-v86.fat")
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "launcher stub compiled for")

		// v9.0 stub cannot satisfy v8.6.
		opts.StubPath = stubV90
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)

		// v8.0,lse stub cannot run with plain v8.0 variant, but can run with v8.1+.
		opts.StubPath = stubV80LSE
		opts.Variants = map[string]string{defaultARM64BuildTier: stubV80}
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)

		opts.Variants = map[string]string{"v8.1": varV81LSE}
		opts.OutputPath = filepath.Join(t.TempDir(), "arm-lse-ok.fat")
		_, err = Pack(opts)
		require.NoError(t, err)

		// Optional crypto suffix rejected on stub and on plain variant slot.
		opts.StubPath = stubV80Crypto
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
		assert.Contains(t, err.Error(), "crypto")

		opts.StubPath = stubV80
		opts.Variants = map[string]string{defaultARM64BuildTier: stubV80LSE}
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)

		opts.Variants = map[string]string{"v8.2": varV82Crypto}
		_, err = Pack(opts)
		require.ErrorIs(t, err, ErrInvalidELF)
	})
}

func TestValidateELFBinaryGoArchAndTierSettings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		machine elf.Machine
		arch    string
		module  string
		wantErr string
	}{
		{
			name:    "GOARCH mismatch",
			machine: elf.EM_X86_64,
			arch:    testArchAMD64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARCH=arm64\n",
			wantErr: "GOARCH",
		},
		{
			name:    "inapplicable GOARM64 on amd64",
			machine: elf.EM_X86_64,
			arch:    testArchAMD64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v8.0\n",
			wantErr: "architecture-inapplicable GOARM64",
		},
		{
			name:    "inapplicable GOAMD64 on arm64",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOAMD64=v1\n",
			wantErr: "architecture-inapplicable GOAMD64",
		},
		{
			name:    "invalid GOAMD64 tier",
			machine: elf.EM_X86_64,
			arch:    testArchAMD64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOAMD64=v9\n",
			wantErr: "invalid GOAMD64",
		},
		{
			name:    "duplicate conflicting GOAMD64",
			machine: elf.EM_X86_64,
			arch:    testArchAMD64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOAMD64=v1\nbuild\tGOAMD64=v3\n",
			wantErr: "duplicate conflicting buildinfo setting GOAMD64",
		},
		{
			name:    "invalid GOARM64 base tier",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v7.0\n",
			wantErr: "invalid GOARM64 setting",
		},
		{
			name:    "empty GOARM64 suffix",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v8.0,\n",
			wantErr: "empty GOARM64 feature suffix",
		},
		{
			name:    "duplicate GOARM64 suffix",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v8.0,lse,lse\n",
			wantErr: "duplicate GOARM64 feature suffix",
		},
		{
			name:    "unknown GOARM64 suffix",
			machine: elf.EM_AARCH64,
			arch:    microarch.ArchARM64,
			module:  "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARM64=v8.0,sve9\n",
			wantErr: "unknown GOARM64 feature suffix",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writePlatformELF(t, inlineArchPlatformELF(t, tc.machine, tc.module))
			err := ValidateELFBinary(path, testOSLinux, tc.arch)
			require.ErrorIs(t, err, ErrInvalidELF)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestMicrofatStubProvenanceNoteValidation(t *testing.T) {
	t.Parallel()
	varAMD64V1 := createDummyELF(t, t.TempDir(), "thirdparty-v1", uint16(elf.EM_X86_64), byte(elf.ELFCLASS64))
	varARM64V80 := createDummyELF(t, t.TempDir(), "thirdparty-v80", uint16(elf.EM_AARCH64), byte(elf.ELFCLASS64))

	t.Run("accepts valid amd64 and arm64 rust stub notes", func(t *testing.T) {
		t.Parallel()
		gnuNote := encodeELFNote(binary.LittleEndian, "GNU", 3, []byte{1, 2, 3, 4})
		amdNote := encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
			[]byte("stub_impl=rust\nprofile=minimal\ntarget_triple=x86_64-unknown-linux-musl\nbaseline_tier=v1\n"))
		stubAMD := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_X86_64, append(gnuNote, amdNote...), false))

		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubAMD
		opts.Variants = map[string]string{"v1": varAMD64V1}
		opts.OutputPath = filepath.Join(t.TempDir(), "rust-amd.fat")
		_, err := Pack(opts)
		require.NoError(t, err)

		armNote := encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
			[]byte("stub_impl=rust\nprofile=full\ntarget_triple=aarch64-unknown-linux-musl\nbaseline_tier=v8.0\n"))
		stubARM := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_AARCH64, armNote, false))
		opts = DefaultOptions()
		opts.TargetArch = microarch.ArchARM64
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = stubARM
		opts.Variants = map[string]string{defaultARM64BuildTier: varARM64V80}
		opts.OutputPath = filepath.Join(t.TempDir(), "rust-arm.fat")
		_, err = Pack(opts)
		require.NoError(t, err)
	})

	t.Run("accepts third-party non-Go ELF without stub note", func(t *testing.T) {
		t.Parallel()
		gnuOnly := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_X86_64,
			encodeELFNote(binary.LittleEndian, "GNU", 3, []byte{9, 8, 7, 6}), false))
		opts := DefaultOptions()
		opts.Compression = codec.AlgorithmNone
		opts.StubPath = gnuOnly
		opts.Variants = map[string]string{"v1": varAMD64V1}
		opts.OutputPath = filepath.Join(t.TempDir(), "thirdparty.fat")
		_, err := Pack(opts)
		require.NoError(t, err)
	})

	t.Run("rejects incompatible and malformed stub notes", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name      string
			note      []byte
			oversized bool
			wantErr   string
		}{
			{
				name: "incompatible baseline tier",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v3\n")),
				wantErr: "baseline_tier v3",
			},
			{
				name: "mismatched target triple",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("target_triple=aarch64-unknown-linux-musl\nbaseline_tier=v1\n")),
				wantErr: "target_triple",
			},
			{
				name: "invalid baseline tier",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v99\n")),
				wantErr: "invalid baseline_tier",
			},
			{
				name: "malformed note line",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("not_a_kv_pair\n")),
				wantErr: "malformed key=value line",
			},
			{
				name: "invalid UTF-8 note desc",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte{0xff, 0xfe}),
				wantErr: "invalid UTF-8",
			},
			{
				name: "duplicate conflicting note key",
				note: encodeELFNote(binary.LittleEndian, microfatStubNoteName, microfatStubNoteType,
					[]byte("profile=minimal\nprofile=full\n")),
				wantErr: "duplicate conflicting key",
			},
			{
				name:    "truncated note header",
				note:    []byte{1, 2, 3},
				wantErr: "truncated ELF note header",
			},
			{
				name: "truncated note name",
				note: func() []byte {
					b := make([]byte, elfNoteHeaderSize)
					binary.LittleEndian.PutUint32(b[0:4], 100)
					return b
				}(),
				wantErr: "truncated ELF note name",
			},
			{
				name: "truncated note descriptor",
				note: func() []byte {
					b := make([]byte, elfNoteHeaderSize+8)
					binary.LittleEndian.PutUint32(b[0:4], 8)
					binary.LittleEndian.PutUint32(b[4:8], 100)
					copy(b[elfNoteHeaderSize:], microfatStubNoteName)
					return b
				}(),
				wantErr: "truncated ELF note descriptor",
			},
			{
				name:      "oversized note segment",
				note:      []byte{0, 0, 0, 0},
				oversized: true,
				wantErr:   "exceeds budget",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				stubPath := writePlatformELF(t, appendPTNoteToDummyELF(t, elf.EM_X86_64, tc.note, tc.oversized))
				opts := DefaultOptions()
				opts.Compression = codec.AlgorithmNone
				opts.StubPath = stubPath
				opts.Variants = map[string]string{"v1": varAMD64V1}
				opts.OutputPath = filepath.Join(t.TempDir(), "bad.fat")
				_, err := Pack(opts)
				require.ErrorIs(t, err, ErrInvalidELF)
				assert.Contains(t, err.Error(), tc.wantErr)
			})
		}
	})
}

func TestRealGoCompiledTierValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	require.NoError(t, os.WriteFile(src, []byte("package main\nfunc main() { println(\"ok\") }\n"), 0o600))

	buildGo := func(name, arch, tierEnv string) string {
		out := filepath.Join(dir, name)
		ctx, cancel := context.WithTimeout(t.Context(), platformBuildTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-ldflags=-s -w", "-o", out, src)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, tierEnv, "GOTOOLCHAIN=local")
		msg, err := cmd.CombinedOutput()
		require.NoError(t, err, "go build %s failed: %s", name, msg)
		return out
	}

	amdV1 := buildGo("amd-v1", "amd64", "GOAMD64=v1")
	amdV3 := buildGo("amd-v3", "amd64", "GOAMD64=v3")
	armV85 := buildGo("arm-v85", "arm64", "GOARM64=v8.5")
	armV86 := buildGo("arm-v86", "arm64", "GOARM64=v8.6")
	armV90 := buildGo("arm-v90", "arm64", "GOARM64=v9.0")

	// Reject real stripped GOAMD64=v3 stub packed with GOAMD64=v1 variant.
	opts := DefaultOptions()
	opts.Compression = codec.AlgorithmNone
	opts.StubPath = amdV3
	opts.Variants = map[string]string{"v1": amdV1, "v3": amdV3}
	opts.OutputPath = filepath.Join(dir, "amd-bad.fat")
	_, err := Pack(opts)
	require.ErrorIs(t, err, ErrInvalidELF)

	// Accept real stripped GOAMD64=v1 stub packed with GOAMD64=v1 and GOAMD64=v3 variants.
	opts.StubPath = amdV1
	opts.OutputPath = filepath.Join(dir, "amd-ok.fat")
	_, err = Pack(opts)
	require.NoError(t, err)

	// Accept real stripped GOARM64=v8.5 stub with v8.6 + v9.0 variants; reject v8.6 stub.
	opts = DefaultOptions()
	opts.TargetArch = microarch.ArchARM64
	opts.Compression = codec.AlgorithmNone
	opts.StubPath = armV85
	opts.Variants = map[string]string{"v8.6": armV86, "v9.0": armV90}
	opts.OutputPath = filepath.Join(dir, "arm-ok.fat")
	_, err = Pack(opts)
	require.NoError(t, err)

	opts.StubPath = armV86
	opts.OutputPath = filepath.Join(dir, "arm-bad.fat")
	_, err = Pack(opts)
	require.ErrorIs(t, err, ErrInvalidELF)
}

func TestTierHelperEdgeCases(t *testing.T) {
	t.Parallel()
	_, _, _, err := extractGoTierFromBuildInfo(&buildinfo.BuildInfo{}, "mips64")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported target architecture")

	assert.Equal(t, microarch.ArchARM64, canonicalArch("aarch64"))
	assert.Equal(t, microarch.ArchAMD64, canonicalArch("x86-64"))

	// Direct read error paths on missing inputs.
	err = validateVariantMicroarchTier("v1", filepath.Join(t.TempDir(), "missing"), testArchAMD64)
	require.ErrorIs(t, err, ErrInvalidELF)
	err = validateStubMicroarchTier(filepath.Join(t.TempDir(), "missing"), testArchAMD64, []string{"v1"})
	require.ErrorIs(t, err, ErrInvalidELF)

	// Non-ELF file passed to tier helpers fails cleanly with ErrInvalidELF.
	badELF := writePlatformELF(t, []byte("not-an-elf-binary"))
	err = validateVariantMicroarchTier("v1", badELF, testArchAMD64)
	require.ErrorIs(t, err, ErrInvalidELF)
	err = validateStubMicroarchTier(badELF, testArchAMD64, []string{"v1"})
	require.ErrorIs(t, err, ErrInvalidELF)

	// PT_NOTE segment beyond EOF fails cleanly.
	beyondEOF := appendPTNoteToDummyELF(t, elf.EM_X86_64, []byte("short"), false)
	// Point PT_NOTE filesz past EOF in the second program header (offset 64+56 = 120).
	binary.LittleEndian.PutUint64(beyondEOF[120+32:120+40], 1024)
	beyondPath := writePlatformELF(t, beyondEOF)
	err = validateStubMicroarchTier(beyondPath, testArchAMD64, []string{"v1"})
	require.ErrorIs(t, err, ErrInvalidELF)
	assert.Contains(t, err.Error(), "extends beyond file size")
}

func TestValidateELFPlatformWrapper(t *testing.T) {
	t.Parallel()
	data := inlineArchPlatformELF(t, elf.EM_X86_64, "path\tapp\nbuild\tGOOS=linux\nbuild\tGOARCH=amd64\n")
	f, err := readExecutableELF(data)
	require.NoError(t, err)
	require.NoError(t, validateELFPlatform(data, f, testOSLinux, testArchAMD64))
	_ = strings.Builder{}
	_ = bytes.NewReader(nil)
}

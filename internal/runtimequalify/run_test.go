package runtimequalify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/benchmarks/process"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/releaseaudit"
	"github.com/nodewright/microfat/tests/e2e/testdata/mountfixture"
	"github.com/stretchr/testify/require"
)

// These are orchestration unit fakes, never accepted as native evidence.
type runtimeFake struct {
	t      *testing.T
	c      *controller
	calls  []process.Spec
	failed string
	next   int
}

func flagValue(args []string, name string) string {
	i := slices.Index(args, name)
	if i < 0 || i+1 >= len(args) {
		return ""
	}
	return args[i+1]
}

func fakeController(t *testing.T, arch string) (*controller, *runtimeFake) {
	t.Helper()
	c := &controller{options: Options{Input: Source, Tests: Required, Backend: "userns", Output: t.TempDir(), Go: "go"},
		summary: Summary{Schema: Schema, Input: Source, Architecture: arch, Products: map[string]string{}, Expected: Cases()[:6]},
		bundles: map[string]Lineage{}}
	f := &runtimeFake{t: t, c: c}
	c.runner = releaseaudit.Runner{Context: context.Background(), Output: c.options.Output, Execute: f.execute}
	return c, f
}

func (f *runtimeFake) execute(_ context.Context, spec process.Spec) (releaseaudit.Result, error) {
	f.calls = append(f.calls, spec)
	if f.failed != "" && (spec.Path == f.failed || (len(spec.Args) > 0 && spec.Args[0] == f.failed)) {
		return releaseaudit.Result{}, errors.New("injected command failure")
	}
	result := releaseaudit.Result{}
	switch spec.Path {
	case "bash":
		require.Contains(f.t, spec.Args[0], "build-rust-stubs.sh")
		require.GreaterOrEqual(f.t, len(spec.Args), 4)
		require.NoError(f.t, os.WriteFile(spec.Args[2], []byte("fake "+filepath.Base(spec.Args[2])+" rust-full"), privateMode))
		require.NoError(f.t, os.WriteFile(spec.Args[3], []byte("fake "+filepath.Base(spec.Args[3])+" rust-minimal"), privateMode))
	case "go":
		if spec.Args[0] == "version" {
			result.Stdout = "go version go" + microfat.GoVersion() + " linux/" + f.c.summary.Architecture
			break
		}
		require.Equal(f.t, "build", spec.Args[0])
		outPath := flagValue(spec.Args, "-o")
		if filepath.Base(outPath) == reporterSecondProduct {
			if f.c.summary.Architecture == arm64 {
				require.Contains(f.t, spec.Env, "GOARM64=v8.1")
			} else {
				require.Contains(f.t, spec.Env, "GOAMD64=v2")
			}
		}
		require.NoError(f.t, os.WriteFile(outPath, []byte("fake "+filepath.Base(outPath)+" "+spec.Args[len(spec.Args)-1]), privateMode))
	case "git":
		switch spec.Args[0] {
		case "rev-parse":
			result.Stdout = testSource
		case testStatus:
		case testDiff:
			result.Stdout = "retained patch"
		case "ls-files":
			result.Stdout = "scenarios.go\x00"
		default:
			f.t.Fatalf("unexpected git call: %v", spec)
		}
	case "uname":
		result.Stdout = "Linux " + map[string]string{amd64: "x86_64", arm64: "aarch64"}[f.c.summary.Architecture]
	case "unshare", Sudo:
		if spec.Args[len(spec.Args)-1] != "true" {
			result.Stdout = f.observation(spec)
		}
	default:
		require.Equal(f.t, "microfat", filepath.Base(spec.Path))
		switch spec.Args[0] {
		case "detect":
			result.Stdout = fmt.Sprintf(`{"Arch":%q,"Level":%q}`, f.c.summary.Architecture,
				map[string]string{amd64: "v3", arm64: "v9.0"}[f.c.summary.Architecture])
		case "pack":
			fakeBundle(f.t, spec.Args)
		case "verify":
		default:
			f.t.Fatalf("unexpected CLI call: %v", spec)
		}
	}
	return result, nil
}

func fakeBundle(t *testing.T, args []string) {
	t.Helper()
	stub, err := os.ReadFile(flagValue(args, "--stub"))
	require.NoError(t, err)
	var data bytes.Buffer
	_, err = data.Write(stub)
	require.NoError(t, err)
	index := format.Index{TargetOS: "linux", TargetArch: flagValue(args, "--arch")}
	if slices.Contains(args, "--dict") {
		index.DictionaryOffset, index.DictionarySize, index.DictionaryID = int64(data.Len()), 4, 1
		_, err = data.WriteString("dict")
		require.NoError(t, err)
		index.DictionarySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("dict")))
	}
	for i := 0; i < len(args)-1; i++ {
		if args[i] != "-v" {
			continue
		}
		level, reporter, ok := strings.Cut(args[i+1], "=")
		require.True(t, ok)
		payload, err := os.ReadFile(reporter)
		require.NoError(t, err)
		index.Variants = append(index.Variants, format.VariantEntry{
			Level: level, Offset: int64(data.Len()),
			CompressedSize: int64(len(payload)), UncompressedSize: int64(len(payload)),
			SHA256: fmt.Sprintf("%x", sha256.Sum256(payload)), Compression: "none",
		})
		_, err = data.Write(payload)
		require.NoError(t, err)
	}
	version, err := strconv.Atoi(flagValue(args, "--format-version"))
	require.NoError(t, err)
	if version == format.FormatVersion3 {
		machine := format.V3MachineX86_64
		if index.TargetArch == arm64 {
			machine = format.V3MachineAArch64
		}
		v3 := format.V3Index{
			Version:    format.FormatVersion3,
			AppName:    "fake",
			TargetOS:   index.TargetOS,
			TargetArch: index.TargetArch,
			Machine:    machine,
			HasDict:    index.DictionarySize > 0,
		}
		if v3.HasDict {
			v3.DictOffset = uint64(index.DictionaryOffset)
			v3.DictSize = uint32(index.DictionarySize)
			v3.DictID = index.DictionaryID
			v3.DictSHA256 = sha256.Sum256([]byte("dict"))
		}
		for i, v := range index.Variants {
			var sum [format.HashLen]byte
			raw, decErr := hex.DecodeString(v.SHA256)
			require.NoError(t, decErr)
			copy(sum[:], raw)
			v3.Blocks = append(v3.Blocks, format.V3BlockMeta{
				Offset:         uint64(v.Offset),
				CompressedSize: uint32(v.CompressedSize),
				RawSize:        uint32(v.UncompressedSize),
				Codec:          format.V3CodecNone,
				SHA256:         sum,
			})
			v3.Variants = append(v3.Variants, format.V3VariantMeta{
				Level:            v.Level,
				UncompressedSize: uint64(v.UncompressedSize),
				OrigSHA256:       sum,
				Extents: []format.V3Extent{{
					BlockIdx:      uint32(i),
					VariantOffset: 0,
					Length:        uint32(v.UncompressedSize),
				}},
			})
		}
		_, err = format.WriteV3IndexAndTrailer(&data, &v3, int64(data.Len()))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(flagValue(args, "-o"), data.Bytes(), privateMode))
		return
	}
	_, err = format.WriteIndexAndTrailerWithVersion(&data, &index, int64(data.Len()), version)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(flagValue(args, "-o"), data.Bytes(), privateMode))
}

func (f *runtimeFake) observation(spec process.Spec) string {
	t := f.t
	data, err := os.ReadFile(spec.Args[len(spec.Args)-1])
	require.NoError(t, err)
	var request mountfixture.Request
	require.NoError(t, json.Unmarshal(data, &request))
	item := f.c.summary.Expected[f.next]
	f.next++
	e := validEvidence(t, item)
	lineage := f.c.bundles[item.Configuration.Name()]
	hash := lineage.PayloadSHA256
	size := lineage.PayloadSize
	if hash == "" {
		hash = f.c.summary.Products["reporter"]
		info, err := os.Stat(f.c.reporter)
		require.NoError(t, err)
		size = info.Size()
	}
	for i := range e.Result.Executions {
		run := &e.Result.Executions[i]
		if run.Stdout != "" && item.Scenario != policyControl && item.Scenario != distributedCLI {
			var report mountfixture.Report
			require.NoError(t, json.Unmarshal([]byte(run.Stdout), &report))
			report.UID, report.EUID, report.GID, report.EGID = request.UID, request.UID, request.GID, request.GID
			report.Args = append([]string{request.Command}, request.Args...)
			report.Stdin = request.Stdin
			report.Digest = hash
			run.Stdout = jsonString(t, report)
		}
		run.Stderr = strings.ReplaceAll(run.Stderr, testHash, hash)
		run.Stderr = strings.ReplaceAll(run.Stderr, `"selected_size_bytes":32`, fmt.Sprintf(`"selected_size_bytes":%d`, size))
		tier := lineage.SelectedTier
		run.Stderr = strings.ReplaceAll(run.Stderr, `"selected_variant":"v1"`, `"selected_variant":"`+tier+`"`)
		for j := range run.PolicyEvents {
			if run.PolicyEvents[j].Digest != "" {
				run.PolicyEvents[j].Digest = hash
			}
		}
	}
	for i := range e.Result.CacheSnapshots {
		for j := range e.Result.CacheSnapshots[i].Entries {
			entry := &e.Result.CacheSnapshots[i].Entries[j]
			entry.Name, entry.Digest, entry.Size, entry.UID = hash, hash, size, uint32(request.UID)
		}
	}
	return jsonString(t, e.Result)
}

func TestSourceControllerAndAllFixtures(t *testing.T) {
	t.Parallel()
	for _, arch := range []string{amd64, arm64} {
		t.Run(arch, func(t *testing.T) {
			c, f := fakeController(t, arch)
			// Exercise every scenario and both phases, with one instance of the matrix;
			// packing below still covers all 16 configurations.
			c.summary.Expected = Cases()[:70]
			require.NoError(t, c.qualify(io.Discard))
			require.Equal(t, Pass, c.summary.Status)
			const wantBundles = 16
			require.Len(t, c.bundles, wantBundles)
			require.Len(t, c.summary.Results, len(c.summary.Expected))
			for _, e := range c.summary.Results {
				require.Equal(t, Pass, e.Status, e.Reason)
				_, err := os.Stat(e.Request.Root)
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			f.next = 0
			c.summary.Expected = []Case{Cases()[len(Cases())-1]}
			_, err := c.exercise(c.summary.Expected[0])
			require.NoError(t, err)
			require.NoError(t, c.retainSource())
			_, err = os.Stat(filepath.Join(c.options.Output, "untracked-source", "scenarios.go"))
			require.NoError(t, err)
		})
	}
}

func TestRunRetainsExpectedManifestOnEarlyFailure(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"version", "rev-parse", testStatus, "uname", "unshare", "build", "pack", "verify"} {
		t.Run(stage, func(t *testing.T) {
			c, f := fakeController(t, runtime.GOARCH)
			f.failed = stage
			err := Run(context.Background(), c.options, io.Discard, []string{"GITHUB_RUN_ID=4", "GITHUB_RUN_ATTEMPT=2"}, f.execute)
			require.Error(t, err)
			files, err := filepath.Glob(filepath.Join(c.options.Output, "run-*", "summary.json"))
			require.NoError(t, err)
			require.Len(t, files, 1)
			var summary Summary
			data, err := os.ReadFile(files[0])
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(data, &summary))
			require.Equal(t, Cases(), summary.Expected)
			require.Equal(t, Fail, summary.Status)
			require.NotEmpty(t, summary.Error)
			require.Equal(t, "4", summary.RunID)
		})
	}
}

func TestAutoOnlyToleratesKnownMissingPrerequisites(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		message string
		missing bool
	}{
		{"unshare: unshare failed: Operation not permitted", true},
		{"sudo: a password is required", true},
		{"unexpected setup crash", false},
	} {
		t.Run(tc.message, func(t *testing.T) {
			c, _ := fakeController(t, runtime.GOARCH)
			c.runner.Execute = func(context.Context, process.Spec) (releaseaudit.Result, error) {
				return releaseaudit.Result{ExitCode: 1, Stderr: tc.message}, nil
			}
			missing, err := c.preflight()
			require.Error(t, err)
			require.Equal(t, tc.missing, missing)
		})
	}
}

func TestRequestAndAcquisitionFailures(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"products-directory", "rust-stubs", "reporter", "helper", "bundle",
		"invalid-bundle", "source-revision", "dirty-candidate"} {
		t.Run(failure, func(t *testing.T) {
			c, f := fakeController(t, runtime.GOARCH)
			switch failure {
			case "products-directory":
				require.NoError(t, os.Mkdir(filepath.Join(c.options.Output, "products"), privateMode))
				require.Error(t, c.acquire())
			case "rust-stubs":
				f.failed = "bash"
				require.Error(t, c.acquire())
			case "source-revision", "dirty-candidate":
				c.options.Input, c.options.Source = Candidate, testSource
				c.summary.Dirty = failure == "dirty-candidate"
				require.Error(t, c.acquire())
			default:
				require.NoError(t, c.acquire())
				require.NoError(t, c.buildHelpers())
				l, err := c.pack(Configurations()[0])
				require.NoError(t, err)
				switch failure {
				case "reporter":
					require.NoError(t, os.Remove(c.reporter))
					_, err = c.pack(Configurations()[0])
				case "helper":
					require.NoError(t, os.Remove(c.helper))
					_, err = c.request(Cases()[4], l)
				case "bundle":
					require.NoError(t, os.Remove(l.Bundle))
					_, err = c.request(Cases()[4], l)
				case "invalid-bundle":
					require.NoError(t, os.WriteFile(l.Bundle, []byte("broken"), privateMode))
					err = corruptBundle(l.Bundle, false)
				}
				require.Error(t, err)
			}
		})
	}
}

func TestFilesystemAndOptionBoundaries(t *testing.T) {
	t.Parallel()
	options := Options{Input: Source, Tests: Required, Backend: "userns", Output: t.TempDir(), Go: "go"}
	require.NoError(t, options.Validate("linux", amd64))
	require.NoError(t, options.Validate("linux", arm64))
	require.Error(t, options.Validate("darwin", amd64))
	require.Error(t, options.Validate("linux", "386"))
	options.Tag = testCandidateTag
	require.Error(t, options.Validate("linux", amd64))
	options.Input, options.Dist, options.Source = Candidate, t.TempDir(), testSource
	require.NoError(t, options.Validate("linux", amd64))
	options.Dist = "relative"
	require.Error(t, options.Validate("linux", amd64))
	require.Error(t, WriteJSON(filepath.Join(t.TempDir(), "file"), make(chan bool)))
	require.Error(t, copyFile("/absent", filepath.Join(t.TempDir(), "out"), dataMode, false))
	path := filepath.Join(t.TempDir(), "source")
	require.NoError(t, os.WriteFile(path, []byte("content"), dataMode))
	require.Error(t, copyFile(path, path, dataMode, false))
	target := filepath.Join(t.TempDir(), "target")
	require.NoError(t, copyFile(path, target, dataMode, true))
	require.Equal(t, "x", envValue([]string{"KEY=x"}, "KEY"))
	require.Empty(t, envValue(nil, "KEY"))
	require.Equal(t, "sudo", namespaceCommand(Sudo, "true")[0])
}

func TestEvidenceWritesRemainComplete(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "summary.json")
	value := strings.Repeat("evidence", 1<<13)
	require.NoError(t, WriteJSON(path, value))
	done := make(chan error, 1)
	defer func() { <-done }()
	go func() {
		defer close(done)
		for range 32 {
			if err := WriteJSON(path, value); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		var actual string
		require.NoError(t, json.Unmarshal(data, &actual), "a concurrent reader must never observe a partial summary")
		require.Equal(t, value, actual)
		select {
		case err := <-done:
			require.NoError(t, err)
			entries, err := os.ReadDir(root)
			require.NoError(t, err)
			require.Len(t, entries, 1, "successful writes must clean temporary files")
			return
		default:
		}
	}
}

func TestEvidenceWriteFailurePreservesExistingRecord(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "summary.json")
	require.NoError(t, WriteJSON(path, "previous"))
	require.Error(t, WriteJSON(path, make(chan bool)))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.JSONEq(t, `"previous"`, string(data))
	require.Error(t, WriteJSON(filepath.Join(path, "missing-parent"), "next"))
	require.Error(t, WriteJSON(root, "cannot replace a directory"))
	entries, err := filepath.Glob(filepath.Join(filepath.Dir(root), ".runtime-evidence-*"))
	require.NoError(t, err)
	require.Empty(t, entries, "failed rename must clean temporary files")
}

func TestRecordBuildSettingsRustStubProvenance(t *testing.T) {
	t.Parallel()
	const (
		ehdrSize        = 64
		phdrSize        = 56
		noteAlign       = 4
		noteFileMode    = 0o755
		phTypeOffset    = 0
		phFlagsOffset   = 4
		phOffsetOffset  = 8
		phFileSzOffset  = 32
		phMemSzOffset   = 40
		phAlignOffset   = 48
		elfMachineOff   = 18
		elfVersionOff   = 20
		elfPhoffOff     = 32
		elfEhsizeOff    = 52
		elfPhentsizeOff = 54
		elfPhnumOff     = 56
		elfTypeOff      = 16
	)

	var note bytes.Buffer
	name := append([]byte(format.MicrofatNoteOwner), 0)
	desc := []byte("stub_impl=rust\nprofile=minimal\nrustc_version=1.100.1\ntarget_triple=x86_64-unknown-linux-musl\n" +
		"baseline_tier=v1\ncrate_version=0.5.0\ncommit=abc1234\n")
	require.NoError(t, binary.Write(&note, binary.LittleEndian, uint32(len(name))))
	require.NoError(t, binary.Write(&note, binary.LittleEndian, uint32(len(desc))))
	require.NoError(t, binary.Write(&note, binary.LittleEndian, format.MicrofatStubNoteType))
	note.Write(name)
	for note.Len()%noteAlign != 0 {
		note.WriteByte(0)
	}
	note.Write(desc)
	for note.Len()%noteAlign != 0 {
		note.WriteByte(0)
	}

	hdrs := ehdrSize + phdrSize
	elfBytes := make([]byte, hdrs+note.Len())
	copy(elfBytes[:len(elf.ELFMAG)], elf.ELFMAG)
	elfBytes[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	elfBytes[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	elfBytes[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(elfBytes[elfTypeOff:elfTypeOff+2], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(elfBytes[elfMachineOff:elfMachineOff+2], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(elfBytes[elfVersionOff:elfVersionOff+4], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(elfBytes[elfPhoffOff:elfPhoffOff+8], ehdrSize)
	binary.LittleEndian.PutUint16(elfBytes[elfEhsizeOff:elfEhsizeOff+2], ehdrSize)
	binary.LittleEndian.PutUint16(elfBytes[elfPhentsizeOff:elfPhentsizeOff+2], phdrSize)
	binary.LittleEndian.PutUint16(elfBytes[elfPhnumOff:elfPhnumOff+2], 1)

	ph := elfBytes[ehdrSize:hdrs]
	binary.LittleEndian.PutUint32(ph[phTypeOffset:phTypeOffset+4], uint32(elf.PT_NOTE))
	binary.LittleEndian.PutUint32(ph[phFlagsOffset:phFlagsOffset+4], uint32(elf.PF_R))
	binary.LittleEndian.PutUint64(ph[phOffsetOffset:phOffsetOffset+8], uint64(hdrs))
	binary.LittleEndian.PutUint64(ph[phFileSzOffset:phFileSzOffset+8], uint64(note.Len()))
	binary.LittleEndian.PutUint64(ph[phMemSzOffset:phMemSzOffset+8], uint64(note.Len()))
	binary.LittleEndian.PutUint64(ph[phAlignOffset:phAlignOffset+8], noteAlign)
	copy(elfBytes[hdrs:], note.Bytes())

	stubPath := filepath.Join(t.TempDir(), minimalStub)
	require.NoError(t, os.WriteFile(stubPath, elfBytes, noteFileMode))

	c, f := fakeController(t, amd64)
	c.summary.BuildSettings = nil
	require.NoError(t, c.recordBuildSettings(minimalStub, stubPath))
	require.Empty(t, f.calls)
	require.Contains(t, c.summary.BuildSettings[minimalStub], "stub_impl=rust")
	require.Contains(t, c.summary.BuildSettings[minimalStub], "profile=minimal")
	require.Contains(t, c.summary.BuildSettings[minimalStub], "rustc_version=1.100.1")
}

func TestCorruptBundleFormatV3(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "stub")
	payloadPath := filepath.Join(dir, "payload")
	require.NoError(t, os.WriteFile(stubPath, []byte("stub"), privateMode))
	require.NoError(t, os.WriteFile(payloadPath, bytes.Repeat([]byte("A"), 64), privateMode))

	bundlePath := filepath.Join(dir, "bundle.fat")
	fakeBundle(t, []string{
		"pack", "--stub", stubPath, "--arch", amd64, "--format-version", "3",
		"--dict", "-v", "v1=" + payloadPath, "-v", "v2=" + payloadPath, "-o", bundlePath,
	})

	origBytes, err := os.ReadFile(bundlePath)
	require.NoError(t, err)

	payloadCopy := filepath.Join(dir, "corrupt-payload.fat")
	require.NoError(t, os.WriteFile(payloadCopy, origBytes, privateMode))
	require.NoError(t, corruptBundle(payloadCopy, false))
	corruptedPayloadBytes, err := os.ReadFile(payloadCopy)
	require.NoError(t, err)
	require.NotEqual(t, origBytes, corruptedPayloadBytes)

	dictCopy := filepath.Join(dir, "corrupt-dict.fat")
	require.NoError(t, os.WriteFile(dictCopy, origBytes, privateMode))
	require.NoError(t, corruptBundle(dictCopy, true))
	corruptedDictBytes, err := os.ReadFile(dictCopy)
	require.NoError(t, err)
	require.NotEqual(t, origBytes, corruptedDictBytes)

	sharedPath := filepath.Join(dir, "shared-v3.fat")
	var sharedBuf bytes.Buffer
	sharedBuf.WriteString("stub")
	blkData := bytes.Repeat([]byte("B"), 64)
	blkOff := uint64(sharedBuf.Len())
	sharedBuf.Write(blkData)
	blkSum := sha256.Sum256(blkData)
	sharedV3 := format.V3Index{
		Version: format.FormatVersion3, AppName: "shared", TargetOS: "linux", TargetArch: amd64,
		Machine: format.V3MachineX86_64,
		Blocks: []format.V3BlockMeta{{
			Offset: blkOff, CompressedSize: uint32(len(blkData)), RawSize: uint32(len(blkData)),
			Codec: format.V3CodecNone, SHA256: blkSum,
		}},
		Variants: []format.V3VariantMeta{
			{Level: "v1", UncompressedSize: uint64(len(blkData)), OrigSHA256: blkSum,
				Extents: []format.V3Extent{{BlockIdx: 0, Length: uint32(len(blkData))}}},
			{Level: "v2", UncompressedSize: uint64(len(blkData)), OrigSHA256: blkSum,
				Extents: []format.V3Extent{{BlockIdx: 0, Length: uint32(len(blkData))}}},
		},
	}
	_, err = format.WriteV3IndexAndTrailer(&sharedBuf, &sharedV3, int64(sharedBuf.Len()))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(sharedPath, sharedBuf.Bytes(), privateMode))
	require.NoError(t, corruptBundle(sharedPath, false))
	require.ErrorContains(t, corruptBundle(sharedPath, true), "missing dictionary fixture")

	emptyV2Path := filepath.Join(dir, "empty-v2.fat")
	var emptyBuf bytes.Buffer
	emptyBuf.WriteString("stub")
	emptySum := sha256.Sum256(nil)
	emptyV2 := format.Index{
		TargetOS: "linux", TargetArch: amd64, AppName: "empty",
		Variants: []format.VariantEntry{{
			Level: "v1", Offset: int64(emptyBuf.Len()), CompressedSize: 0, UncompressedSize: 0,
			SHA256: hex.EncodeToString(emptySum[:]), Compression: "none",
		}},
	}
	_, err = format.WriteIndexAndTrailerWithVersion(&emptyBuf, &emptyV2, int64(emptyBuf.Len()), format.FormatVersion2)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(emptyV2Path, emptyBuf.Bytes(), privateMode))
	require.Error(t, corruptBundle(emptyV2Path, false))
}

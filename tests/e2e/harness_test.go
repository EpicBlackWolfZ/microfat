// Package e2e_test implements black-box end-to-end integration tests for microfat.
//
// Test Architecture Invariant:
// The E2E test suite treats microfat and microfat-stub strictly as black-box external executables.
// Tests interact exclusively through CLI commands and external process invocation.
// The internal/format package is imported solely in corruption tests for fixture construction
// and structural tamper injection, never to perform or drive runtime behavior under test.
package e2e_test

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/testutil"
	"github.com/nodewright/microfat/internal/testutil/seccomp"
)

const (
	envBaselineAMD64                  = "GOAMD64=v1"
	envStatic                         = "CGO_ENABLED=0"
	execModeNative                    = "native"
	archAMD64                         = "amd64"
	archARM64                         = "arm64"
	envDebugTrue                      = "MICROFAT_DEBUG=1"
	envExecCache                      = "MICROFAT_EXEC_MODE=cache"
	defaultFilePerm       os.FileMode = 0o755
	privateDirPerm        os.FileMode = 0o700
	privateFilePerm       os.FileMode = 0o600
	defaultExitCode       int         = 0
	bufferSize            int         = 4096
	dictSizeKB            int         = 112
	goldenAppPkg          string      = "./testdata/golden"
	seccompRunnerPkg      string      = "./testdata/seccomp_runner"
	cliPackagePath        string      = "../../cmd/microfat"
	exitCodeUnknownError  int         = 1
	trailerMagicSizeBytes int64       = 8
	execModeMemfd                     = "memfd"
	execModeCache                     = "cache"
	inputPGOPackCommand               = "pgo-pack"
)

// BinaryTrailer represents parsed 56-byte trailer fields at EOF.
type BinaryTrailer struct {
	IndexOffset int64
	IndexSize   int64
	IndexSHA256 [format.HashLen]byte
	Magic       string
}

var (
	e2eRootDir        string
	e2eRepoRoot       string
	cliPath           string
	stubPath          string
	minimalStubPath   string
	seccompRunnerPath string
	goldenVariantBins = make(map[string]string)
	goldenFatBin      string
	goldenDictFatBin  string
	currentHostArch   string
	currentHostLevel  string
)

func TestMain(m *testing.M) {
	if runtime.GOOS != "linux" {
		fmt.Println("[e2e] skipping E2E tests: linux target OS required for ELF microfat dispatch")
		os.Exit(0)
	}

	tempDir, err := os.MkdirTemp("", "microfat-e2e-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create E2E temp directory: %v\n", err)
		os.Exit(1)
	}
	e2eRootDir = tempDir
	_ = os.Setenv("XDG_CACHE_HOME", filepath.Join(tempDir, "cache"))

	exitCode := runSetupAndExecute(m)
	_ = os.RemoveAll(e2eRootDir)
	if exitCode == 0 {
		env := strings.TrimSpace(os.Getenv("MICROFAT_TEST_LEAKS"))
		if env == "1" || strings.EqualFold(env, "true") {
			var buf bytes.Buffer
			if err := testutil.CheckGoroutineLeaks(&buf); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "[microfat:leak-check] %v\n", err)
				exitCode = 1
			}
		}
	}
	os.Exit(exitCode)
}

func runSetupAndExecute(m *testing.M) int {
	// 1. Compile microfat CLI
	cliPath = filepath.Join(e2eRootDir, "microfat-cli")
	if err := compileBinary(cliPackagePath, cliPath, nil); err != nil {
		fmt.Fprintf(os.Stderr, "failed to compile microfat CLI: %v\n", err)
		return 1
	}

	// 2. Discover host architecture and microarchitecture level purely via the compiled CLI
	detectCmd := exec.Command(cliPath, "detect", "--json")
	detectBytes, err := detectCmd.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to detect host capabilities via CLI: %v\n", err)
		return 1
	}
	var detect struct {
		Arch  string `json:"arch"`
		Level string `json:"level"`
	}
	if err := json.Unmarshal(detectBytes, &detect); err != nil {
		fmt.Fprintf(os.Stderr, "failed to parse CLI detect output: %v\n", err)
		return 1
	}
	currentHostArch = detect.Arch
	currentHostLevel = detect.Level

	// 3. Build Rust microfat-stub (full) and microfat-stub-minimal
	repoRoot, rootErr := filepath.Abs("../..")
	if rootErr != nil {
		fmt.Fprintf(os.Stderr, "failed to resolve repo root: %v\n", rootErr)
		return 1
	}
	e2eRepoRoot = repoRoot
	stubPath = filepath.Join(e2eRootDir, "microfat-stub")
	if err := testutil.BuildRustStub(e2eRepoRoot, currentHostArch, "full", stubPath); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build Rust full stub: %v\n", err)
		return 1
	}
	minimalStubPath = filepath.Join(e2eRootDir, "microfat-stub-minimal")
	if err := testutil.BuildRustStub(e2eRepoRoot, currentHostArch, "minimal", minimalStubPath); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build Rust minimal stub: %v\n", err)
		return 1
	}

	// 4. Compile seccomp runner helper
	seccompRunnerPath = filepath.Join(e2eRootDir, "seccomp-runner")
	if err := compileBinary(seccompRunnerPkg, seccompRunnerPath, nil); err != nil {
		fmt.Fprintf(os.Stderr, "failed to compile seccomp-runner: %v\n", err)
		return 1
	}

	// 5. Compile golden application variants
	//
	// Architecture Note on Variant Fixtures:
	// TestMain intentionally compiles and packs only native-executable golden variants for the host
	// architecture (e.g. amd64 v1..v4 or arm64 v8.0..v9.0) to ensure every dispatch scenario can be executed
	// directly on the host kernel without requiring cross-architecture emulation.
	// Cross-architecture ELF handling (Scenario 36) isolates foreign cross-compilation strictly to that
	// single negative packaging rejection test.
	variantsDir := filepath.Join(e2eRootDir, "variants")
	if err := os.MkdirAll(variantsDir, defaultFilePerm); err != nil {
		fmt.Fprintf(os.Stderr, "failed to create variants directory: %v\n", err)
		return 1
	}

	var levelsToBuild []string
	switch currentHostArch {
	case archAMD64:
		levelsToBuild = []string{"v1", "v2", "v3", "v4"}
	case archARM64:
		levelsToBuild = []string{manifestARM64Base, "v8.2", "v9.0"}
	default:
		levelsToBuild = []string{"v1"}
	}

	for _, lvl := range levelsToBuild {
		binName := "golden_" + lvl
		binPath := filepath.Join(variantsDir, binName)
		envKV := []string{}
		if currentHostArch == archAMD64 {
			envKV = append(envKV, "GOAMD64="+lvl)
		} else if currentHostArch == archARM64 {
			envKV = append(envKV, "GOARM64="+lvl)
		}
		ldflags := fmt.Sprintf("-ldflags=-s -w -X main.Variant=%s", lvl)
		if err := compileBinaryWithFlags(goldenAppPkg, binPath, envKV, ldflags); err != nil {
			fmt.Fprintf(os.Stderr, "failed to compile golden variant %s: %v\n", lvl, err)
			return 1
		}
		goldenVariantBins[lvl] = binPath
	}

	// 6. Pack baseline golden fat binary
	goldenFatBin = filepath.Join(e2eRootDir, "app-golden.fat")
	if err := packBinary(cliPath, stubPath, "golden-app", goldenFatBin, goldenVariantBins); err != nil {
		fmt.Fprintf(os.Stderr, "failed to pack baseline golden fat binary: %v\n", err)
		return 1
	}

	// 6. Pack shared dictionary golden fat binary
	goldenDictFatBin = filepath.Join(e2eRootDir, "app-golden-dict.fat")
	if err := packBinaryWithDict(cliPath, stubPath, "golden-dict-app", goldenDictFatBin, goldenVariantBins); err != nil {
		fmt.Fprintf(os.Stderr, "failed to pack dictionary golden fat binary: %v\n", err)
		return 1
	}

	return m.Run()
}

func buildStubForArch(arch, profile, outPath string) error {
	return testutil.BuildRustStub(e2eRepoRoot, arch, profile, outPath)
}

func compileBinary(pkg, outPath string, extraEnv []string) error {
	return compileBinaryWithFlags(pkg, outPath, extraEnv, "-ldflags=-s -w")
}

func compileBinaryWithFlags(pkg, outPath string, extraEnv []string, flags ...string) error {
	args := append([]string{"build", "-buildvcs=false"}, flags...)
	args = append(args, "-o", outPath, pkg)
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("go build %s (%s): %w\noutput: %s", pkg, outPath, err, out)
	}
	return nil
}

func packBinary(cli, stub, name, outPath string, variants map[string]string) error {
	return packBinaryCustom(cli, stub, name, outPath, variants, false)
}

func packBinaryWithDict(cli, stub, name, outPath string, variants map[string]string) error {
	return packBinaryCustom(cli, stub, name, outPath, variants, true)
}

func packBinaryWithFormat(cli, stub, name, outPath string, formatVersion int, variants map[string]string) error {
	return packBinaryFormatCustom(cli, stub, name, outPath, formatVersion, variants, false)
}

func packBinaryCustom(cli, stub, name, outPath string, variants map[string]string, enableDict bool) error {
	return packBinaryFormatCustom(cli, stub, name, outPath, 0, variants, enableDict)
}

func packBinaryFormatCustom(cli, stub, name, outPath string, formatVersion int, variants map[string]string, enableDict bool) error {
	args := []string{
		"pack",
		"--arch", currentHostArch,
		"--stub", stub,
		"--name", name,
		"-o", outPath,
	}
	if formatVersion > 0 {
		args = append(args, "--format-version", fmt.Sprintf("%d", formatVersion))
	}
	if enableDict {
		args = append(args, "--dict")
	}
	for lvl, path := range variants {
		args = append(args, "-v", fmt.Sprintf("%s=%s", lvl, path))
	}
	cmd := exec.Command(cli, args...)
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("pack command failed: %w\noutput: %s", err, out)
	}
	return nil
}

func executeFatBinary(t testing.TB, binPath string, env []string, args ...string) (string, string, int, error) {
	t.Helper()
	var stdoutBuf, stderrBuf bytes.Buffer
	err := runFixtureCommand(func() *exec.Cmd {
		cmd := exec.Command(binPath, args...)
		if len(env) > 0 {
			cmd.Env = append(os.Environ(), env...)
		}
		cmd.Stdout, cmd.Stderr = &stdoutBuf, &stderrBuf
		return cmd
	})
	exitCode := defaultExitCode
	if err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = exitCodeUnknownError
		}
	}

	return stdoutBuf.String(), stderrBuf.String(), exitCode, err
}

// Retry only a kernel refusal before a fixture process starts. A concurrent
// fork can retain a recently closed writer until exec closes its CLOEXEC copy.
// Once Start succeeds, every exit status and I/O error is returned unchanged.
func runFixtureCommand(newCommand func() *exec.Cmd) error {
	var cmd *exec.Cmd
	if err := retryFixtureBusy(func() error {
		cmd = newCommand()
		return cmd.Start()
	}); err != nil {
		return err
	}
	return cmd.Wait()
}

const fixtureBusyAttempts = 40

// Retry only operations that the kernel has refused without side effects.
// The final error is preserved; a still-busy fixture never counts as prepared.
func retryFixtureBusy(operation func() error) error {
	const delay = 25 * time.Millisecond
	var err error
	for attempt := range fixtureBusyAttempts {
		err = operation()
		if !errors.Is(err, syscall.ETXTBSY) {
			return err
		}
		if attempt+1 < fixtureBusyAttempts {
			time.Sleep(delay)
		}
	}
	return err
}

func runSeccompRunner(t testing.TB, runnerFlags []string, binPath string, env []string, args ...string) (string, string, int, error) {
	t.Helper()
	runnerArgs := make([]string, 0, len(runnerFlags)+1+len(args))
	runnerArgs = append(runnerArgs, runnerFlags...)
	runnerArgs = append(runnerArgs, binPath)
	runnerArgs = append(runnerArgs, args...)
	cmd := exec.Command(seccompRunnerPath, runnerArgs...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	exitCode := defaultExitCode
	if err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = exitCodeUnknownError
		}
	}

	return stdoutBuf.String(), stderrBuf.String(), exitCode, err
}

func executeWithSeccompBlockedMemfd(t testing.TB, binPath string, env []string, args ...string) (string, string, int, error) {
	t.Helper()
	return runSeccompRunner(t, nil, binPath, env, args...)
}

func executeWithSeccompBlockedThreads(t testing.TB, binPath string, env []string, args ...string) (string, string, int, error) {
	t.Helper()
	return runSeccompRunner(t, []string{seccomp.FlagBlockThreads}, binPath, env, args...)
}

// writeStaticSingleThreadedLinuxELF writes a self-contained static ELF binary for amd64 or arm64
// containing >= 1 MiB of executable .text so Format v3 splits it into multiple blocks without spawning threads.
func writeStaticSingleThreadedLinuxELF(t testing.TB, arch, outPath string) {
	t.Helper()
	const (
		elfHeaderSize    = 64
		phdrSize         = 56
		shdrSize         = 64
		textOffset       = elfHeaderSize + phdrSize // 0x78
		baseVAddr        = uint64(0x400000)
		textVAddr        = baseVAddr + textOffset
		pageAlign        = uint64(0x1000)
		textFillerOffset = 0x50
		textTotalBytes   = 1024 * 1024
		shstrtabOffset   = 1
		shstrtabSecOff   = 7
		numSections      = 3
		alignMask7       = 7
		lcgMul           = uint32(1664525)
		lcgInc           = uint32(1013904223)
		lcgShift         = 24
	)

	var machine elf.Machine
	var code []byte
	switch arch {
	case archAMD64:
		machine = elf.EM_X86_64
		code = []byte{
			0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write)
			0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
			0x48, 0x8d, 0x35, 0x1f, 0x00, 0x00, 0x00, // lea rsi, [rip+0x1f] -> text+0x30
			0xba, 0x13, 0x00, 0x00, 0x00, // mov edx, 19
			0x0f, 0x05, // syscall
			0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
			0x31, 0xff, // xor edi, edi
			0x0f, 0x05, // syscall
		}
	case archARM64:
		machine = elf.EM_AARCH64
		code = []byte{
			0x20, 0x00, 0x80, 0xd2, // mov x0, #1
			0x61, 0x01, 0x00, 0x10, // adr x1, .+0x2c -> text+0x30
			0x62, 0x02, 0x80, 0xd2, // mov x2, #19
			0x08, 0x08, 0x80, 0xd2, // mov x8, #64 (SYS_write)
			0x01, 0x00, 0x00, 0xd4, // svc #0
			0x00, 0x00, 0x80, 0xd2, // mov x0, #0
			0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94 (SYS_exit_group)
			0x01, 0x00, 0x00, 0xd4, // svc #0
		}
	default:
		t.Fatalf("unsupported arch %q for synthetic static ELF", arch)
	}

	const msgOffset = 0x30
	const msgText = "seccomp-threads-ok\n"
	shstrtab := []byte("\x00.text\x00.shstrtab\x00")
	textEnd := textOffset + textTotalBytes
	shstrOff := uint64(textEnd)
	shoff := (shstrOff + uint64(len(shstrtab)) + alignMask7) &^ alignMask7
	totalSize := int(shoff) + numSections*shdrSize

	buf := make([]byte, totalSize)
	// e_ident
	buf[0], buf[1], buf[2], buf[3] = elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3]
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(buf[18:20], uint16(machine))
	le.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(buf[24:32], textVAddr)
	le.PutUint64(buf[32:40], elfHeaderSize)
	le.PutUint64(buf[40:48], shoff)
	le.PutUint16(buf[52:54], elfHeaderSize)
	le.PutUint16(buf[54:56], phdrSize)
	le.PutUint16(buf[56:58], 1)
	le.PutUint16(buf[58:60], shdrSize)
	le.PutUint16(buf[60:62], numSections)
	le.PutUint16(buf[62:64], numSections-1)

	// PT_LOAD covering [0..textEnd)
	ph := buf[elfHeaderSize : elfHeaderSize+phdrSize]
	le.PutUint32(ph[0:4], uint32(elf.PT_LOAD))
	le.PutUint32(ph[4:8], uint32(elf.PF_R|elf.PF_X))
	le.PutUint64(ph[8:16], 0)
	le.PutUint64(ph[16:24], baseVAddr)
	le.PutUint64(ph[24:32], baseVAddr)
	le.PutUint64(ph[32:40], uint64(textEnd))
	le.PutUint64(ph[40:48], uint64(textEnd))
	le.PutUint64(ph[48:56], pageAlign)

	copy(buf[textOffset:], code)
	copy(buf[textOffset+msgOffset:], msgText)
	state := uint32(0x1357_2468)
	for i := textFillerOffset; i < textTotalBytes; i++ {
		state = state*lcgMul + lcgInc
		buf[textOffset+i] = byte(state >> lcgShift)
	}
	copy(buf[shstrOff:], shstrtab)

	// Section 1: .text
	sh1 := buf[shoff+shdrSize : shoff+2*shdrSize]
	le.PutUint32(sh1[0:4], shstrtabOffset)
	le.PutUint32(sh1[4:8], uint32(elf.SHT_PROGBITS))
	le.PutUint64(sh1[8:16], uint64(elf.SHF_ALLOC|elf.SHF_EXECINSTR))
	le.PutUint64(sh1[16:24], textVAddr)
	le.PutUint64(sh1[24:32], textOffset)
	le.PutUint64(sh1[32:40], textTotalBytes)
	le.PutUint64(sh1[48:56], pageAlign)

	// Section 2: .shstrtab
	sh2 := buf[shoff+2*shdrSize : shoff+3*shdrSize]
	le.PutUint32(sh2[0:4], shstrtabSecOff)
	le.PutUint32(sh2[4:8], uint32(elf.SHT_STRTAB))
	le.PutUint64(sh2[24:32], shstrOff)
	le.PutUint64(sh2[32:40], uint64(len(shstrtab)))
	le.PutUint64(sh2[48:56], 1)

	if err := os.WriteFile(outPath, buf, defaultFilePerm); err != nil {
		t.Fatalf("writing static single-threaded ELF %s: %v", outPath, err)
	}
}

// writeStaticCloneProbeLinuxELF writes a self-contained static ELF binary for amd64 or arm64
// that emits "CLONE_PROBE\n", probes SYS_clone and SYS_clone3, and exits with 40 + errno(clone) + errno(clone3).
func writeStaticCloneProbeLinuxELF(t testing.TB, arch, outPath string) {
	t.Helper()
	const (
		elfHeaderSize   = 64
		phdrSize        = 56
		textOffset      = elfHeaderSize + phdrSize // 0x78
		baseVAddr       = uint64(0x400000)
		textVAddr       = baseVAddr + textOffset
		pageAlign       = uint64(0x1000)
		msgOffset       = 0x60
		probeTotalBytes = 0x100 - textOffset // 0x88 -> total ELF size 0x100
		msgText         = "CLONE_PROBE\n"
	)

	var machine elf.Machine
	var code []byte
	switch arch {
	case archAMD64:
		machine = elf.EM_X86_64
		code = []byte{
			0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write)
			0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
			0x48, 0x8d, 0x35, 0x4f, 0x00, 0x00, 0x00, // lea rsi, [rip+0x4f] -> text+0x60
			0xba, 0x0c, 0x00, 0x00, 0x00, // mov edx, 12
			0x0f, 0x05, // syscall
			0xb8, 0x38, 0x00, 0x00, 0x00, // mov eax, 56 (SYS_clone)
			0xbf, 0x00, 0x00, 0x01, 0x00, // mov edi, 0x10000 (CLONE_THREAD without CLONE_SIGHAND)
			0x31, 0xf6, // xor esi, esi
			0x31, 0xd2, // xor edx, edx
			0x45, 0x31, 0xd2, // xor r10d, r10d
			0x45, 0x31, 0xc0, // xor r8d, r8d
			0x0f, 0x05, // syscall
			0xf7, 0xd8, // neg eax
			0x89, 0xc3, // mov ebx, eax
			0xb8, 0xb3, 0x01, 0x00, 0x00, // mov eax, 435 (SYS_clone3)
			0x31, 0xff, // xor edi, edi
			0x31, 0xf6, // xor esi, esi
			0x0f, 0x05, // syscall
			0xf7, 0xd8, // neg eax
			0x8d, 0x7c, 0x18, 0x28, // lea edi, [rax+rbx+40]
			0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
			0x0f, 0x05, // syscall
		}
	case archARM64:
		machine = elf.EM_AARCH64
		code = []byte{
			0x20, 0x00, 0x80, 0xd2, // mov x0, #1
			0xe1, 0x02, 0x00, 0x10, // adr x1, .+0x5c -> text+0x60
			0x82, 0x01, 0x80, 0xd2, // mov x2, #12
			0x08, 0x08, 0x80, 0xd2, // mov x8, #64 (SYS_write)
			0x01, 0x00, 0x00, 0xd4, // svc #0
			0x20, 0x00, 0xa0, 0xd2, // movz x0, #1, lsl #16 (0x10000 = CLONE_THREAD)
			0x01, 0x00, 0x80, 0xd2, // mov x1, #0
			0x02, 0x00, 0x80, 0xd2, // mov x2, #0
			0x03, 0x00, 0x80, 0xd2, // mov x3, #0
			0x04, 0x00, 0x80, 0xd2, // mov x4, #0
			0x88, 0x1b, 0x80, 0xd2, // mov x8, #220 (SYS_clone)
			0x01, 0x00, 0x00, 0xd4, // svc #0
			0xf3, 0x03, 0x00, 0xcb, // neg x19, x0
			0x00, 0x00, 0x80, 0xd2, // mov x0, #0
			0x01, 0x00, 0x80, 0xd2, // mov x1, #0
			0x68, 0x36, 0x80, 0xd2, // mov x8, #435 (SYS_clone3)
			0x01, 0x00, 0x00, 0xd4, // svc #0
			0x60, 0x02, 0x00, 0xcb, // sub x0, x19, x0 -> (-r1) + (-r2)
			0x00, 0xa0, 0x00, 0x91, // add x0, x0, #40
			0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94 (SYS_exit_group)
			0x01, 0x00, 0x00, 0xd4, // svc #0
		}
	default:
		t.Fatalf("unsupported arch %q for synthetic clone probe ELF", arch)
	}

	buf := make([]byte, textOffset+probeTotalBytes)
	buf[0], buf[1], buf[2], buf[3] = elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3]
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(buf[18:20], uint16(machine))
	le.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(buf[24:32], textVAddr)
	le.PutUint64(buf[32:40], elfHeaderSize)
	le.PutUint16(buf[52:54], elfHeaderSize)
	le.PutUint16(buf[54:56], phdrSize)
	le.PutUint16(buf[56:58], 1)

	ph := buf[elfHeaderSize : elfHeaderSize+phdrSize]
	le.PutUint32(ph[0:4], uint32(elf.PT_LOAD))
	le.PutUint32(ph[4:8], uint32(elf.PF_R|elf.PF_X))
	le.PutUint64(ph[8:16], 0)
	le.PutUint64(ph[16:24], baseVAddr)
	le.PutUint64(ph[24:32], baseVAddr)
	le.PutUint64(ph[32:40], uint64(len(buf)))
	le.PutUint64(ph[40:48], uint64(len(buf)))
	le.PutUint64(ph[48:56], pageAlign)

	copy(buf[textOffset:], code)
	copy(buf[textOffset+msgOffset:], msgText)

	if err := os.WriteFile(outPath, buf, defaultFilePerm); err != nil {
		t.Fatalf("writing static clone probe ELF %s: %v", outPath, err)
	}
}

func assertSelectedMatchesExecuted(t testing.TB, stdout, stderr, expectedVariant string) {
	t.Helper()
	expectedOutput := "golden:variant=" + expectedVariant
	if !strings.Contains(stdout, expectedOutput) {
		t.Fatalf("expected application executed variant %q in stdout, got:\n%s", expectedOutput, stdout)
	}
	expectedLog := "selected_variant=" + expectedVariant
	if !strings.Contains(stderr, expectedLog) {
		t.Fatalf("expected launcher selected variant %q in stderr telemetry, got:\n%s", expectedLog, stderr)
	}
}

func copyFile(t testing.TB, src, dst string) int64 {
	t.Helper()
	srcFile, err := os.Open(src)
	if err != nil {
		t.Fatalf("opening source file %s: %v", src, err)
	}
	defer func() { _ = srcFile.Close() }()

	dstFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, defaultFilePerm)
	if err != nil {
		t.Fatalf("creating destination file %s: %v", dst, err)
	}

	n, err := io.Copy(dstFile, srcFile)
	if err != nil {
		_ = dstFile.Close()
		t.Fatalf("copying from %s to %s: %v", src, dst, err)
	}

	if err := dstFile.Sync(); err != nil {
		_ = dstFile.Close()
		t.Fatalf("syncing destination file %s: %v", dst, err)
	}
	if err := dstFile.Close(); err != nil {
		t.Fatalf("closing destination file %s: %v", dst, err)
	}

	return n
}

func mutateFileBytes(t testing.TB, path string, offset int64, patch []byte) {
	t.Helper()
	var f *os.File
	if err := retryFixtureBusy(func() error {
		var err error
		f, err = os.OpenFile(path, os.O_WRONLY, 0)
		return err
	}); err != nil {
		t.Fatalf("opening %s for mutation: %v", path, err)
	}

	if _, err := f.WriteAt(patch, offset); err != nil {
		_ = f.Close()
		t.Fatalf("writing mutation patch at offset %d in %s: %v", offset, path, err)
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatalf("syncing %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("closing %s: %v", path, err)
	}

}

func truncateFile(t testing.TB, path string, size int64) {
	t.Helper()
	if err := retryFixtureBusy(func() error { return os.Truncate(path, size) }); err != nil {
		t.Fatalf("truncating %s: %v", path, err)
	}
}

func readTrailerAndIndex(t testing.TB, binPath string) (BinaryTrailer, *format.Index) {
	t.Helper()
	f, err := os.Open(binPath)
	if err != nil {
		t.Fatalf("opening binary %s: %v", binPath, err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		t.Fatalf("stat binary %s: %v", binPath, err)
	}

	trailerBuf := make([]byte, format.TrailerSize)
	if _, err := f.ReadAt(trailerBuf, fi.Size()-format.TrailerSize); err != nil {
		t.Fatalf("reading trailer from %s: %v", binPath, err)
	}

	var bt BinaryTrailer
	bt.IndexOffset = int64(binary.LittleEndian.Uint64(trailerBuf[0:format.OffsetLen]))
	bt.IndexSize = int64(binary.LittleEndian.Uint64(trailerBuf[format.OffsetLen : format.OffsetLen+format.SizeLen]))
	copy(bt.IndexSHA256[:], trailerBuf[format.OffsetLen+format.SizeLen:format.OffsetLen+format.SizeLen+format.HashLen])
	bt.Magic = string(trailerBuf[format.TrailerSize-format.MagicLen : format.TrailerSize])

	idx, err := format.ReadTrailerAndIndex(f, fi.Size())
	if err != nil {
		t.Fatalf("reading trailer and index from %s: %v", binPath, err)
	}

	return bt, idx
}

func baselineHostLevel() string {
	if currentHostArch == archARM64 {
		return manifestARM64Base
	}
	return "v1"
}

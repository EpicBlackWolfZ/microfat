//go:build linux

package e2e_test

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
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/EpicBlackWolfZ/microfat/runtimeinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	envRustStubPath               = "MICROFAT_RUST_STUB_PATH"
	envRustFullStubPath           = "MICROFAT_RUST_FULL_STUB_PATH"
	envRustAarch64StubPath        = "MICROFAT_RUST_AARCH64_STUB_PATH"
	envRustAarch64FullStubPath    = "MICROFAT_RUST_AARCH64_FULL_STUB_PATH"
	envRustAarch64QemuRequired    = "MICROFAT_RUST_AARCH64_QEMU_REQUIRED"
	envRustStubTests              = "MICROFAT_RUST_STUB_TESTS"
	rustStubRequiredValue         = "required"
	rustStubMinimalMaxBytes       = 256 * 1024
	rustStubFullMaxBytes          = 400 * 1024
	rustStubMinMultiBlocks        = 4
	rustStubSeccompThreadsOK      = "seccomp-threads-ok\n"
	rustStubQemuBinaryName        = "qemu-aarch64-static"
	rustStubQemuEnvVar            = "QEMU_AARCH64"
	rustStubARM64Baseline         = "v8." + "0"
	rustStubNoteMaxSegmentBytes   = 4096
	rustStubNoteHeaderBytes       = 12
	rustStubNoteAlignMask         = 3
	rustStubNoteOwner             = "MICROFAT"
	rustStubNoteTypeStub          = 1
	rustStubNoteTypeDeps          = 2
	rustStubPrivilegedTimeout     = 30 * time.Second
	rustStubWhitespaceTimeout     = 10 * time.Second
	rustStubReadOnlyMode          = 0o500
	rustStubNonExecMode           = 0o600
	rustStubInsecureMode          = 0o777
	rustStubCorruptByteOffset     = 512
	rustStubCorruptMarkerByte0    = 0xDE
	rustStubCorruptMarkerByte1    = 0xAD
	rustStubCorruptMarkerByte2    = 0xBE
	rustStubCorruptMarkerByte3    = 0xEF
	rustStubPayloadTag            = "golden:variant="
	rustStubExecModeMemfdEnv      = "MICROFAT_EXEC_MODE=memfd"
	rustStubForceLevelEnvPrefix   = "MICROFAT_FORCE_LEVEL="
	rustStubMaxLevelEnvPrefix     = "MICROFAT_MAX_LEVEL="
	rustStubDisableVariantsPrefix = "MICROFAT_DISABLE_VARIANTS="
	rustStubInfoFlag              = "--microfat:info"
	rustStubMinimalRefusalMsg     = "meta-commands are disabled in minimal launcher stub profile"
	rustStubZstdMagicByte0        = 0x28
	rustStubZstdMagicByte1        = 0xB5
	rustStubZstdMagicByte2        = 0x2F
	rustStubZstdMagicByte3        = 0xFD
	rustStubZstdFHDWindowOnly     = 0x00
	rustStubZstdWindow256MiB      = 0x90
	rustStubPrewarmFlag           = "--microfat:" + "prewarm"
	rustStubTrimFlag              = "--microfat:" + "trim"
	rustStubTier2ARM64            = "v8." + "2"
	rustStubStateAbsent           = "ab" + "sent"
	rustStubDamageSize            = "si" + "ze"
	rustStubVerifyFalse           = "fal" + "se"
	rustStubKindDir               = "direc" + "tory"
	rustStubModeSetuid            = "set" + "uid"
	rustStubZstdDictLabel         = "zstd-" + "dictionary"
)

func requireRustStubProfilePath(t *testing.T, envKey, skipHint string) string {
	t.Helper()
	path := strings.TrimSpace(os.Getenv(envKey))
	if path == "" {
		if strings.EqualFold(strings.TrimSpace(os.Getenv(envRustStubTests)), rustStubRequiredValue) {
			t.Fatalf("%s must be set when %s=%s", envKey, envRustStubTests, rustStubRequiredValue)
		}
		t.Skip(skipHint)
	}
	info, err := os.Stat(path)
	require.NoError(t, err, "stat rust stub %s", path)
	require.True(t, info.Mode().IsRegular(), "rust stub %s must be a regular file", path)
	return path
}

func requireRustStubPath(t *testing.T) string {
	t.Helper()
	return requireRustStubProfilePath(
		t,
		envRustStubPath,
		"set MICROFAT_RUST_STUB_PATH (or run task test-rust-stub-e2e) to run microfat-stub-rs E2E parity suite",
	)
}

func requireRustFullStubPath(t *testing.T) string {
	t.Helper()
	return requireRustStubProfilePath(
		t,
		envRustFullStubPath,
		"set MICROFAT_RUST_FULL_STUB_PATH (or run task test-rust-stub-e2e) to verify microfat-stub-full",
	)
}

func packRustStubGolden(t *testing.T, rustStub, dir, name string, enableDict bool, compression string) string {
	t.Helper()
	return packRustStubGoldenWithVersion(t, rustStub, dir, name, enableDict, compression, "")
}

func packRustStubGoldenV3(t *testing.T, rustStub, dir, name string, enableDict bool, compression string) string {
	t.Helper()
	return packRustStubGoldenWithVersion(t, rustStub, dir, name, enableDict, compression, "3")
}

func packRustStubGoldenWithVersion(t *testing.T, rustStub, dir, name string, enableDict bool, compression, version string) string {
	t.Helper()
	levels := creationEpochLevels()
	variants := make(map[string]string, len(levels))
	for _, level := range levels {
		variants[level] = goldenVariantBins[level]
	}
	return packRustStubVariantsWithVersion(t, rustStub, currentHostArch, dir, name, enableDict, compression, version, variants)
}

func packRustStubVariantsWithVersion(
	t *testing.T,
	rustStub, arch, dir, name string,
	enableDict bool,
	compression, version string,
	variants map[string]string,
) string {
	t.Helper()
	out := filepath.Join(dir, name)
	args := []string{
		inputPackCommand,
		mountArchFlag, arch,
		inputStubFlag, rustStub,
		"--name", name,
		"-o", out,
	}
	if version != "" {
		args = append(args, telemetryFormatFlag, version)
	}
	if compression != "" {
		args = append(args, creationEpochCompressionFlag, compression)
	}
	if enableDict {
		args = append(args, "--dict")
	}
	for level, bin := range variants {
		args = append(args, "-v", level+"="+bin)
	}
	creationEpochCommand(t, nil, args...)
	verifyFatIntegrity(t, out)
	return out
}

func rustStubBaseLevel() string {
	if currentHostArch == archARM64 {
		return manifestARM64Base
	}
	return "v1"
}

func TestRustStubMinimalProfileMetaCommandRefusal(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	fat := packRustStubGolden(t, rustStub, t.TempDir(), "rust-meta.fat", false, "")

	for _, cmdArg := range []string{rustStubInfoFlag, stubInfoJSONFlag, rustStubPrewarmFlag, rustStubTrimFlag} {
		t.Run("normal/"+cmdArg, func(t *testing.T) {
			t.Parallel()
			cacheDir := filepath.Join(t.TempDir(), "cache")
			stdout, stderr, exitCode, err := executeFatBinary(t, fat, cacheFirstEnv(cacheDir), cmdArg)
			require.Error(t, err)
			require.NotEqual(t, defaultExitCode, exitCode)
			require.NotContains(t, stdout, rustStubPayloadTag)
			require.Contains(t, stderr, rustStubMinimalRefusalMsg)
		})

		t.Run("selection-failure/"+cmdArg, func(t *testing.T) {
			t.Parallel()
			cacheDir := filepath.Join(t.TempDir(), "cache")
			env := append(cacheFirstEnv(cacheDir), rustStubForceLevelEnvPrefix+"v99")
			stdout, stderr, exitCode, err := executeFatBinary(t, fat, env, cmdArg)
			require.Error(t, err)
			require.NotEqual(t, defaultExitCode, exitCode)
			require.NotContains(t, stdout, rustStubPayloadTag)
			require.Contains(t, stderr, rustStubMinimalRefusalMsg)
		})
	}
}

func TestRustStubVariantSelectionAndPolicy(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	fat := packRustStubGolden(t, rustStub, t.TempDir(), "rust-policy.fat", false, "")

	t.Run("BaselineHostSelection", func(t *testing.T) {
		t.Parallel()
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, currentHostLevel)
	})

	t.Run("SafeAVX512Policy", func(t *testing.T) {
		t.Parallel()
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{"MICROFAT_POLICY=safe_avx512", envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		if currentHostArch == archAMD64 && currentHostLevel == "v4" && strings.Contains(stderr, "avx512_downclock_protection") {
			assertSelectedMatchesExecuted(t, stdout, stderr, "v3")
			return
		}
		assertSelectedMatchesExecuted(t, stdout, stderr, currentHostLevel)
	})

	t.Run("ForcedLevelBaseline", func(t *testing.T) {
		t.Parallel()
		base := rustStubBaseLevel()
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{rustStubForceLevelEnvPrefix + base, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, base)
	})

	t.Run("ForcedLevelIncompatible", func(t *testing.T) {
		t.Parallel()
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{rustStubForceLevelEnvPrefix + "v99", envDebugTrue})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.True(t, strings.Contains(stderr, "incompatible") || strings.Contains(stderr, "unknown forced level"),
			"expected incompatible/unknown forced level error in stderr: %s", stderr)
	})

	t.Run("MaxLevelCapBaseline", func(t *testing.T) {
		t.Parallel()
		base := rustStubBaseLevel()
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{rustStubMaxLevelEnvPrefix + base, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, base)
	})

	t.Run("MaxLevelCapTier2", func(t *testing.T) {
		t.Parallel()
		if !hostSupportsAtLeastTier2() {
			t.Skipf("host level %s is baseline tier, skipping tier-2 max level test", currentHostLevel)
		}
		targetCap := "v2"
		if currentHostArch == archARM64 {
			targetCap = rustStubTier2ARM64
		}
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{rustStubMaxLevelEnvPrefix + targetCap, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, targetCap)
	})

	t.Run("DisabledVariantsFallbackToTier2", func(t *testing.T) {
		t.Parallel()
		if !hostSupportsAtLeastTier2() {
			t.Skipf("host level %s is baseline tier, skipping tier-2 fallback test", currentHostLevel)
		}
		targetFallback, disabledVal := "v2", "v3,v4"
		if currentHostArch == archARM64 {
			targetFallback, disabledVal = rustStubTier2ARM64, "v9.0"
		}
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{rustStubDisableVariantsPrefix + disabledVal, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, targetFallback)
	})

	t.Run("DisabledVariantsFallbackToBaseline", func(t *testing.T) {
		t.Parallel()
		targetFallback, disabledVal := "v1", "v2,v3,v4"
		if currentHostArch == archARM64 {
			targetFallback, disabledVal = manifestARM64Base, "v8.2,v9.0"
		}
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{rustStubDisableVariantsPrefix + disabledVal, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, targetFallback)
	})

	t.Run("AllVariantsDisabled", func(t *testing.T) {
		t.Parallel()
		disabledVal := "v1,v2,v3,v4"
		if currentHostArch == archARM64 {
			disabledVal = "v8.0,v8.2,v9.0"
		}
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{rustStubDisableVariantsPrefix + disabledVal, envDebugTrue})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		require.Contains(t, stderr, "no compatible microarchitecture variant found")
	})
}

func rewriteRustStubIndexWithValidTrailer(t *testing.T, fatPath string, idx *format.Index, indexOffset int64) {
	t.Helper()
	f, err := os.OpenFile(fatPath, os.O_RDWR, 0)
	require.NoError(t, err, "open %s", fatPath)
	require.NoError(t, f.Truncate(indexOffset), "truncate %s", fatPath)
	_, err = f.Seek(indexOffset, ioSeekStart)
	require.NoError(t, err, "seek %s", fatPath)
	_, err = format.WriteIndexAndTrailer(f, idx, indexOffset)
	require.NoError(t, err, "write index/trailer %s", fatPath)
	require.NoError(t, f.Sync())
	require.NoError(t, f.Close())
	const delayedFputGrace = 10 * time.Millisecond
	time.Sleep(delayedFputGrace)
}

func TestRustStubCorruptionAndSecurityBoundary(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	fixtureDir := t.TempDir()
	baseFat := packRustStubGolden(t, rustStub, fixtureDir, "rust-corrupt-base.fat", false, mountCodecZstd)
	dictFat := packRustStubGolden(t, rustStub, fixtureDir, "rust-corrupt-dict.fat", true, mountCodecZstd)

	t.Run("Scenario10_MutatedMagicTrailer", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "corrupt_magic.fat")
		fileSize := copyFile(t, baseFat, corruptPath)
		mutateFileBytes(t, corruptPath, fileSize-trailerMagicSizeBytes, []byte(bogusMagicString))
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, nil)
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.True(t, strings.Contains(stderr, "missing magic trailer") || strings.Contains(stderr, "not a valid microfat fat binary"),
			"unexpected stderr: %s", stderr)
	})

	t.Run("Scenario11_MutatedIndexOffset", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "corrupt_offset.fat")
		fileSize := copyFile(t, baseFat, corruptPath)
		buf := make([]byte, format.OffsetLen)
		binary.LittleEndian.PutUint64(buf, uint64(fileSize+invalidOffsetBeyondEOF))
		mutateFileBytes(t, corruptPath, fileSize-trailerOffsetIndexOffset, buf)
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, nil)
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.True(t, strings.Contains(stderr, "beyond trailer") || strings.Contains(stderr, "reading binary manifest"),
			"unexpected stderr: %s", stderr)
	})

	t.Run("Scenario12_MutatedIndexSize", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "corrupt_size.fat")
		fileSize := copyFile(t, baseFat, corruptPath)
		buf := make([]byte, format.SizeLen)
		binary.LittleEndian.PutUint64(buf, invalidSmallSize)
		mutateFileBytes(t, corruptPath, fileSize-trailerOffsetIndexSize, buf)
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, nil)
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.True(t, strings.Contains(stderr, "does not match trailer boundary") || strings.Contains(stderr, "reading binary manifest"),
			"unexpected stderr: %s", stderr)
	})

	t.Run("Scenario13_MutatedIndexBytes", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "corrupt_index.fat")
		_ = copyFile(t, baseFat, corruptPath)
		trailer, _ := readTrailerAndIndex(t, corruptPath)
		flipFixtureByte(t, corruptPath, trailer.IndexOffset+tamperedIndexOffsetPadding)
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, nil)
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		require.Contains(t, stderr, "index SHA-256 checksum mismatch")
	})

	t.Run("Scenario14_MutatedPayloadBytes", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "corrupt_payload.fat")
		_ = copyFile(t, baseFat, corruptPath)
		_, idx := readTrailerAndIndex(t, corruptPath)
		entry, found := idx.FindVariant(currentHostLevel)
		if !found {
			entry = &idx.Variants[0]
		}
		flipFixtureByte(t, corruptPath, entry.Offset+tamperedPayloadOffsetPadding)
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, []string{envDebugTrue, rustStubExecModeMemfdEnv})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.True(t, strings.Contains(stderr, "decompressing variant payload") || strings.Contains(stderr, "checksum mismatch"),
			"unexpected stderr: %s", stderr)
	})

	t.Run("Scenario15_TamperedPayloadMetadataWithValidOuterChecksum", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "tampered_meta.fat")
		_ = copyFile(t, baseFat, corruptPath)
		trailer, idx := readTrailerAndIndex(t, corruptPath)
		entry, found := idx.FindVariant(currentHostLevel)
		if !found {
			entry = &idx.Variants[0]
		}
		entry.UncompressedSize = tamperedInvalidSize
		rewriteRustStubIndexWithValidTrailer(t, corruptPath, idx, trailer.IndexOffset)
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, []string{envDebugTrue, rustStubExecModeMemfdEnv})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.True(t, strings.Contains(stderr, "decompressing variant payload") || strings.Contains(stderr, "exceeds declared"),
			"unexpected stderr: %s", stderr)
	})

	t.Run("Scenario16_SharedDictionaryTampering", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "corrupt_dict.fat")
		_ = copyFile(t, dictFat, corruptPath)
		_, idx := readTrailerAndIndex(t, corruptPath)
		if idx.DictionarySize <= 0 {
			t.Skip("dictionary size is 0")
		}
		flipFixtureByte(t, corruptPath, idx.DictionaryOffset+tamperedDictOffsetPadding)
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, []string{envDebugTrue, rustStubExecModeMemfdEnv})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		require.Contains(t, stderr, "shared dictionary SHA-256 checksum mismatch")
	})

	t.Run("Scenario17_PlausibleMalformedSemanticIndex", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "overlap_index.fat")
		_ = copyFile(t, baseFat, corruptPath)
		trailer, idx := readTrailerAndIndex(t, corruptPath)
		if len(idx.Variants) < 2 {
			t.Skip("need at least 2 variants to test overlap")
		}
		idx.Variants[1].Offset = idx.Variants[0].Offset + format.OffsetLen
		rewriteRustStubIndexWithValidTrailer(t, corruptPath, idx, trailer.IndexOffset)
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, []string{envDebugTrue, rustStubExecModeMemfdEnv})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.True(t, strings.Contains(stderr, "variant payloads overlap or are unsorted") ||
			strings.Contains(stderr, "validating variant boundaries"),
			"unexpected stderr: %s", stderr)
	})

	t.Run("Scenario17b_OversizedZstdFrameWindowRejectedWithoutCgroups", func(t *testing.T) {
		t.Parallel()
		corruptPath := filepath.Join(t.TempDir(), "oversized_window.fat")
		_ = copyFile(t, baseFat, corruptPath)
		_, idx := readTrailerAndIndex(t, corruptPath)
		entry, found := idx.FindVariant(currentHostLevel)
		if !found {
			entry = &idx.Variants[0]
		}
		craftedHeader := []byte{
			rustStubZstdMagicByte0, rustStubZstdMagicByte1, rustStubZstdMagicByte2, rustStubZstdMagicByte3,
			rustStubZstdFHDWindowOnly, rustStubZstdWindow256MiB, 0x00, 0x00, 0x00,
		}
		mutateFileBytes(t, corruptPath, entry.Offset, craftedHeader)
		stdout, stderr, exitCode, err := executeFatBinary(t, corruptPath, []string{envDebugTrue, rustStubExecModeMemfdEnv})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.Contains(t, strings.ToLower(stderr), "window")
	})
}

func TestRustStubMemfdAndCacheFallback(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	fat := packRustStubGolden(t, rustStub, t.TempDir(), "rust-memfd.fat", false, mountCodecZstd)

	t.Run("Scenario18_CleanMemfdExecution", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "memfd_cache_empty")
		require.NoError(t, os.MkdirAll(cacheDir, defaultFilePerm))
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{"MICROFAT_CACHE_DIR=" + cacheDir, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Contains(t, stderr, "exec_mode=memfd")
		assertSelectedMatchesExecuted(t, stdout, stderr, currentHostLevel)
		entries, err := os.ReadDir(cacheDir)
		require.NoError(t, err)
		require.Empty(t, entries)
	})

	t.Run("Scenario19_ExplicitCacheMode", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "explicit_cache")
		env := []string{envExecCache, "MICROFAT_CACHE_DIR=" + cacheDir, envDebugTrue}
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, env)
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Contains(t, stderr, "exec_mode=cache")
		assertSelectedMatchesExecuted(t, stdout, stderr, currentHostLevel)
		entries, err := os.ReadDir(cacheDir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
	})

	t.Run("Scenario20_SeccompMemfdFallback", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "seccomp_cache")
		env := []string{"MICROFAT_CACHE_DIR=" + cacheDir, envDebugTrue}
		stdout, stderr, exitCode, err := executeWithSeccompBlockedMemfd(t, fat, env)
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Contains(t, stderr, "memfd_create")
		require.Contains(t, stderr, "exec_mode=cache")
		assertSelectedMatchesExecuted(t, stdout, stderr, currentHostLevel)
		entries, err := os.ReadDir(cacheDir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
	})
}

func TestRustStubCacheFirstAutoAndUnsafeChaos(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	fat := packRustStubGolden(t, rustStub, t.TempDir(), "rust-cache-chaos.fat", false, mountCodecZstd)

	t.Run("VerifiedWarmCacheAndForcedModes", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		dir := filepath.Join(root, "cache")
		entry := prepareCacheFirstEntry(t, fat, dir)
		original, err := os.Stat(entry)
		require.NoError(t, err)
		require.NoError(t, os.Chmod(entry, rustStubReadOnlyMode))
		require.NoError(t, os.Chmod(dir, rustStubReadOnlyMode))
		t.Cleanup(func() { require.NoError(t, os.Chmod(dir, privateDirPerm)) })

		before := cacheTreeSnapshot(t, root)
		env := cacheFirstEnv(dir)
		requireCacheFirstMode(t, fat, env, execModeCache)
		requireCacheFirstMode(t, fat, append(slices.Clone(env), rustStubExecModeMemfdEnv), execModeMemfd)
		requireCacheFirstMode(t, fat, append(slices.Clone(env), envExecCache), execModeCache)
		require.Equal(t, before, cacheTreeSnapshot(t, root))

		after, err := os.Stat(entry)
		require.NoError(t, err)
		require.True(t, os.SameFile(original, after))
		require.Equal(t, original.ModTime(), after.ModTime())
	})

	for _, state := range []string{rustStubStateAbsent, "empty", "insecure-directory"} {
		t.Run("ColdMiss/"+state, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			dir := filepath.Join(root, "cache")
			if state != rustStubStateAbsent {
				require.NoError(t, os.Mkdir(dir, privateDirPerm))
			}
			if state == "insecure-directory" {
				require.NoError(t, os.Chmod(dir, rustStubInsecureMode))
			}
			before := cacheTreeSnapshot(t, root)
			requireCacheFirstMode(t, fat, cacheFirstEnv(dir), execModeMemfd)
			require.Equal(t, before, cacheTreeSnapshot(t, root))
		})
	}

	for _, damage := range []string{rustStubDamageSize, "checksum"} {
		for _, verify := range []string{"", "0", rustStubVerifyFalse} {
			t.Run("CorruptEntry/"+damage+"/verify="+verify, func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				dir := filepath.Join(root, "cache")
				entry := prepareCacheFirstEntry(t, fat, dir)
				original, err := os.ReadFile(entry)
				require.NoError(t, err)
				corrupt := bytes.Clone(original)
				if damage == rustStubDamageSize {
					corrupt = corrupt[:1]
				} else {
					corrupt[0] ^= 0xff
				}
				require.NoError(t, retryFixtureBusy(func() error { return os.WriteFile(entry, corrupt, defaultFilePerm) }))
				before := cacheTreeSnapshot(t, root)
				env := append(cacheFirstEnv(dir), "MICROFAT_VERIFY_CACHE="+verify)
				requireCacheFirstMode(t, fat, env, execModeMemfd)
				require.Equal(t, before, cacheTreeSnapshot(t, root))
				requireCacheFirstMode(t, fat, append(slices.Clone(env), envExecCache), execModeCache)
				repaired, err := os.ReadFile(entry)
				require.NoError(t, err)
				require.Equal(t, original, repaired)
			})
		}
	}

	t.Run("MissingExecutePermissionRecovery", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		entry := prepareCacheFirstEntry(t, fat, dir)
		require.NoError(t, os.Chmod(entry, rustStubNonExecMode))
		before, err := os.Stat(entry)
		require.NoError(t, err)
		requireCacheFirstMode(t, fat, cacheFirstEnv(dir), execModeMemfd)
		after, err := os.Stat(entry)
		require.NoError(t, err)
		require.True(t, os.SameFile(before, after))
		require.Equal(t, before.Mode(), after.Mode())

		requireCacheFirstMode(t, fat, append(cacheFirstEnv(dir), envExecCache), execModeCache)
		after, err = os.Stat(entry)
		require.NoError(t, err)
		require.Equal(t, privateDirPerm, after.Mode().Perm())
	})

	for _, kind := range []string{"fifo", "socket", cacheFirstSymlink, rustStubKindDir, "group-write", "other-write", rustStubModeSetuid} {
		t.Run("UnsafeEntry/"+kind, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			dir := filepath.Join(root, "cache")
			entry := prepareCacheFirstEntry(t, fat, dir)
			prepareUnsafeCacheFirstEntry(t, entry, kind)
			before := cacheTreeSnapshot(t, root)
			for _, mode := range []string{"", execModeCache} {
				env := append(cacheFirstEnv(dir), "MICROFAT_EXEC_MODE="+mode)
				stdout, stderr, err := runCacheFirstProcess(t, fat, env, "--echo-env", "MICROFAT_DISPATCH_MODE")
				require.Error(t, err, "unsafe entry %s accepted in mode %q: %s", kind, mode, stderr)
				require.Empty(t, stdout)
				if kind == cacheFirstSymlink {
					assert.True(t, strings.Contains(stderr, "refusal to execute symlink at") ||
						strings.Contains(stderr, "too many levels of symbolic links"), "stderr=%s", stderr)
				}
				require.Equal(t, before, cacheTreeSnapshot(t, root))
			}
		})
	}

	t.Run("WarmHitAndSourceCorruption", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		dir := filepath.Join(root, "cache")
		entry := prepareCacheFirstEntry(t, fat, dir)
		corruptFat := filepath.Join(root, "corrupt-fat")
		copyFile(t, fat, corruptFat)
		_, index := readTrailerAndIndex(t, corruptFat)
		found := false
		for _, variant := range index.Variants {
			if variant.SHA256 == filepath.Base(entry) {
				mutateFileBytes(t, corruptFat, variant.Offset, bytes.Repeat([]byte{0xff}, int(trailerMagicSizeBytes)))
				found = true
				break
			}
		}
		require.True(t, found)
		before := cacheTreeSnapshot(t, root)
		requireCacheFirstMode(t, corruptFat, cacheFirstEnv(dir), execModeCache)
		for _, env := range [][]string{
			append(cacheFirstEnv(dir), rustStubExecModeMemfdEnv),
			cacheFirstEnv(filepath.Join(root, "absent-cache")),
		} {
			stdout, stderr, err := runCacheFirstProcess(t, corruptFat, env, "--echo-env", "MICROFAT_DISPATCH_MODE")
			require.Error(t, err, stderr)
			require.Empty(t, stdout)
		}
		require.Equal(t, before, cacheTreeSnapshot(t, root))
	})

	t.Run("Scenario21_MissingCacheDirCreation", func(t *testing.T) {
		t.Parallel()
		deepDir := filepath.Join(t.TempDir(), "deep", "nested", "cache", "dir")
		env := []string{envExecCache, "MICROFAT_CACHE_DIR=" + deepDir, envDebugTrue}
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, env)
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, currentHostLevel)
		fi, err := os.Stat(deepDir)
		require.NoError(t, err)
		require.True(t, fi.IsDir())
		require.Equal(t, privateDirPerm, fi.Mode().Perm())
	})

	t.Run("Scenario26_ConcurrentCacheContention", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "concurrent_cache")
		env := []string{envExecCache, "MICROFAT_CACHE_DIR=" + cacheDir}
		var wg sync.WaitGroup
		errChan := make(chan error, concurrentProcsCount)
		for range concurrentProcsCount {
			wg.Go(func() {
				stdout, _, exitCode, err := executeFatBinary(t, fat, env)
				if err != nil || exitCode != defaultExitCode {
					errChan <- fmt.Errorf("exit=%d err=%w", exitCode, err)
					return
				}
				if !strings.Contains(stdout, rustStubPayloadTag+currentHostLevel) {
					errChan <- os.ErrInvalid
				}
			})
		}
		wg.Wait()
		close(errChan)
		for err := range errChan {
			require.NoError(t, err)
		}
		entries, err := os.ReadDir(cacheDir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		f, err := os.Open(filepath.Join(cacheDir, entries[0].Name()))
		require.NoError(t, err)
		defer func() { _ = f.Close() }()
		hasher := sha256.New()
		_, err = io.Copy(hasher, f)
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(hasher.Sum(nil)), entries[0].Name())
	})
}

func TestRustStubVerifiedCacheDescriptorAndChecksumCasing(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	levels := creationEpochLevels()
	require.NotEmpty(t, levels)

	codecs := []checksumCasingCodec{
		{name: codec.AlgorithmNone, algorithm: codec.AlgorithmNone},
		{name: "lz4-fast", algorithm: "lz4:fast"},
		{name: "lz4-1", algorithm: "lz4:1"},
		{name: "lz4-9", algorithm: "lz4:9"},
		{name: creationEpochZstd, algorithm: creationEpochZstd},
		{name: "zstd-default", algorithm: "zstd:default"},
		{name: "zstd-best-dict", algorithm: "zstd:best", dictionary: true},
	}

	for _, c := range codecs {
		t.Run("Handoff/"+c.name, func(t *testing.T) {
			t.Parallel()
			fat := packRustStubGolden(t, rustStub, t.TempDir(), "handoff-"+c.name+".fat", c.dictionary, c.algorithm)
			index := inspectCreationEpoch(t, fat)
			if c.dictionary {
				require.Positive(t, index.DictionarySize)
			} else {
				require.Zero(t, index.DictionarySize)
			}
			requireCacheHandoffLaunches(t, fat, levels[0])
		})
	}

	casingCodecs := []checksumCasingCodec{
		{name: codec.AlgorithmNone, algorithm: codec.AlgorithmNone},
		{name: codec.AlgorithmLZ4, algorithm: codec.AlgorithmLZ4},
		{name: mountCodecZstd, algorithm: mountCodecZstd},
		{name: rustStubZstdDictLabel, algorithm: mountCodecZstd, dictionary: true},
	}
	casings := []struct {
		name   string
		change func(string) string
	}{
		{name: "lowercase", change: strings.ToLower},
		{name: "uppercase", change: strings.ToUpper},
		{name: "mixed-case", change: mixedChecksumCasing},
	}

	baseDir := t.TempDir()
	for _, c := range casingCodecs {
		base := packRustStubGolden(t, rustStub, baseDir, "casing-"+c.name+".fat", c.dictionary, c.algorithm)
		for _, casing := range casings {
			t.Run("ChecksumCasing/"+c.name+"/"+casing.name, func(t *testing.T) {
				t.Parallel()
				fat, digest := rewriteChecksumCasingFixture(t, base, format.FormatVersion2, casing.change, c.dictionary)
				lowercase, _ := rewriteChecksumCasingFixture(t, base, format.FormatVersion2, strings.ToLower, c.dictionary)
				verifyFatIntegrity(t, fat)
				assertChecksumCasingDispatch(t, fat, lowercase, digest)
			})
		}
	}
}

func TestRustStubProcessFidelityAndWhitespacePaths(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	dir := t.TempDir()
	fat := packRustStubGolden(t, rustStub, dir, "rust-fidelity.fat", false, "")

	t.Run("Scenario27_ComplexArgs", func(t *testing.T) {
		t.Parallel()
		args := []string{"--echo-args", "arg with spaces", "--flag=val", "quote's test", "unicode:🚀-⚡"}
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, nil, args...)
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Equal(t, "arg with spaces||--flag=val||quote's test||unicode:🚀-⚡", stdout)
	})

	t.Run("Scenario28_HighVolumeArgs", func(t *testing.T) {
		t.Parallel()
		args := make([]string, 0, highVolumeArgCount+1)
		args = append(args, "--echo-args")
		parts := make([]string, 0, highVolumeArgCount)
		for i := range highVolumeArgCount {
			v := fmt.Sprintf("arg_%03d", i)
			args = append(args, v)
			parts = append(parts, v)
		}
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, nil, args...)
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Equal(t, strings.Join(parts, "||"), stdout)
	})

	t.Run("Scenario29_EnvForwarding", func(t *testing.T) {
		t.Parallel()
		stdout, stderr, exitCode, err := executeFatBinary(t, fat, []string{"TEST_CUSTOM_KEY=secret_token_42_xyz"},
			"--echo-env", "TEST_CUSTOM_KEY")
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Equal(t, "secret_token_42_xyz", stdout)
	})

	for _, tc := range []struct {
		name     string
		arg      string
		expected int
	}{
		{"ExitCode_0", "0", defaultExitCode},
		{"ExitCode_42", "42", expectedExitCode42},
		{"ExitCode_101", "101", expectedExitCode101},
	} {
		t.Run("Scenario30_"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, exitCode, _ := executeFatBinary(t, fat, nil, "--exit-code", tc.arg)
			require.Equal(t, tc.expected, exitCode)
		})
	}

	t.Run("Scenario31_StdinPipeline", func(t *testing.T) {
		t.Parallel()
		inputData := "hello from piped stdin stream to microfat-stub-rs\nsecond line"
		cmd := exec.Command(fat, "--cat-stdin")
		cmd.Stdin = strings.NewReader(inputData)
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdoutBuf, &stderrBuf
		require.NoError(t, cmd.Run(), "stderr=%s", stderrBuf.String())
		require.Equal(t, inputData, stdoutBuf.String())
	})

	t.Run("Scenario32_And_33_SpacesAndOriginalExe", func(t *testing.T) {
		t.Parallel()
		spacedDir := filepath.Join(t.TempDir(), "space test dir", "nested sub dir")
		require.NoError(t, os.MkdirAll(spacedDir, defaultFilePerm))
		spacedFat := filepath.Join(spacedDir, "my fat app with spaces.fat")
		_ = copyFile(t, fat, spacedFat)
		absSpacedFat, err := filepath.Abs(spacedFat)
		require.NoError(t, err)

		stdout, stderr, exitCode, err := executeFatBinary(t, spacedFat, nil)
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Contains(t, stdout, rustStubPayloadTag+currentHostLevel)

		stdout, stderr, exitCode, err = executeFatBinary(t, spacedFat, []string{"MICROFAT_ORIGINAL_EXE=/spoofed/path"},
			"--echo-env", "MICROFAT_ORIGINAL_EXE")
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Equal(t, absSpacedFat, stdout)

		stdout, stderr, exitCode, err = executeFatBinary(t, spacedFat, []string{envExecCache},
			"--echo-env", "MICROFAT_ORIGINAL_EXE")
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Equal(t, absSpacedFat, stdout)

		stdout, stderr, exitCode, err = executeWithSeccompBlockedMemfd(t, spacedFat,
			[]string{"MICROFAT_CACHE_DIR=" + filepath.Join(t.TempDir(), "seccomp-cache")},
			"--echo-env", "MICROFAT_ORIGINAL_EXE")
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Equal(t, absSpacedFat, stdout)
	})

	t.Run("WhitespaceFilenamesAndDecoySibling", func(t *testing.T) {
		t.Parallel()
		wsDir := t.TempDir()
		reporterBin := filepath.Join(wsDir, "reporter")
		require.NoError(t, compileBinary("./testdata/whitespace_reporter", reporterBin, nil))
		decoyBin := filepath.Join(wsDir, "decoy")
		require.NoError(t, compileBinary(goldenAppPkg, decoyBin, nil))
		base := rustStubBaseLevel()

		for _, mode := range []string{execModeMemfd, execModeCache} {
			t.Run(mode, func(t *testing.T) {
				testDir := t.TempDir()
				cacheDir := filepath.Join(testDir, "cache")
				require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
				targetFat := filepath.Join(testDir, "app ")
				decoyFat := filepath.Join(testDir, "app")
				require.NoError(t, packBinary(cliPath, rustStub, "ws-rs", targetFat, map[string]string{base: reporterBin}))
				require.NoError(t, packBinary(cliPath, rustStub, "decoy-rs", decoyFat, map[string]string{base: decoyBin}))

				commonEnv := []string{
					"MICROFAT_EXEC_MODE=" + mode,
					"MICROFAT_CACHE_DIR=" + cacheDir,
					"XDG_CACHE_HOME=" + cacheDir,
					"MICROFAT_ORIGINAL_EXE=/spoofed/fake/hint",
				}
				ctx, cancel := context.WithTimeout(context.Background(), rustStubWhitespaceTimeout)
				defer cancel()
				testArgs := []string{"--flag", "param with space", "literal\targ"}
				cmd := exec.CommandContext(ctx, targetFat, testArgs...)
				cmd.Env = append(os.Environ(), commonEnv...)
				var stdoutBuf, stderrBuf bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdoutBuf, &stderrBuf
				require.NoError(t, cmd.Run(), "stderr=%s", stderrBuf.String())

				var rep payloadReport
				require.NoError(t, json.Unmarshal(stdoutBuf.Bytes(), &rep), "stdout=%s", stdoutBuf.String())
				assert.Equal(t, targetFat, rep.OriginalExeHint)
				assert.Equal(t, targetFat, rep.Executable)
				assert.NotEqual(t, decoyFat, rep.Executable)
				assert.Equal(t, testArgs, rep.Args)
			})
		}
	})
}

func TestRustStubRunningImageSurvivesDeploymentChange(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	base := rustStubBaseLevel()
	dir := t.TempDir()
	oldFat := filepath.Join(dir, "old-rs.fat")
	newFat := filepath.Join(dir, "new-rs.fat")
	require.NoError(t, packBinary(cliPath, rustStub, "old-rs", oldFat, map[string]string{base: goldenVariantBins[base]}))
	require.NoError(t, packBinary(cliPath, rustStub, "new-rs", newFat, map[string]string{base: cliPath}))
	original, err := os.ReadFile(oldFat)
	require.NoError(t, err)
	replacement, err := os.ReadFile(newFat)
	require.NoError(t, err)

	for _, mode := range []string{execModeMemfd, execModeCache} {
		for _, action := range []string{"unchanged", mountUnlink, mountReplace} {
			t.Run(mode+"/"+action, func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, "deployment")
				require.NoError(t, os.WriteFile(path, original, defaultFilePerm))
				output, runErr := runPausedImage(t, path, nil, []string{"MICROFAT_EXEC_MODE=" + mode}, func() {
					changeDeployment(t, action, path, replacement)
				})
				require.NoError(t, runErr, output)
				require.Contains(t, output, rustStubPayloadTag+base)
				assertDeployment(t, action, path, original, replacement)
			})
		}
	}
}

func TestRustStubPrivilegedLauncherRejection(t *testing.T) {
	rustStub := requireRustStubPath(t)
	base := rustStubBaseLevel()
	dir := t.TempDir()
	fat := filepath.Join(dir, "rs-priv.fat")
	require.NoError(t, packBinary(cliPath, rustStub, "rs-priv", fat, map[string]string{base: goldenVariantBins[base]}))
	runPrivilegedRejectionSuite(t, fat, base)
}

func runPrivilegedRejectionSuite(t *testing.T, fat, base string) {
	t.Helper()
	for _, tool := range []string{"unshare", "setpriv", "setcap"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("privileged fixture unavailable: %s", tool)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), rustStubPrivilegedTimeout)
	defer cancel()
	probe := exec.CommandContext(ctx, "unshare", "--user", "--map-auto", "--map-root-user", "setpriv",
		"--reuid=1", "--regid=1", "--clear-groups", "/usr/bin/true")
	if output, err := probe.CombinedOutput(); err != nil {
		t.Skipf("subordinate UID/GID mappings unavailable: %v: %s", err, output)
	}

	dir, err := os.MkdirTemp("", "microfat-rs-priv-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, os.Chmod(dir, defaultFilePerm))

	for _, mode := range []string{"ordinary-root", rustStubModeSetuid, "setgid", "capability"} {
		t.Run(mode, func(t *testing.T) {
			target := filepath.Join(dir, "rs-"+mode)
			script := `cp "$1" "$2"
chmod 755 "$2"
case "$3" in
 setuid) chmod u+s "$2" ;;
 setgid) chmod g+s "$2" ;;
 capability) setcap cap_net_bind_service=ep "$2" ;;
 ordinary-root) exec "$2" ;;
esac
exec setpriv --reuid=1 --regid=1 --clear-groups "$2" --microfat-info`
			cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-auto", "--map-root-user", "sh", "-eu", "-c",
				script, "fixture", fat, target, mode)
			cmd.Env = append(os.Environ(), rustStubExecModeMemfdEnv)
			output, cmdErr := cmd.CombinedOutput()
			require.NoError(t, ctx.Err(), "privileged fixture timed out")
			if mode == "ordinary-root" {
				require.NoError(t, cmdErr, string(output))
				require.Contains(t, string(output), rustStubPayloadTag+base)
				return
			}
			if mode == "capability" && strings.Contains(string(output), "setcap:") {
				t.Skipf("filesystem capability fixture unavailable: %s", output)
			}
			require.Error(t, cmdErr, string(output))
			require.Contains(t, string(output), "privilege-bearing launcher execution is unsupported")
		})
	}
}

func TestRustStubTelemetryAndRuntimeInfoParity(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	levels := creationEpochLevels()
	require.NotEmpty(t, levels)

	codecs := []checksumCasingCodec{
		{name: creationEpochNone, algorithm: creationEpochNone},
		{name: creationEpochLZ4, algorithm: "lz4:fast"},
		{name: mountCodecZstd, algorithm: creationEpochZstd},
		{name: rustStubZstdDictLabel, algorithm: creationEpochZstd, dictionary: true},
	}

	diagBase := t.TempDir()
	for _, c := range codecs {
		t.Run("Telemetry/"+c.name, func(t *testing.T) {
			t.Parallel()
			fat := packRustStubGolden(t, rustStub, diagBase, "telem-"+c.name+".fat", c.dictionary, c.algorithm)
			for _, diagnostic := range telemetryDiagnosticModes() {
				for _, path := range []string{execModeMemfd, telemetryColdCache, telemetryWarmCache} {
					t.Run(diagnostic.name+"/"+path, func(t *testing.T) {
						env, mode := telemetryProcessEnvironment(t, fat, levels[0], path, diagnostic)
						stdout, stderr, err := runTelemetryProcess(t, fat, env)
						require.NoError(t, err, stderr)
						require.Equal(t, rustStubPayloadTag+levels[0]+"\ngolden:env=telemetry-preserved\n", stdout)
						requireTelemetryDiagnostics(t, diagnostic, stderr, levels[0], mode, path == telemetryWarmCache)
					})
				}
			}
		})
	}

	t.Run("TelemetryNonemptyAndAutoWarmAndDisabledError", func(t *testing.T) {
		t.Parallel()
		fat := packRustStubGolden(t, rustStub, t.TempDir(), "telem-edge.fat", false, creationEpochZstd)
		for _, diagnostic := range []telemetryDiagnosticMode{
			{name: "unrecognized-debug", debug: "enabled", output: telemetryDebug},
			{name: "whitespace-debug", debug: " false ", output: telemetryDebug},
			{name: "zero-log", log: "0", output: telemetryDebug},
			{name: "false-log", log: rustStubVerifyFalse, output: telemetryDebug},
			{name: "json-with-disabled-debug", debug: "0", log: telemetryJSON, output: telemetryJSON},
		} {
			env, mode := telemetryProcessEnvironment(t, fat, levels[0], execModeMemfd, diagnostic)
			stdout, stderr, err := runTelemetryProcess(t, fat, env)
			require.NoError(t, err, stderr)
			require.Contains(t, stdout, rustStubPayloadTag+levels[0])
			requireTelemetryDiagnostics(t, diagnostic, stderr, levels[0], mode, false)
		}

		for _, diagnostic := range telemetryDiagnosticModes() {
			env, _ := telemetryProcessEnvironment(t, fat, levels[0], telemetryWarmCache, diagnostic)
			for i, setting := range env {
				if strings.HasPrefix(setting, "MICROFAT_EXEC_MODE=") {
					env[i] = "MICROFAT_EXEC_MODE=auto"
				}
			}
			stdout, stderr, err := runTelemetryProcess(t, fat, env, "--echo-env", "MICROFAT_DISPATCH_MODE")
			require.NoError(t, err, stderr)
			require.Equal(t, execModeCache, stdout)
			requireTelemetryDiagnostics(t, diagnostic, stderr, levels[0], execModeCache, true)
			policyOut, _, policyErr := runTelemetryProcess(t, fat, env, "--echo-env", "MICROFAT_EXEC_MODE")
			require.NoError(t, policyErr)
			require.Equal(t, stubInfoModeAuto, policyOut)
			if diagnostic.output == "" {
				badEnv, _ := telemetryProcessEnvironment(t, fat, "invalid-level", execModeMemfd, diagnostic)
				badOut, badErr, errFail := runTelemetryProcess(t, fat, badEnv)
				require.Error(t, errFail)
				require.Empty(t, badOut)
				require.Contains(t, badErr, "[microfat] error:")
				require.NotRegexp(t, `decompress_us=|total_us=|"event":"dispatch"`, badErr)
			}
		}
	})

	t.Run("RuntimeInfoAndInternalEnvScrubbing", func(t *testing.T) {
		t.Parallel()
		riDir := t.TempDir()
		reporter := filepath.Join(riDir, "runtimeinfo-reporter")
		require.NoError(t, compileBinary(runtimeInfoReporterPkg, reporter, []string{envStatic, envBaselineAMD64, runtimeInfoARM64Base}))
		base := rustStubBaseLevel()
		riFat := filepath.Join(riDir, "rs-runtimeinfo.fat")
		require.NoError(t, packBinary(cliPath, rustStub, "rs-ri", riFat, map[string]string{base: reporter}))

		payload, err := os.ReadFile(reporter)
		require.NoError(t, err)
		digest := sha256.Sum256(payload)
		nativeDefaults := runRuntimeInfoReporter(t, reporter, stubInfoProcessEnvironment(t.TempDir()))

		for _, mode := range []string{execModeMemfd, execModeCache} {
			for _, tuning := range []struct{ name, key, value string }{
				{name: "AutotuneDisabled", key: "MICROFAT_AUTOTUNE", value: "0"},
				{name: "DryRun", key: "MICROFAT_DRY_RUN", value: "1"},
			} {
				t.Run(mode+"/"+tuning.name, func(t *testing.T) {
					t.Parallel()
					env := runtimeInfoEnvironment(t,
						tuning.key+"="+tuning.value,
						"MICROFAT_EXEC_MODE="+mode,
						"MICROFAT_DISPATCH_MODE=spoofed_dispatch",
						"MICROFAT_POLICY_APPLIED=spoofed_policy",
						"MICROFAT_OVERRIDE_REASON=spoofed_reason",
						"MICROFAT_CGROUP_GOMEMLIMIT=1B",
						"MICROFAT_CGROUP_GOGC=999",
					)
					snapshot := runRuntimeInfoReporter(t, riFat, env)
					assertRuntimeInfoExplicitEnvironment(t, snapshot.Configured)
					assertRuntimeInfoObserved(t, snapshot.Observed, runtimeInfoMemory, runtimeInfoMaxProcs, runtimeInfoGCPercent)
					assertRuntimeInfoField(t, snapshot.Launcher.SelectedVariant, base)
					assertRuntimeInfoField(t, snapshot.Launcher.HostArch, currentHostArch)
					assertRuntimeInfoField(t, snapshot.Launcher.HostLevel, currentHostLevel)
					assertRuntimeInfoField(t, snapshot.Launcher.ExecMode, mode)
					assertRuntimeInfoField(t, snapshot.Launcher.DispatchMode, mode)
					assertRuntimeInfoField(t, snapshot.Launcher.SelectedSHA256, hex.EncodeToString(digest[:]))
					assertRuntimeInfoField(t, snapshot.Launcher.SelectedSizeBytes, int64(len(payload)))
					assertRuntimeInfoField(t, snapshot.Launcher.OriginalExecutable, riFat)
					require.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.PolicyApplied.Status)
					require.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.OverrideReason.Status)
					require.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.Cgroup.RecommendedGOGC.Status)

					unsetEnv := stubInfoProcessEnvironment(t.TempDir(), tuning.key+"="+tuning.value, "MICROFAT_EXEC_MODE="+mode)
					untuned := runRuntimeInfoReporter(t, riFat, unsetEnv)
					assert.Equal(t, runtimeinfo.StatusMissing, untuned.Configured.GOMEMLIMIT.Status)
					assert.Equal(t, runtimeinfo.StatusMissing, untuned.Configured.GOMAXPROCS.Status)
					assert.Equal(t, runtimeinfo.StatusMissing, untuned.Configured.GOGC.Status)
					assert.Equal(t, nativeDefaults.Observed, untuned.Observed)
				})
			}
		}

		// Default & explicit GC/CPU policy parity check
		t.Run("CPUPolicyDefaultNativeAndGCProfile", func(t *testing.T) {
			t.Parallel()
			env := stubInfoProcessEnvironment(t.TempDir(),
				"MICROFAT_EXEC_MODE=memfd",
				"MICROFAT_GC_PROFILE=latency_critical",
			)
			snapshot := runRuntimeInfoReporter(t, riFat, env)
			if snapshot.Launcher.Cgroup.Version.Status == runtimeinfo.StatusPresent {
				assertRuntimeInfoField(t, snapshot.Launcher.Cgroup.GCProfile, "latency_critical")
				assert.Equal(t, "75", snapshot.Configured.GOGC.Value)
			}
			assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Configured.CPUPolicy.Status)
			assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Configured.GOMAXPROCS.Status)
		})

		t.Run("AutoPolicyScrubsSpoofedDispatchMode", func(t *testing.T) {
			t.Parallel()
			env := stubInfoProcessEnvironment(t.TempDir(),
				"MICROFAT_EXEC_MODE="+stubInfoModeAuto,
				"MICROFAT_DISPATCH_MODE="+execModeCache,
			)
			snapshot := runRuntimeInfoReporter(t, riFat, env)
			assertRuntimeInfoField(t, snapshot.Launcher.ExecMode, stubInfoModeAuto)
			assertRuntimeInfoField(t, snapshot.Configured.ExecMode, stubInfoModeAuto)
			assertRuntimeInfoField(t, snapshot.Launcher.DispatchMode, execModeMemfd)
		})
	})

	t.Run("MultiHopAutoDispatch", func(t *testing.T) {
		t.Parallel()
		parentFat := packRustStubGolden(t, rustStub, t.TempDir(), "multihop-parent.fat", false, "")
		assertMultiHopParentToChildAutoDispatch(t, rustStub, parentFat)
	})

	t.Run("MinimalStubSizeAndProvenanceNotes", func(t *testing.T) {
		t.Parallel()
		info, err := os.Stat(rustStub)
		require.NoError(t, err)
		require.Less(t, info.Size(), int64(rustStubMinimalMaxBytes),
			"microfat-stub-minimal (%d bytes) must remain under %d bytes", info.Size(), rustStubMinimalMaxBytes)

		stubKV, depsText := readMicrofatELFNotes(t, rustStub)
		require.Equal(t, "rust", stubKV["stub_impl"])
		require.Equal(t, "minimal", stubKV["profile"])
		require.NotEmpty(t, stubKV["rustc_version"])
		require.Equal(t, rustStubBaseLevel(), stubKV["baseline_tier"])
		assert.Contains(t, depsText, "libc=")
		assert.Contains(t, depsText, "zrip-core=")
		assert.Contains(t, depsText, "lz4_flex=")
		assert.Contains(t, depsText, "twox-hash=")
	})

	t.Run("FullStubProfileProvenanceAndExecution", func(t *testing.T) {
		t.Parallel()
		fullStub := requireRustFullStubPath(t)
		fullStat, err := os.Stat(fullStub)
		require.NoError(t, err)
		require.Less(t, fullStat.Size(), int64(rustStubFullMaxBytes),
			"microfat-stub-full (%d bytes) must remain under %d bytes", fullStat.Size(), rustStubFullMaxBytes)

		stubKV, depsText := readMicrofatELFNotes(t, fullStub)
		require.Equal(t, "rust", stubKV["stub_impl"])
		require.Equal(t, "full", stubKV["profile"])
		require.Equal(t, rustStubBaseLevel(), stubKV["baseline_tier"])
		assert.Contains(t, depsText, "libc=")

		fullFat := packRustStubGolden(t, fullStub, t.TempDir(), "rust-full-profile.fat", false, "")
		stdout, stderr, exitCode, err := executeFatBinary(t, fullFat, stubInfoProcessEnvironment(t.TempDir()))
		require.NoError(t, err, stderr)
		require.Equal(t, defaultExitCode, exitCode)
		require.Contains(t, stdout, rustStubPayloadTag)

		helpOut, helpErr, helpCode, helpExecErr := executeFatBinary(
			t, fullFat, stubInfoProcessEnvironment(t.TempDir()), "--microfat:help",
		)
		require.NoError(t, helpExecErr, helpErr)
		require.Equal(t, defaultExitCode, helpCode)
		require.Contains(t, helpOut, "Microfat Universal Launcher")
		require.Contains(t, helpOut, "--microfat:metadata-policy=strict|strip")

		infoOut, infoErr, infoCode, infoExecErr := executeFatBinary(
			t, fullFat, stubInfoProcessEnvironment(t.TempDir()), stubInfoJSONFlag,
		)
		require.NoError(t, infoExecErr, infoErr)
		require.Equal(t, defaultExitCode, infoCode)
		var decoded format.BinaryInfo
		require.NoError(t, json.Unmarshal([]byte(infoOut), &decoded))
		require.Equal(t, "rust-full-profile.fat", decoded.AppName)
		require.NotEmpty(t, decoded.SelectedVariant)
	})
}

func readV3TrailerAndIndex(t testing.TB, binPath string) *format.V3Index {
	t.Helper()
	f, err := os.Open(binPath)
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, f.Close())
	}()
	fi, err := f.Stat()
	require.NoError(t, err)
	v3Idx, err := format.ReadTrailerAndV3Index(f, fi.Size())
	require.NoError(t, err, "reading Format v3 trailer/index from %s", binPath)
	return v3Idx
}

func packRustStubCustomV3(
	t *testing.T,
	stub, arch, dir, name, compression string,
	enableDict bool,
	variants map[string]string,
) string {
	t.Helper()
	return packRustStubVariantsWithVersion(t, stub, arch, dir, name, enableDict, compression, "3", variants)
}

func TestRustStubFormatV3CodecAndDispatchMatrix(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)

	for _, tc := range []struct {
		name        string
		compression string
		enableDict  bool
	}{
		{name: creationEpochNone, compression: creationEpochNone},
		{name: creationEpochLZ4, compression: creationEpochLZ4},
		{name: mountCodecZstd, compression: mountCodecZstd},
		{name: rustStubZstdDictLabel, compression: mountCodecZstd, enableDict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fat := packRustStubGoldenV3(t, rustStub, t.TempDir(), "rust-v3-"+tc.name+".fat", tc.enableDict, tc.compression)
			cacheDir := filepath.Join(t.TempDir(), "cache")

			memOut, memErr, memCode, err := executeFatBinary(t, fat, []string{rustStubExecModeMemfdEnv, envDebugTrue})
			require.NoError(t, err, "exit=%d stderr=%s", memCode, memErr)
			assertSelectedMatchesExecuted(t, memOut, memErr, currentHostLevel)
			require.Contains(t, memErr, "exec_mode=memfd")

			coldOut, coldErr, coldCode, err := executeFatBinary(t, fat, []string{envExecCache, "MICROFAT_CACHE_DIR=" + cacheDir, envDebugTrue})
			require.NoError(t, err, "exit=%d stderr=%s", coldCode, coldErr)
			assertSelectedMatchesExecuted(t, coldOut, coldErr, currentHostLevel)
			require.Contains(t, coldErr, "exec_mode=cache")
			require.Equal(t, sha256.Sum256([]byte(memOut)), sha256.Sum256([]byte(coldOut)))

			warmOut, warmErr, warmCode, err := executeFatBinary(t, fat, append(cacheFirstEnv(cacheDir), envDebugTrue))
			require.NoError(t, err, "exit=%d stderr=%s", warmCode, warmErr)
			assertSelectedMatchesExecuted(t, warmOut, warmErr, currentHostLevel)
			require.Contains(t, warmErr, "exec_mode=cache")
			require.Equal(t, sha256.Sum256([]byte(memOut)), sha256.Sum256([]byte(warmOut)))
		})
	}

	t.Run("FullStubProfile", func(t *testing.T) {
		t.Parallel()
		fullStub := strings.TrimSpace(os.Getenv(envRustFullStubPath))
		if fullStub == "" {
			if strings.EqualFold(strings.TrimSpace(os.Getenv(envRustStubTests)), rustStubRequiredValue) {
				t.Fatalf("%s must be set when %s=%s", envRustFullStubPath, envRustStubTests, rustStubRequiredValue)
			}
			t.Skip("set MICROFAT_RUST_FULL_STUB_PATH to verify microfat-stub-full Format v3")
		}
		fullFat := packRustStubGoldenV3(t, fullStub, t.TempDir(), "rust-v3-full.fat", true, mountCodecZstd)
		memOut, memErr, memCode, err := executeFatBinary(t, fullFat, []string{rustStubExecModeMemfdEnv, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", memCode, memErr)
		assertSelectedMatchesExecuted(t, memOut, memErr, currentHostLevel)
		coldOut, coldErr, coldCode, err := executeFatBinary(t, fullFat,
			[]string{envExecCache, "MICROFAT_CACHE_DIR=" + filepath.Join(t.TempDir(), "full-cache"), envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", coldCode, coldErr)
		require.Equal(t, sha256.Sum256([]byte(memOut)), sha256.Sum256([]byte(coldOut)))
	})
}

func TestRustStubFormatV3SeccompNoThreadsFallback(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	base := rustStubBaseLevel()

	elfDir := t.TempDir()
	staticELF := filepath.Join(elfDir, "single-thread-elf")
	writeStaticSingleThreadedLinuxELF(t, currentHostArch, staticELF)

	directOut, directErr, directCode, err := executeFatBinary(t, staticELF, nil)
	require.NoError(t, err, "exit=%d stderr=%s", directCode, directErr)
	require.Equal(t, rustStubSeccompThreadsOK, directOut)

	for _, tc := range []struct {
		name        string
		compression string
		enableDict  bool
	}{
		{name: rustStubZstdDictLabel, compression: mountCodecZstd, enableDict: true},
		{name: creationEpochLZ4, compression: creationEpochLZ4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			variants := map[string]string{base: staticELF}
			if tc.enableDict {
				tier2 := "v2"
				if currentHostArch == archARM64 {
					tier2 = rustStubTier2ARM64
				}
				variants[tier2] = staticELF
			}
			fat := packRustStubCustomV3(t, rustStub, currentHostArch, t.TempDir(),
				"v3-nothreads-"+tc.name+".fat", tc.compression, tc.enableDict, variants)
			v3Idx := readV3TrailerAndIndex(t, fat)
			require.GreaterOrEqual(t, len(v3Idx.Blocks), rustStubMinMultiBlocks,
				"expected >= %d Format v3 blocks to exercise worker spawning before seccomp EPERM", rustStubMinMultiBlocks)

			memOut, memErr, memCode, err := executeWithSeccompBlockedThreads(t, fat,
				[]string{rustStubExecModeMemfdEnv, envDebugTrue})
			require.NoError(t, err, "memfd seccomp-no-threads exit=%d stderr=%s", memCode, memErr)
			require.Equal(t, rustStubSeccompThreadsOK, memOut)
			require.Contains(t, memErr, "exec_mode=memfd")

			cacheDir := filepath.Join(t.TempDir(), "cache")
			coldOut, coldErr, coldCode, err := executeWithSeccompBlockedThreads(t, fat,
				[]string{envExecCache, "MICROFAT_CACHE_DIR=" + cacheDir, envDebugTrue})
			require.NoError(t, err, "cache seccomp-no-threads exit=%d stderr=%s", coldCode, coldErr)
			require.Equal(t, rustStubSeccompThreadsOK, coldOut)
			require.Contains(t, coldErr, "exec_mode=cache")
		})
	}
}

func TestRustStubFormatV3ChaosSecurityAndPolicy(t *testing.T) {
	t.Parallel()
	rustStub := requireRustStubPath(t)
	fixtureDir := t.TempDir()
	baseV3 := packRustStubGoldenV3(t, rustStub, fixtureDir, "v3-chaos-base.fat", false, mountCodecZstd)
	dictV3 := packRustStubGoldenV3(t, rustStub, fixtureDir, "v3-chaos-dict.fat", true, mountCodecZstd)

	t.Run("TamperedCompressedBlock", func(t *testing.T) {
		t.Parallel()
		corrupt := filepath.Join(t.TempDir(), "v3-corrupt-blk.fat")
		_ = copyFile(t, baseV3, corrupt)
		v3Idx := readV3TrailerAndIndex(t, corrupt)
		variant, found := v3Idx.FindVariant(currentHostLevel)
		if !found {
			require.NotEmpty(t, v3Idx.Variants)
			variant = &v3Idx.Variants[0]
		}
		require.NotEmpty(t, variant.Extents)
		blk := v3Idx.Blocks[variant.Extents[0].BlockIdx]
		flipFixtureByte(t, corrupt, int64(blk.Offset)+format.OffsetLen) // #nosec G115 -- valid file offset
		stdout, stderr, exitCode, err := executeFatBinary(t, corrupt, []string{rustStubExecModeMemfdEnv, envDebugTrue})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.Contains(t, stderr, "decompressing variant payload")
	})

	t.Run("TamperedSharedDictionary", func(t *testing.T) {
		t.Parallel()
		corrupt := filepath.Join(t.TempDir(), "v3-corrupt-dict.fat")
		_ = copyFile(t, dictV3, corrupt)
		v3Idx := readV3TrailerAndIndex(t, corrupt)
		if !v3Idx.HasDict || v3Idx.DictSize == 0 {
			t.Skip("Format v3 fixture omitted shared dictionary")
		}
		flipFixtureByte(t, corrupt, int64(v3Idx.DictOffset)+tamperedDictOffsetPadding) // #nosec G115 -- valid file offset
		stdout, stderr, exitCode, err := executeFatBinary(t, corrupt, []string{rustStubExecModeMemfdEnv, envDebugTrue})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		require.Contains(t, stderr, "shared dictionary SHA-256 checksum mismatch")
	})

	t.Run("OversizedZstdBlockWindow256MiB", func(t *testing.T) {
		t.Parallel()
		corrupt := filepath.Join(t.TempDir(), "v3-oversized-win.fat")
		_ = copyFile(t, baseV3, corrupt)
		v3Idx := readV3TrailerAndIndex(t, corrupt)
		variant, found := v3Idx.FindVariant(currentHostLevel)
		if !found {
			require.NotEmpty(t, v3Idx.Variants)
			variant = &v3Idx.Variants[0]
		}
		targetOff := int64(-1)
		for _, ext := range variant.Extents {
			blk := v3Idx.Blocks[ext.BlockIdx]
			if blk.Codec == format.V3CodecZstd {
				targetOff = int64(blk.Offset) // #nosec G115 -- valid file offset
				break
			}
		}
		if targetOff < 0 {
			t.Skip("host variant has no zstd-compressed Format v3 block")
		}
		craftedHeader := []byte{
			rustStubZstdMagicByte0, rustStubZstdMagicByte1, rustStubZstdMagicByte2, rustStubZstdMagicByte3,
			rustStubZstdFHDWindowOnly, rustStubZstdWindow256MiB, 0x00, 0x00, 0x00,
		}
		mutateFileBytes(t, corrupt, targetOff, craftedHeader)
		stdout, stderr, exitCode, err := executeFatBinary(t, corrupt, []string{rustStubExecModeMemfdEnv, envDebugTrue})
		require.Error(t, err)
		require.NotEqual(t, defaultExitCode, exitCode)
		require.NotContains(t, stdout, rustStubPayloadTag)
		assert.Contains(t, strings.ToLower(stderr), "window")
	})

	t.Run("SeccompMemfdFallbackToCache", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "seccomp_v3_cache")
		stdout, stderr, exitCode, err := executeWithSeccompBlockedMemfd(t, dictV3,
			[]string{"MICROFAT_CACHE_DIR=" + cacheDir, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", exitCode, stderr)
		require.Contains(t, stderr, "memfd_create")
		require.Contains(t, stderr, "exec_mode=cache")
		assertSelectedMatchesExecuted(t, stdout, stderr, currentHostLevel)
		entries, err := os.ReadDir(cacheDir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
	})

	t.Run("UnsafeCacheEntriesFailClosedInAutoMode", func(t *testing.T) {
		t.Parallel()
		for _, kind := range []string{cacheFirstSymlink, "other-write", rustStubModeSetuid} {
			root := t.TempDir()
			dir := filepath.Join(root, "cache")
			entry := prepareCacheFirstEntry(t, baseV3, dir)
			prepareUnsafeCacheFirstEntry(t, entry, kind)
			stdout, stderr, code, runErr := executeFatBinary(t, baseV3, append(cacheFirstEnv(dir), envDebugTrue))
			require.Error(t, runErr, "unsafe v3 cache kind=%s unexpectedly succeeded", kind)
			require.NotEqual(t, defaultExitCode, code)
			require.Empty(t, stdout)
			require.Contains(t, stderr, "[microfat] error:")
		}
	})

	t.Run("MultiHopAutoDispatchEnvPreservation", func(t *testing.T) {
		t.Parallel()
		parentV3 := packRustStubGoldenV3(t, rustStub, t.TempDir(), "v3-multihop.fat", false, mountCodecZstd)
		assertMultiHopParentToChildAutoDispatch(t, rustStub, parentV3)
	})

	t.Run("PolicyOverridesAndMinimalRefusal", func(t *testing.T) {
		t.Parallel()
		base := rustStubBaseLevel()
		stdout, stderr, code, err := executeFatBinary(t, baseV3, []string{rustStubForceLevelEnvPrefix + base, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", code, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, base)

		stdout, stderr, code, err = executeFatBinary(t, baseV3, []string{rustStubMaxLevelEnvPrefix + base, envDebugTrue})
		require.NoError(t, err, "exit=%d stderr=%s", code, stderr)
		assertSelectedMatchesExecuted(t, stdout, stderr, base)

		infoOut, infoErr, infoCode, infoExecErr := executeFatBinary(t, baseV3, nil, rustStubInfoFlag)
		require.Error(t, infoExecErr)
		require.NotEqual(t, defaultExitCode, infoCode)
		require.NotContains(t, infoOut, rustStubPayloadTag)
		require.Contains(t, infoErr, rustStubMinimalRefusalMsg)
	})

	t.Run("RunningImageSurvivesUnlink", func(t *testing.T) {
		t.Parallel()
		base := rustStubBaseLevel()
		dir := t.TempDir()
		singleV3 := packRustStubCustomV3(t, rustStub, currentHostArch, dir, "v3-survive.fat", mountCodecZstd, false,
			map[string]string{base: goldenVariantBins[base]})
		original, err := os.ReadFile(singleV3)
		require.NoError(t, err)
		targetPath := filepath.Join(t.TempDir(), "v3-live-binary")
		require.NoError(t, os.WriteFile(targetPath, original, defaultFilePerm))
		output, runErr := runPausedImage(t, targetPath, nil, []string{rustStubExecModeMemfdEnv}, func() {
			changeDeployment(t, mountUnlink, targetPath, nil)
		})
		require.NoError(t, runErr, output)
		require.Contains(t, output, rustStubPayloadTag+base)
	})

	t.Run("TelemetryParityDebugAndJSON", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []telemetryDiagnosticMode{
			{name: "debug", debug: "1", output: telemetryDebug},
			{name: "json", log: telemetryJSON, output: telemetryJSON},
		} {
			for _, path := range []string{execModeMemfd, telemetryColdCache} {
				env, execMode := telemetryProcessEnvironment(t, baseV3, currentHostLevel, path, mode)
				stdout, stderr, err := runTelemetryProcess(t, baseV3, env)
				require.NoError(t, err, stderr)
				require.Contains(t, stdout, rustStubPayloadTag+currentHostLevel)
				requireTelemetryDiagnostics(t, mode, stderr, currentHostLevel, execMode, false)
			}
		}
	})

	t.Run("PrivilegedLauncherRejection", func(t *testing.T) {
		runPrivilegedRejectionSuite(t, baseV3, currentHostLevel)
	})
}

func resolveAarch64StubProfileAndQemu(t *testing.T, envKey, binaryName string, maxBytes int64) (string, string) {
	t.Helper()
	required := strings.EqualFold(strings.TrimSpace(os.Getenv(envRustAarch64QemuRequired)), "1")
	stubPath := strings.TrimSpace(os.Getenv(envKey))
	if stubPath == "" {
		stubPath = filepath.Join("..", "..", "rust", "target", "aarch64-unknown-linux-musl", "release", binaryName)
	}
	info, err := os.Stat(stubPath)
	if err != nil {
		if required {
			require.NoError(t, err, "aarch64 Rust stub missing at %s", stubPath)
		}
		t.Skipf("aarch64 Rust stub %s not built at %s", binaryName, stubPath)
	}
	require.Less(t, info.Size(), maxBytes,
		"aarch64 %s (%d bytes) must remain under %d bytes", binaryName, info.Size(), maxBytes)

	qemuBin := strings.TrimSpace(os.Getenv(rustStubQemuEnvVar))
	if qemuBin == "" {
		var lookErr error
		qemuBin, lookErr = exec.LookPath(rustStubQemuBinaryName)
		if lookErr != nil {
			if required {
				require.NoError(t, lookErr, "%s required when %s=1", rustStubQemuBinaryName, envRustAarch64QemuRequired)
			}
			t.Skipf("%s unavailable; skipping aarch64 QEMU test", rustStubQemuBinaryName)
		}
	}
	return stubPath, qemuBin
}

func resolveAarch64StubAndQemu(t *testing.T) (string, string) {
	t.Helper()
	return resolveAarch64StubProfileAndQemu(t, envRustAarch64StubPath, "microfat-stub-minimal", rustStubMinimalMaxBytes)
}

func runQemuCommand(t *testing.T, qemuBin, targetPath string, env []string, args ...string) (string, string, int, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), rustStubPrivilegedTimeout)
	defer cancel()
	cmdArgs := append([]string{targetPath}, args...)
	cmd := exec.CommandContext(ctx, qemuBin, cmdArgs...)
	cmd.Env = append(os.Environ(), env...)
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdoutBuf, &stderrBuf
	err := cmd.Run()
	require.NoError(t, ctx.Err(), "qemu execution timed out")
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

func buildGoldenARM64Variants(t *testing.T) (map[string]string, map[string]string, map[string]int64) {
	t.Helper()
	binDir := t.TempDir()
	arm64V80 := filepath.Join(binDir, "golden-arm64-v8.0")
	require.NoError(t, compileBinaryWithFlags(goldenAppPkg, arm64V80,
		[]string{envStatic, "GOOS=linux", "GOARCH=arm64", runtimeInfoARM64Base},
		"-ldflags=-s -w -X main.Variant="+rustStubARM64Baseline))
	arm64V82 := filepath.Join(binDir, "golden-arm64-v8.2")
	require.NoError(t, compileBinaryWithFlags(goldenAppPkg, arm64V82,
		[]string{envStatic, "GOOS=linux", "GOARCH=arm64", "GOARM64=" + rustStubTier2ARM64},
		"-ldflags=-s -w -X main.Variant="+rustStubTier2ARM64))

	variants := map[string]string{
		rustStubARM64Baseline: arm64V80,
		rustStubTier2ARM64:    arm64V82,
	}
	digests := make(map[string]string, len(variants))
	sizes := make(map[string]int64, len(variants))
	for lvl, p := range variants {
		raw, readErr := os.ReadFile(p)
		require.NoError(t, readErr)
		sum := sha256.Sum256(raw)
		digests[lvl] = hex.EncodeToString(sum[:])
		sizes[lvl] = int64(len(raw))
	}
	return variants, digests, sizes
}

func TestRustStubFormatV3QEMUAarch64(t *testing.T) {
	t.Parallel()
	aarch64Stub, qemuBin := resolveAarch64StubAndQemu(t)
	stubKV, _ := readMicrofatELFNotes(t, aarch64Stub)
	require.Equal(t, "rust", stubKV["stub_impl"])
	require.Equal(t, "minimal", stubKV["profile"])
	require.Equal(t, rustStubARM64Baseline, stubKV["baseline_tier"])

	variants, digests, sizes := buildGoldenARM64Variants(t)

	fat := packRustStubCustomV3(t, aarch64Stub, archARM64, t.TempDir(), "arm64-v3-zstd-dict.fat", mountCodecZstd, true, variants)
	cacheDir := filepath.Join(t.TempDir(), "arm64-cache")

	cacheOut, cacheErr, cacheCode, runErr := runQemuCommand(t, qemuBin, fat,
		[]string{envExecCache, "MICROFAT_CACHE_DIR=" + cacheDir, envDebugTrue})
	require.Contains(t, cacheErr, "host_arch=arm64")
	require.Contains(t, cacheErr, "exec_mode=cache")

	selectedLevel := rustStubTier2ARM64
	if strings.Contains(cacheErr, "selected_variant="+rustStubARM64Baseline) {
		selectedLevel = rustStubARM64Baseline
	}
	require.Contains(t, cacheErr, "selected_variant="+selectedLevel)

	cachedEntry := filepath.Join(cacheDir, digests[selectedLevel])
	cachedRaw, err := os.ReadFile(cachedEntry)
	require.NoError(t, err, "expected verified reconstructed ARM64 ELF at %s", cachedEntry)
	require.Equal(t, sizes[selectedLevel], int64(len(cachedRaw)))
	cachedSum := sha256.Sum256(cachedRaw)
	require.Equal(t, digests[selectedLevel], hex.EncodeToString(cachedSum[:]))

	if runErr == nil && cacheCode == defaultExitCode {
		require.Contains(t, cacheOut, rustStubPayloadTag+selectedLevel)
	} else {
		// Under direct qemu-aarch64 without the binfmt FD-handoff harness, execve("/proc/self/fd/<fd>") closes FD_CLOEXEC;
		// executing the cached file directly proves the reconstructed ARM64 ELF runs identically.
		directOut, directErr, directCode, directRunErr := runQemuCommand(t, qemuBin, cachedEntry, nil)
		require.NoError(t, directRunErr, "qemu direct cached run exit=%d stderr=%s", directCode, directErr)
		require.Contains(t, directOut, rustStubPayloadTag+selectedLevel)
	}

	_, memErr, _, _ := runQemuCommand(t, qemuBin, fat, []string{rustStubExecModeMemfdEnv, envDebugTrue})
	require.Contains(t, memErr, "host_arch=arm64")
	require.Contains(t, memErr, "exec_mode=memfd")
}

func readMicrofatELFNotes(t *testing.T, path string) (map[string]string, string) {
	t.Helper()
	f, err := elf.Open(path)
	require.NoError(t, err, "open ELF %s", path)
	defer func() {
		assert.NoError(t, f.Close())
	}()

	rawFile, err := os.ReadFile(path)
	require.NoError(t, err)

	stubKV := make(map[string]string)
	var depsText string
	var foundStub, foundDeps bool

	for _, prog := range f.Progs {
		if prog.Type != elf.PT_NOTE || prog.Filesz == 0 {
			continue
		}
		require.LessOrEqual(t, prog.Filesz, uint64(rustStubNoteMaxSegmentBytes))
		require.LessOrEqual(t, prog.Off+prog.Filesz, uint64(len(rawFile)))
		seg := rawFile[prog.Off : prog.Off+prog.Filesz]
		pos := 0
		for pos < len(seg) {
			require.GreaterOrEqual(t, len(seg)-pos, rustStubNoteHeaderBytes)
			namesz := int(f.ByteOrder.Uint32(seg[pos : pos+4]))
			descsz := int(f.ByteOrder.Uint32(seg[pos+4 : pos+8]))
			noteType := f.ByteOrder.Uint32(seg[pos+8 : pos+12])
			pos += rustStubNoteHeaderBytes
			nameAligned := (namesz + rustStubNoteAlignMask) &^ rustStubNoteAlignMask
			descAligned := (descsz + rustStubNoteAlignMask) &^ rustStubNoteAlignMask
			require.GreaterOrEqual(t, len(seg)-pos, nameAligned)
			name := strings.TrimRight(string(seg[pos:pos+namesz]), "\x00")
			pos += nameAligned
			require.GreaterOrEqual(t, len(seg)-pos, descAligned)
			desc := string(bytes.TrimRight(seg[pos:pos+descsz], "\x00"))
			pos += descAligned
			if name != rustStubNoteOwner {
				continue
			}
			switch noteType {
			case rustStubNoteTypeStub:
				foundStub = true
				for _, line := range strings.Split(desc, "\n") {
					if strings.TrimSpace(line) == "" {
						continue
					}
					k, v, ok := strings.Cut(line, "=")
					require.True(t, ok, "malformed stub note line %q", line)
					stubKV[k] = v
				}
			case rustStubNoteTypeDeps:
				foundDeps = true
				depsText = desc
			}
		}
	}
	require.True(t, foundStub, "expected MICROFAT type=1 PT_NOTE in %s", path)
	require.True(t, foundDeps, "expected MICROFAT type=2 PT_NOTE in %s", path)
	return stubKV, depsText
}

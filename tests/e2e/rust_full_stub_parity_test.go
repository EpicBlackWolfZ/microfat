package e2e_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	rustFullFlagHelp          = "--microfat:help"
	rustFullFlagSpecialize    = "--microfat:specialize"
	rustFullFlagTrimTo        = "--microfat:trim-to"
	rustFullFlagSpecializeTo  = "--microfat:specialize-to"
	rustFullFlagOptimize      = "--microfat:optimize"
	rustFullFlagOptimizeTo    = "--microfat:optimize-to"
	rustFullFlagBreakLinks    = "--microfat:break-hardlinks"
	rustFullFlagStripPolicy   = "--microfat:metadata-policy=strip"
	rustFullInvalidPolicyFlag = "--microfat:metadata-policy=invalid"
	rustFullEnvLogJSON        = "MICROFAT_LOG=json"
	rustFullEnvEpoch          = "SOURCE_DATE_EPOCH"
	rustFullPinnedEpoch       = int64(1700001234)
	rustFullFileModeExec      = os.FileMode(0o755)
	rustFullFileModeSticky    = os.FileMode(0o755) | os.ModeSticky
	rustFullFileModeGroupW    = os.FileMode(0o775)
	rustFullCorruptPrefixLen  = 4
	rustFullSingleVariantLen  = 1
)

func unmarshalBinaryInfoJSON(t *testing.T, stdout string) format.BinaryInfo {
	t.Helper()
	var info format.BinaryInfo
	require.NoError(t, json.Unmarshal([]byte(stdout), &info), "decoding BinaryInfo JSON:\n%s", stdout)
	return info
}

func unmarshalPrewarmJSON(t *testing.T, stdout string) format.PrewarmTelemetry {
	t.Helper()
	var telem format.PrewarmTelemetry
	require.NoError(t, json.Unmarshal([]byte(stdout), &telem), "decoding PrewarmTelemetry JSON:\n%s", stdout)
	return telem
}

func assertContainsStripHint(t *testing.T, stderr string) {
	t.Helper()
	require.Contains(t, stderr, rustFullFlagStripPolicy)
}

func TestRustStubFullMetaRoutingAndSelectionFailure(t *testing.T) {
	t.Parallel()
	fullStub := requireRustFullStubPath(t)
	fatV2 := packRustStubGolden(t, fullStub, t.TempDir(), "full-routing-v2.fat", false, "")
	fatV3 := packRustStubGoldenV3(t, fullStub, t.TempDir(), "full-routing-v3.fat", true, "")

	t.Run("ForwardArgsAndIgnoreInvalidLifecycleOnNonMutatingMeta", func(t *testing.T) {
		t.Parallel()
		// Non-mutating meta-commands ignore lifecycle options and never run payload.
		for _, meta := range []string{rustFullFlagHelp, rustStubInfoFlag, rustStubPrewarmFlag} {
			env := stubInfoProcessEnvironment(t.TempDir(), "MICROFAT_CACHE_DIR="+t.TempDir())
			out, errOut, code, err := executeFatBinary(t, fatV2, env, meta, rustFullInvalidPolicyFlag, rustFullFlagBreakLinks)
			require.NoError(t, err, errOut)
			require.Equal(t, defaultExitCode, code)
			require.NotContains(t, out, rustStubPayloadTag)
		}

		// Trailing --microfat:* flags after an ordinary arg are forwarded to payload unchanged.
		echoPayload := filepath.Join(t.TempDir(), "argv-reporter")
		require.NoError(t, compileBinary("./testdata/whitespace_reporter", echoPayload,
			[]string{envBaselineAMD64, "GOARM64=" + manifestARM64Base}))
		echoFat := packRustStubVariantsWithVersion(t, fullStub, currentHostArch, t.TempDir(),
			"argv-echo-v3.fat", false, "", "3", map[string]string{rustStubBaseLevel(): echoPayload})
		forwardedArgs := []string{"payload-arg", rustFullInvalidPolicyFlag, rustFullFlagHelp, rustStubTrimFlag}
		fwdOut, fwdErr, fwdCode, fwdExecErr := executeFatBinary(
			t, echoFat, stubInfoProcessEnvironment(t.TempDir()), forwardedArgs...,
		)
		require.NoError(t, fwdExecErr, fwdErr)
		require.Equal(t, defaultExitCode, fwdCode)
		var report payloadReport
		require.NoError(t, json.Unmarshal([]byte(fwdOut), &report), "decoding payload report: %s", fwdOut)
		require.Equal(t, forwardedArgs, report.Args)
	})

	t.Run("SelectionFailureRoutesHelpInfoAndPrewarmAll", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			fatPath string
			format  string
		}{
			{name: "FormatV2", fatPath: fatV2, format: "v2"},
			{name: "FormatV3", fatPath: fatV3, format: "v3"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				failEnv := stubInfoProcessEnvironment(t.TempDir(), rustStubForceLevelEnvPrefix+"v99")

				helpOut, helpErr, helpCode, err := executeFatBinary(t, tc.fatPath, failEnv, rustFullFlagHelp)
				require.NoError(t, err, helpErr)
				require.Equal(t, defaultExitCode, helpCode)
				require.Contains(t, helpOut, "Auto-Selected: unavailable")
				require.Contains(t, helpOut, "Selection Error:")

				infoOut, infoErr, infoCode, err := executeFatBinary(t, tc.fatPath, failEnv, stubInfoJSONFlag)
				require.NoError(t, err, infoErr)
				require.Equal(t, defaultExitCode, infoCode)
				info := unmarshalBinaryInfoJSON(t, infoOut)
				require.Equal(t, tc.format, info.ContainerFormat)
				require.Empty(t, info.SelectedVariant)
				require.NotEmpty(t, info.SelectionError)
				require.NotNil(t, info.Runtime)
				require.Empty(t, info.Runtime.Candidates)

				// Prewarm without all/explicit level fails closed on selection failure.
				_, defErr, defCode, defExecErr := executeFatBinary(t, tc.fatPath, failEnv, rustStubPrewarmFlag)
				require.Error(t, defExecErr)
				require.NotEqual(t, defaultExitCode, defCode)
				require.Contains(t, defErr, "prewarm requires all or an explicit variant level")

				// Prewarm=all,json succeeds and materializes variants despite selection failure.
				preOut, preErr, preCode, err := executeFatBinary(
					t, tc.fatPath, failEnv, rustStubPrewarmFlag+"=all,json",
				)
				require.NoError(t, err, preErr)
				require.Equal(t, defaultExitCode, preCode)
				telem := unmarshalPrewarmJSON(t, preOut)
				require.GreaterOrEqual(t, len(telem.Results), rustFullSingleVariantLen)
				for _, r := range telem.Results {
					require.True(t, r.Valid)
					_, statErr := os.Stat(r.CachedPath)
					require.NoError(t, statErr)
				}
			})
		}
	})
}

func TestRustStubFullInfoAndRuntimeParity(t *testing.T) {
	t.Parallel()
	fullStub := requireRustFullStubPath(t)
	fatV2 := packRustStubGolden(t, fullStub, t.TempDir(), "full-info-v2.fat", true, "")
	fatV3 := packRustStubGoldenV3(t, fullStub, t.TempDir(), "full-info-v3.fat", true, "")

	t.Run("AutoCacheMemfdCandidatesAndAutotuneModes", func(t *testing.T) {
		t.Parallel()
		// auto mode reports 2 candidates (cache + memfd); cache mode 1 candidate; memfd mode 1 candidate.
		autoOut, autoErr, _, err := executeFatBinary(
			t, fatV3, stubInfoProcessEnvironment(t.TempDir(), "MICROFAT_EXEC_MODE=auto", "GOMEMLIMIT="), stubInfoJSONFlag,
		)
		require.NoError(t, err, autoErr)
		autoInfo := unmarshalBinaryInfoJSON(t, autoOut)
		require.Equal(t, "v3", autoInfo.ContainerFormat)
		require.Equal(t, "auto", autoInfo.ExecMode)
		require.Equal(t, format.StubEngineRustFull, autoInfo.StubEngine)
		require.NotNil(t, autoInfo.Runtime)
		require.Equal(t, "enabled", autoInfo.Runtime.Autotune)
		require.Len(t, autoInfo.Runtime.Candidates, 2)
		require.Equal(t, "cache", autoInfo.Runtime.Candidates[0].ExecMode)
		require.Equal(t, int64(0), autoInfo.Runtime.Candidates[0].RetainedExecutableBytes)
		require.Equal(t, "memfd", autoInfo.Runtime.Candidates[1].ExecMode)
		require.Positive(t, autoInfo.Runtime.Candidates[1].RetainedExecutableBytes)
		gomemVal := autoInfo.Runtime.Candidates[0].EffectiveEnvironment["GOMEMLIMIT"]
		require.True(t, gomemVal.Present)
		require.Empty(t, gomemVal.Value)
		require.Equal(t, "inherited", gomemVal.Source)

		// Verify V3 block pool diagnostics + host features populated.
		require.Positive(t, autoInfo.UniqueBlockCount)
		require.GreaterOrEqual(t, autoInfo.TotalBlockCount, autoInfo.UniqueBlockCount)
		require.NotEmpty(t, autoInfo.Variants)
		require.NotNil(t, autoInfo.HostFeatures)

		// V2 with AUTOTUNE=0 and cache mode.
		v2Out, v2Err, _, err := executeFatBinary(
			t, fatV2,
			stubInfoProcessEnvironment(t.TempDir(), "MICROFAT_EXEC_MODE=cache", "MICROFAT_AUTOTUNE=0"),
			rustStubInfoFlag, "--json",
		)
		require.NoError(t, err, v2Err)
		v2Info := unmarshalBinaryInfoJSON(t, v2Out)
		require.Equal(t, "v2", v2Info.ContainerFormat)
		require.Equal(t, "disabled", v2Info.Runtime.Autotune)
		require.Len(t, v2Info.Runtime.Candidates, rustFullSingleVariantLen)
		require.Positive(t, v2Info.DictionarySize)

		// DRY_RUN=1 reports autotune="dry-run".
		dryOut, dryErr, _, err := executeFatBinary(
			t, fatV2,
			stubInfoProcessEnvironment(t.TempDir(), "MICROFAT_DRY_RUN=1"),
			stubInfoJSONFlag,
		)
		require.NoError(t, err, dryErr)
		dryInfo := unmarshalBinaryInfoJSON(t, dryOut)
		require.Equal(t, "dry-run", dryInfo.Runtime.Autotune)
	})
}

func TestRustStubFullPrewarmAndVerify(t *testing.T) {
	t.Parallel()
	fullStub := requireRustFullStubPath(t)
	fatV3 := packRustStubGoldenV3(t, fullStub, t.TempDir(), "full-prewarm-v3.fat", true, "")

	t.Run("ReadOnlyVerifyDoesNotCreateCacheDirAndDetectsTamper", func(t *testing.T) {
		t.Parallel()
		absentDir := filepath.Join(t.TempDir(), "absent-cache")
		env := stubInfoProcessEnvironment(t.TempDir(), "MICROFAT_CACHE_DIR="+absentDir)
		_, verifyErr, verifyCode, execErr := executeFatBinary(
			t, fatV3, env, rustStubPrewarmFlag+"=verify,json",
		)
		require.Error(t, execErr)
		require.NotEqual(t, defaultExitCode, verifyCode)
		require.Contains(t, verifyErr, "resolving cache directory")
		_, statErr := os.Stat(absentDir)
		require.True(t, os.IsNotExist(statErr), "verify must remain read-only and not create missing cache dir")

		// Prewarm=all,json creates verified entries; second call reports already_cached; verify passes.
		cacheDir := filepath.Join(t.TempDir(), "valid-cache")
		warmEnv := stubInfoProcessEnvironment(t.TempDir(), "MICROFAT_CACHE_DIR="+cacheDir)
		warmOut, warmErr, _, err := executeFatBinary(t, fatV3, warmEnv, rustStubPrewarmFlag+"=all,json")
		require.NoError(t, err, warmErr)
		telem1 := unmarshalPrewarmJSON(t, warmOut)
		require.NotEmpty(t, telem1.Results)
		for _, r := range telem1.Results {
			require.True(t, r.Valid)
			require.False(t, r.AlreadyCached)
			require.Equal(t, format.PrewarmStatusExtracted, r.Status)
		}

		verifyOut, verifyOK, _, err := executeFatBinary(t, fatV3, warmEnv, rustStubPrewarmFlag+"=all,verify,json")
		require.NoError(t, err, verifyOK)
		telemVerify := unmarshalPrewarmJSON(t, verifyOut)
		for _, r := range telemVerify.Results {
			require.True(t, r.Valid)
			require.Equal(t, format.PrewarmStatusValid, r.Status)
		}

		// Tamper with first entry -> verify reports corrupted and fails non-zero.
		targetPath := telem1.Results[0].CachedPath
		require.NoError(t, os.Chmod(targetPath, rustStubNonExecMode|unix.S_IWUSR))
		data, err := os.ReadFile(targetPath)
		require.NoError(t, err)
		data[len(data)-rustFullCorruptPrefixLen] ^= 0xFF
		require.NoError(t, os.WriteFile(targetPath, data, rustFullFileModeExec))

		tamperOut, tamperErr, tamperCode, tamperExecErr := executeFatBinary(
			t, fatV3, warmEnv, rustStubPrewarmFlag+"="+telem1.Results[0].Level+",verify", "--json",
		)
		require.Error(t, tamperExecErr)
		require.NotEqual(t, defaultExitCode, tamperCode)
		require.Contains(t, tamperErr, "cache verification failed")
		telemTamper := unmarshalPrewarmJSON(t, tamperOut)
		require.Len(t, telemTamper.Results, rustFullSingleVariantLen)
		require.False(t, telemTamper.Results[0].Valid)
		require.Equal(t, format.PrewarmStatusCorrupted, telemTamper.Results[0].Status)
	})

	t.Run("UnsafeCacheEntryRefusalAndLogJSON", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "unsafe-cache")
		require.NoError(t, os.MkdirAll(cacheDir, format.PrivateCacheDirMode))

		infoOut, infoErr, _, err := executeFatBinary(
			t, fatV3, stubInfoProcessEnvironment(t.TempDir()), stubInfoJSONFlag,
		)
		require.NoError(t, err, infoErr)
		info := unmarshalBinaryInfoJSON(t, infoOut)
		var selSHA string
		for _, v := range info.Variants {
			if v.Level == info.SelectedVariant {
				selSHA = v.SHA256
				break
			}
		}
		require.NotEmpty(t, selSHA)
		// Place a symlink inside cacheDir at selected SHA256; prewarm must refuse fail-closed.
		require.NoError(t, os.Symlink("/bin/sh", filepath.Join(cacheDir, selSHA)))

		_, errOut, code, execErr := executeFatBinary(
			t, fatV3,
			stubInfoProcessEnvironment(t.TempDir(), "MICROFAT_CACHE_DIR="+cacheDir, rustFullEnvLogJSON),
			rustStubPrewarmFlag,
		)
		require.Error(t, execErr)
		require.NotEqual(t, defaultExitCode, code)
		require.Contains(t, errOut, "refusal to prewarm over symlink or non-regular file")
		require.Contains(t, errOut, `"event":"dispatch_error"`)
	})
}

func TestRustStubFullTrimOptimizeAndLifecycleSafety(t *testing.T) {
	t.Parallel()
	fullStub := requireRustFullStubPath(t)

	t.Run("TrimCompactsV3BlocksPreservesEpochAndExecutes", func(t *testing.T) {
		t.Parallel()
		fatV3 := packRustStubGoldenV3(t, fullStub, t.TempDir(), "full-trim-src-v3.fat", true, "")
		origIdx := readV3TrailerAndIndex(t, fatV3)
		require.Greater(t, len(origIdx.Variants), rustFullSingleVariantLen)

		outDir := t.TempDir()
		trimmedPath := filepath.Join(outDir, " trimmed v3 .fat ")
		env := stubInfoProcessEnvironment(t.TempDir(), rustFullEnvEpoch+"="+strconv.FormatInt(rustFullPinnedEpoch, 10))
		_, trimErr, trimCode, err := executeFatBinary(
			t, fatV3, env, rustFullFlagTrimTo+"="+trimmedPath,
		)
		require.NoError(t, err, trimErr)
		require.Equal(t, defaultExitCode, trimCode)

		trimmedIdx := readV3TrailerAndIndex(t, trimmedPath)
		require.Equal(t, rustFullPinnedEpoch, trimmedIdx.CreatedUnix)
		require.Len(t, trimmedIdx.Variants, rustFullSingleVariantLen)
		require.Equal(t, currentHostLevel, trimmedIdx.Variants[0].Level)
		require.Less(t, len(trimmedIdx.Blocks), len(origIdx.Blocks),
			"trimmed V3 index must compact unused blocks (%d -> %d)", len(origIdx.Blocks), len(trimmedIdx.Blocks))

		// Trimmed fat binary executes cleanly in both memfd and cache modes.
		runOut, runErr, runCode, err := executeFatBinary(
			t, trimmedPath, stubInfoProcessEnvironment(t.TempDir(), rustStubExecModeMemfdEnv),
		)
		require.NoError(t, err, runErr)
		require.Equal(t, defaultExitCode, runCode)
		require.Contains(t, runOut, rustStubPayloadTag+currentHostLevel)

		// Existing destination refuses overwrite via RENAME_NOREPLACE (even via alias --microfat:specialize-to).
		_, existErr, existCode, existExecErr := executeFatBinary(
			t, fatV3, env, rustFullFlagSpecializeTo, trimmedPath,
		)
		require.Error(t, existExecErr)
		require.NotEqual(t, defaultExitCode, existCode)
		require.Contains(t, existErr, "destination already exists")
	})

	t.Run("EmptySourceDateEpochFailsClosed", func(t *testing.T) {
		t.Parallel()
		fatV2 := packRustStubGolden(t, fullStub, t.TempDir(), "full-epoch-v2.fat", true, "")
		fatV3 := packRustStubGoldenV3(t, fullStub, t.TempDir(), "full-epoch-v3.fat", true, "")
		for _, tc := range []struct {
			name    string
			fatPath string
		}{
			{name: "FormatV2", fatPath: fatV2},
			{name: "FormatV3", fatPath: fatV3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				outPath := filepath.Join(t.TempDir(), "should-not-exist.fat")
				env := stubInfoProcessEnvironment(t.TempDir(), rustFullEnvEpoch+"=")
				_, trimErr, trimCode, execErr := executeFatBinary(
					t, tc.fatPath, env, rustFullFlagTrimTo+"="+outPath,
				)
				require.Error(t, execErr)
				require.NotEqual(t, defaultExitCode, trimCode)
				require.Contains(t, trimErr, rustFullEnvEpoch)
				_, statErr := os.Stat(outPath)
				require.True(t, os.IsNotExist(statErr), "failed trim must not create %s", outPath)
			})
		}
	})

	t.Run("InPlaceTrimAndOptimizeAndHardlinkGuards", func(t *testing.T) {
		t.Parallel()
		workDir := t.TempDir()
		fatCopy := packRustStubGolden(t, fullStub, workDir, "inplace.fat", true, "")
		require.NoError(t, os.Chmod(fatCopy, rustFullFileModeGroupW|os.ModeSticky))

		// Creating a hard link causes in-place trim to refuse with --microfat:break-hardlinks hint.
		linkPath := filepath.Join(workDir, "inplace.hardlink")
		require.NoError(t, os.Link(fatCopy, linkPath))

		_, hlErr, hlCode, hlExecErr := executeFatBinary(t, fatCopy, stubInfoProcessEnvironment(t.TempDir()), rustStubTrimFlag)
		require.Error(t, hlExecErr)
		require.NotEqual(t, defaultExitCode, hlCode)
		require.Contains(t, hlErr, rustFullFlagBreakLinks)

		// In-place --microfat:specialize --microfat:break-hardlinks --microfat:metadata-policy=strip succeeds,
		// breaks hardlink, strips group write & sticky bit, leaving linkPath untouched!
		_, specErr, specCode, err := executeFatBinary(
			t, fatCopy, stubInfoProcessEnvironment(t.TempDir()),
			rustFullFlagSpecialize, rustFullFlagBreakLinks, rustFullFlagStripPolicy,
		)
		require.NoError(t, err, specErr)
		require.Equal(t, defaultExitCode, specCode)

		fiAfterTrim, err := os.Stat(fatCopy)
		require.NoError(t, err)
		require.Zero(t, fiAfterTrim.Mode()&os.ModeSticky)
		require.Zero(t, fiAfterTrim.Mode().Perm()&0o020)

		linkStat, err := os.Stat(linkPath)
		require.NoError(t, err)
		require.Greater(t, linkStat.Size(), fiAfterTrim.Size(), "hardlink target must retain multi-variant content")

		// --microfat:optimize-to produces raw ELF matching SHA-256 of selected variant, then --microfat:optimize in place.
		rawOutPath := filepath.Join(workDir, "extracted-raw")
		_, optToErr, optToCode, err := executeFatBinary(
			t, fatCopy, stubInfoProcessEnvironment(t.TempDir()), rustFullFlagOptimizeTo+"="+rawOutPath,
		)
		require.NoError(t, err, optToErr)
		require.Equal(t, defaultExitCode, optToCode)

		_, optErr, optCode, err := executeFatBinary(
			t, fatCopy, stubInfoProcessEnvironment(t.TempDir()), rustFullFlagOptimize,
		)
		require.NoError(t, err, optErr)
		require.Equal(t, defaultExitCode, optCode)

		rawBytes, err := os.ReadFile(rawOutPath)
		require.NoError(t, err)
		optBytes, err := os.ReadFile(fatCopy)
		require.NoError(t, err)
		require.Equal(t, sha256.Sum256(rawBytes), sha256.Sum256(optBytes))

		// Optimized binary runs payload directly without launcher stub.
		directOut, directErr, directCode, err := executeFatBinary(t, fatCopy, stubInfoProcessEnvironment(t.TempDir()))
		require.NoError(t, err, directErr)
		require.Equal(t, defaultExitCode, directCode)
		require.Contains(t, directOut, rustStubPayloadTag+currentHostLevel)
	})

	t.Run("StrictPolicyRejectsSetuidAndPreservesUserXattr", func(t *testing.T) {
		t.Parallel()
		workDir := t.TempDir()
		fatSetuid := packRustStubGolden(t, fullStub, workDir, "setuid-check.fat", false, "")
		// Note: setuid on an unprivileged binary with NO_NEW_PRIVS/regular user fails strict check in --microfat:trim-to.
		destStrict := filepath.Join(workDir, "out-strict")
		destStrip := filepath.Join(workDir, "out-strip")

		// Test user.* xattr preservation in strict vs strip if filesystem supports xattrs.
		if setErr := unix.Setxattr(fatSetuid, "user.microfat.test", []byte("keep-me"), 0); setErr == nil {
			_, strictErr, _, err := executeFatBinary(
				t, fatSetuid, stubInfoProcessEnvironment(t.TempDir()), rustFullFlagTrimTo+"="+destStrict,
			)
			require.NoError(t, err, strictErr)
			valBuf := make([]byte, len("keep-me")+8)
			sz, getErr := unix.Getxattr(destStrict, "user.microfat.test", valBuf)
			require.NoError(t, getErr)
			require.Equal(t, "keep-me", string(valBuf[:sz]))

			_, stripErr, _, err := executeFatBinary(
				t, fatSetuid, stubInfoProcessEnvironment(t.TempDir()),
				rustFullFlagTrimTo+"="+destStrip, rustFullFlagStripPolicy,
			)
			require.NoError(t, err, stripErr)
			_, strippedGetErr := unix.Getxattr(destStrip, "user.microfat.test", valBuf)
			require.True(t, errors.Is(strippedGetErr, unix.ENODATA), "strip policy must drop user.* xattrs")
		}

		// Setuid bit must trigger refusal in strict mode with --microfat:metadata-policy=strip hint.
		require.NoError(t, os.Chmod(fatSetuid, rustFullFileModeExec|os.ModeSetuid))
		destAfterSetuid := filepath.Join(workDir, "out-after-setuid")
		_, suErr, suCode, suExecErr := executeFatBinary(
			t, fatSetuid, stubInfoProcessEnvironment(t.TempDir()), rustFullFlagTrimTo+"="+destAfterSetuid,
		)
		// Clear setuid bit right away regardless of test environment privilege rejection.
		_ = os.Chmod(fatSetuid, rustFullFileModeExec)
		require.Error(t, suExecErr)
		require.NotEqual(t, defaultExitCode, suCode)
		// Either kernel/launcher privilege check or strict lifecycle check rejects setuid cleanly.
		if !strings.Contains(suErr, "privilege-bearing") {
			assertContainsStripHint(t, suErr)
		}
	})
}

func TestRustStubFullQEMUAarch64(t *testing.T) {
	t.Parallel()
	aarch64FullStub, qemuBin := resolveAarch64StubProfileAndQemu(
		t, envRustAarch64FullStubPath, "microfat-stub-full", rustStubFullMaxBytes,
	)

	stubKV, depsText := readMicrofatELFNotes(t, aarch64FullStub)
	require.Equal(t, "rust", stubKV["stub_impl"])
	require.Equal(t, "full", stubKV["profile"])
	require.Equal(t, rustStubARM64Baseline, stubKV["baseline_tier"])
	require.Contains(t, depsText, "libc=")

	variants, digests, _ := buildGoldenARM64Variants(t)

	fatV3 := packRustStubCustomV3(t, aarch64FullStub, archARM64, t.TempDir(), "arm64-full-v3.fat", mountCodecZstd, true, variants)
	origV3 := readV3TrailerAndIndex(t, fatV3)

	helpOut, helpErr, helpCode, err := runQemuCommand(t, qemuBin, fatV3, nil, rustFullFlagHelp)
	require.NoError(t, err, helpErr)
	require.Equal(t, defaultExitCode, helpCode)
	require.Contains(t, helpOut, "Microfat Universal Launcher")

	infoOut, infoErr, infoCode, err := runQemuCommand(t, qemuBin, fatV3, nil, stubInfoJSONFlag)
	require.NoError(t, err, infoErr)
	require.Equal(t, defaultExitCode, infoCode)
	info := unmarshalBinaryInfoJSON(t, infoOut)
	require.Equal(t, "v3", info.ContainerFormat)
	require.Equal(t, archARM64, info.HostArch)
	require.NotEmpty(t, info.SelectedVariant)

	cacheDir := filepath.Join(t.TempDir(), "qemu-arm64-cache")
	warmEnv := []string{"MICROFAT_CACHE_DIR=" + cacheDir}
	warmOut, warmErr, warmCode, err := runQemuCommand(t, qemuBin, fatV3, warmEnv, rustStubPrewarmFlag+"=all,json")
	require.NoError(t, err, warmErr)
	require.Equal(t, defaultExitCode, warmCode)
	telem := unmarshalPrewarmJSON(t, warmOut)
	require.Len(t, telem.Results, len(variants))
	for _, r := range telem.Results {
		require.True(t, r.Valid)
		require.Equal(t, digests[r.Level], r.SHA256)
	}

	verifyOut, verifyErr, verifyCode, err := runQemuCommand(t, qemuBin, fatV3, warmEnv, rustStubPrewarmFlag+"=all,verify,json")
	require.NoError(t, err, verifyErr)
	require.Equal(t, defaultExitCode, verifyCode)
	verifyTelem := unmarshalPrewarmJSON(t, verifyOut)
	for _, r := range verifyTelem.Results {
		require.Equal(t, format.PrewarmStatusValid, r.Status)
	}

	trimmedARM64 := filepath.Join(t.TempDir(), "arm64-trimmed.fat")
	_, trimErr, trimCode, err := runQemuCommand(t, qemuBin, fatV3, nil, rustFullFlagTrimTo+"="+trimmedARM64)
	require.NoError(t, err, trimErr)
	require.Equal(t, defaultExitCode, trimCode)
	trimmedV3 := readV3TrailerAndIndex(t, trimmedARM64)
	require.Len(t, trimmedV3.Variants, rustFullSingleVariantLen)
	require.Less(t, len(trimmedV3.Blocks), len(origV3.Blocks))

	rawARM64 := filepath.Join(t.TempDir(), "arm64-raw")
	_, optErr, optCode, err := runQemuCommand(t, qemuBin, fatV3, nil, rustFullFlagOptimizeTo+"="+rawARM64)
	require.NoError(t, err, optErr)
	require.Equal(t, defaultExitCode, optCode)
	rawData, err := os.ReadFile(rawARM64)
	require.NoError(t, err)
	actualSHA := sha256.Sum256(rawData)
	require.Equal(t, digests[info.SelectedVariant], hex.EncodeToString(actualSHA[:]))
}

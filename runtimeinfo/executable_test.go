package runtimeinfo

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type syntheticVariant struct {
	level          string
	offset         uint64
	compressedSize uint64
	uncompSize     uint64
	shaHex         string
	compression    string
}

type syntheticContainerOpts struct {
	arch          string
	dictOffset    uint64
	dictSize      uint64
	dictID        uint32
	dictSHA       string
	variants      []syntheticVariant
	trailingBytes []byte
	badMagic      bool
	badIndexMagic bool
	indexVersion  uint16
	corruptHash   bool
	truncateSize  int64
}

func buildSyntheticContainer(t *testing.T, dir, name string, opts syntheticContainerOpts) string {
	t.Helper()
	if opts.indexVersion == 0 {
		opts.indexVersion = exeFormatVersion2
	}
	if opts.arch == "" {
		opts.arch = runtime.GOARCH
	}

	maxEnd := uint64(64)
	if opts.dictSize > 0 && opts.dictOffset+opts.dictSize > maxEnd {
		maxEnd = opts.dictOffset + opts.dictSize
	}
	for _, v := range opts.variants {
		if end := v.offset + v.compressedSize; end > maxEnd {
			maxEnd = end
		}
	}

	idxBuf := make([]byte, exeBinaryHeaderSize)
	if opts.badIndexMagic {
		copy(idxBuf[:exeMagicLen], "BAD!")
	} else {
		copy(idxBuf[:exeMagicLen], exeIndexMagicV2)
	}
	binary.LittleEndian.PutUint16(idxBuf[exeVersionOffset:], opts.indexVersion)
	binary.LittleEndian.PutUint64(idxBuf[exeDictOffsetStart:], opts.dictOffset)
	binary.LittleEndian.PutUint64(idxBuf[exeDictSizeStart:], opts.dictSize)
	binary.LittleEndian.PutUint32(idxBuf[exeDictIDStart:], opts.dictID)

	appendU8Str := func(s string) {
		idxBuf = append(idxBuf, byte(len(s)))
		idxBuf = append(idxBuf, s...)
	}
	appendU8Str(opts.dictSHA)
	appendU8Str(testLinuxOS)
	appendU8Str(opts.arch)

	app := "app"
	idxBuf = binary.LittleEndian.AppendUint16(idxBuf, uint16(len(app)))
	idxBuf = append(idxBuf, app...)
	idxBuf = binary.LittleEndian.AppendUint16(idxBuf, uint16(len(opts.variants)))

	for _, v := range opts.variants {
		appendU8Str(v.level)
		idxBuf = binary.LittleEndian.AppendUint64(idxBuf, v.offset)
		idxBuf = binary.LittleEndian.AppendUint64(idxBuf, v.compressedSize)
		idxBuf = binary.LittleEndian.AppendUint64(idxBuf, v.uncompSize)
		appendU8Str(v.shaHex)
		comp := v.compression
		if comp == "" {
			comp = "zstd"
		}
		appendU8Str(comp)
	}
	idxBuf = append(idxBuf, opts.trailingBytes...)

	indexOffset := maxEnd
	sum := sha256.Sum256(idxBuf)
	if opts.corruptHash {
		sum[0] ^= 0xff
	}

	trailer := make([]byte, exeTrailerSize)
	binary.LittleEndian.PutUint64(trailer[0:exeUint64FieldSize], indexOffset)
	binary.LittleEndian.PutUint64(trailer[exeUint64FieldSize:exeTrailerHashStart], uint64(len(idxBuf)))
	copy(trailer[exeTrailerHashStart:exeTrailerHashEnd], sum[:])
	if opts.badMagic {
		copy(trailer[exeTrailerMagicStart:], "NOTMICRO")
	} else {
		copy(trailer[exeTrailerMagicStart:], exeTrailerMagic)
	}

	out := make([]byte, indexOffset)
	out = append(out, idxBuf...)
	out = append(out, trailer...)
	if opts.truncateSize > 0 && int64(len(out)) > opts.truncateSize {
		out = out[:opts.truncateSize]
	}

	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, out, 0o600))
	return p
}

func testResolverEnv(vals map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := vals[k]
		return v, ok
	}
}

func TestResolveVerifiedExecutableNativeAndNonLinux(t *testing.T) {
	t.Parallel()

	t.Run("RealProcessNative", func(t *testing.T) {
		t.Parallel()
		got, err := ResolveVerifiedExecutable()
		require.NoError(t, err)
		assert.Equal(t, OriginNative, got.Origin)
		assert.NotEmpty(t, got.Path)
		info, statErr := os.Stat(got.Path)
		require.NoError(t, statErr)
		assert.True(t, info.Mode().IsRegular())
	})

	t.Run("NativeIgnoresInheritedMicrofatEnv", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		bin := filepath.Join(dir, "native-app")
		require.NoError(t, os.WriteFile(bin, []byte("elf"), 0o600))
		binInfo, err := os.Stat(bin)
		require.NoError(t, err)

		deps := defaultResolverDeps()
		deps.goos = testLinuxOS
		deps.readlinkSelf = func() (string, error) { return bin, nil }
		deps.osExecutable = func() (string, error) { return bin, nil }
		deps.evalSymlinks = func(p string) (string, error) { return p, nil }
		deps.statPath = func(_ string) (os.FileInfo, error) { return binInfo, nil }
		deps.lookupEnv = testResolverEnv(map[string]string{
			testOrigExeKey:         "/nonexistent/fat",
			testDispatchModeKey:    "memfd",
			testSelectedVariantKey: "v3",
		})

		got, err := resolveVerifiedExecutableWithDeps(deps)
		require.NoError(t, err)
		assert.Equal(t, VerifiedExecutable{Path: bin, Origin: OriginNative}, got)
	})

	t.Run("RealHashSelfExe", func(t *testing.T) {
		t.Parallel()
		size, digest, err := defaultHashSelfExe()
		require.NoError(t, err)
		assert.Positive(t, size)
		assert.Len(t, digest, exeSHA256HexLen)
	})

	t.Run("NativeErrorBranchesAndAliases", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "v1", normalizeVariantLevel("amd64_x86_64"))
		assert.Equal(t, "v1", normalizeVariantLevel(" x86-64 "))

		deps := defaultResolverDeps()
		deps.goos = testLinuxOS
		deps.readlinkSelf = func() (string, error) { return "/usr/bin/app", nil }
		deps.osExecutable = func() (string, error) { return "", errors.New("no exe") }
		_, err := resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)

		deps.osExecutable = func() (string, error) { return "/nonexistent/bin", nil }
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.ErrorIs(t, err, ErrPayloadMismatch)

		deps.goos = "darwin"
		deps.osExecutable = func() (string, error) { return "", errors.New("no darwin exe") }
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)
	})

	t.Run("CacheRootEdgeCases", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		xdg := filepath.Join(dir, "xdg")
		require.NoError(t, os.MkdirAll(filepath.Join(xdg, "microfat"), 0o700))
		deps := defaultResolverDeps()
		deps.lookupEnv = testResolverEnv(map[string]string{
			"MICROFAT_CACHE_DIR": "/",
			"XDG_CACHE_HOME":     xdg,
		})
		assert.False(t, isInsideCacheExeTarget("/usr/bin/other", deps))
		assert.True(t, isInsideCacheExeTarget(filepath.Join(xdg, "microfat", "abcd"+exeDeletedSuffix), deps))
		assert.Equal(t, filepath.Join(xdg, "missing"), evalAncestorSymlinks(filepath.Join(xdg, "missing"), filepath.EvalSymlinks))
	})

	t.Run("NativeSameFileMismatchFailsClosed", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		a := filepath.Join(dir, "a")
		b := filepath.Join(dir, "b")
		require.NoError(t, os.WriteFile(a, []byte("one"), 0o600))
		require.NoError(t, os.WriteFile(b, []byte("two"), 0o600))
		infoA, err := os.Stat(a)
		require.NoError(t, err)
		infoB, err := os.Stat(b)
		require.NoError(t, err)

		deps := defaultResolverDeps()
		deps.goos = testLinuxOS
		deps.readlinkSelf = func() (string, error) { return a, nil }
		deps.osExecutable = func() (string, error) { return b, nil }
		deps.evalSymlinks = func(p string) (string, error) { return p, nil }
		deps.statPath = func(p string) (os.FileInfo, error) {
			if p == "/proc/self/exe" {
				return infoA, nil
			}
			return infoB, nil
		}

		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrPayloadMismatch)
	})

	t.Run("NonLinuxFallback", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		bin := filepath.Join(dir, "darwin-app")
		require.NoError(t, os.WriteFile(bin, []byte("macho"), 0o600))

		deps := defaultResolverDeps()
		deps.goos = "darwin"
		deps.osExecutable = func() (string, error) { return bin, nil }
		deps.lookupEnv = testResolverEnv(map[string]string{
			"MICROFAT_ORIGINAL_EXE": "/spoofed/outer.fat",
		})

		got, err := resolveVerifiedExecutableWithDeps(deps)
		require.NoError(t, err)
		assert.Equal(t, VerifiedExecutable{Path: bin, Origin: OriginNative}, got)
	})

	t.Run("RealHashSelfExe", func(t *testing.T) {
		t.Parallel()
		size, digest, err := defaultHashSelfExe()
		require.NoError(t, err)
		assert.Positive(t, size)
		assert.Len(t, digest, exeSHA256HexLen)
	})

	t.Run("NativeErrorBranchesAndAliases", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "v1", normalizeVariantLevel("amd64_x86_64"))
		assert.Equal(t, "v1", normalizeVariantLevel(" x86-64 "))

		deps := defaultResolverDeps()
		deps.goos = testLinuxOS
		deps.readlinkSelf = func() (string, error) { return "/usr/bin/app", nil }
		deps.osExecutable = func() (string, error) { return "", errors.New("no exe") }
		_, err := resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)

		deps.osExecutable = func() (string, error) { return "/nonexistent/bin", nil }
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.ErrorIs(t, err, ErrPayloadMismatch)

		deps.goos = "darwin"
		deps.osExecutable = func() (string, error) { return "", errors.New("no darwin exe") }
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)
	})

	t.Run("CacheRootEdgeCases", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		xdg := filepath.Join(dir, "xdg")
		require.NoError(t, os.MkdirAll(filepath.Join(xdg, "microfat"), 0o700))
		deps := defaultResolverDeps()
		deps.lookupEnv = testResolverEnv(map[string]string{
			"MICROFAT_CACHE_DIR": "/",
			"XDG_CACHE_HOME":     xdg,
		})
		assert.False(t, isInsideCacheExeTarget("/usr/bin/other", deps))
		assert.True(t, isInsideCacheExeTarget(filepath.Join(xdg, "microfat", "abcd"+exeDeletedSuffix), deps))
		assert.Equal(t, filepath.Join(xdg, "missing"), evalAncestorSymlinks(filepath.Join(xdg, "missing"), filepath.EvalSymlinks))
	})

	t.Run("ReadlinkErrorFallsBackAndNonRegularFails", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		deps := defaultResolverDeps()
		deps.goos = testLinuxOS
		deps.readlinkSelf = func() (string, error) { return "", errors.New("proc unavailable") }
		deps.osExecutable = func() (string, error) { return dir, nil }

		_, err := resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrInvalidContainer)
	})
}

func TestResolveVerifiedExecutableDispatchedOrigins(t *testing.T) {
	t.Parallel()

	payload := []byte("verified-elf-payload-bytes")
	payloadSum := sha256.Sum256(payload)
	payloadHex := hex.EncodeToString(payloadSum[:])
	payloadSize := int64(len(payload))
	payloadSizeStr := strconv.FormatInt(payloadSize, decimalBase)

	t.Run("MemfdAndCacheHappyPaths", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cacheRoot := filepath.Join(dir, "cache")
		require.NoError(t, os.MkdirAll(cacheRoot, 0o700))

		fat := buildSyntheticContainer(t, dir, "app.fat", syntheticContainerOpts{
			variants: []syntheticVariant{{
				level:          "amd64_v3",
				offset:         64,
				compressedSize: 128,
				uncompSize:     uint64(payloadSize),
				shaHex:         strings.ToUpper(payloadHex),
			}},
		})
		linkFat := filepath.Join(dir, "app.link")
		require.NoError(t, os.Symlink(fat, linkFat))

		cases := []struct {
			name       string
			exeTarget  string
			wantOrigin ExecutionOrigin
			extraEnv   map[string]string
		}{
			{
				name:       "slash-memfd",
				exeTarget:  "/memfd:microfat (deleted)",
				wantOrigin: OriginMemfd,
			},
			{
				name:       "bare-memfd-fallback-exec-mode",
				exeTarget:  "memfd:microfat (deleted)",
				wantOrigin: OriginMemfd,
				extraEnv:   map[string]string{testDispatchModeKey: "", testExecModeKey: "memfd"},
			},
			{
				name:       "warm-cache-regular",
				exeTarget:  filepath.Join(cacheRoot, payloadHex),
				wantOrigin: OriginCache,
			},
			{
				name:       "warm-cache-deleted",
				exeTarget:  filepath.Join(cacheRoot, payloadHex+exeDeletedSuffix),
				wantOrigin: OriginCache,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				env := map[string]string{
					testOrigExeKey:         linkFat,
					testDispatchModeKey:    string(tc.wantOrigin),
					testSelectedVariantKey: "v3",
					testSelectedSizeKey:    payloadSizeStr,
					testDigestKey:          payloadHex,
					"MICROFAT_CACHE_DIR":   cacheRoot,
				}
				for k, v := range tc.extraEnv {
					env[k] = v
				}
				deps := defaultResolverDeps()
				deps.goos = testLinuxOS
				deps.readlinkSelf = func() (string, error) { return tc.exeTarget, nil }
				deps.hashSelfExe = func() (int64, string, error) { return payloadSize, payloadHex, nil }
				deps.lookupEnv = testResolverEnv(env)

				got, err := resolveVerifiedExecutableWithDeps(deps)
				require.NoError(t, err)
				assert.Equal(t, fat, got.Path)
				assert.Equal(t, tc.wantOrigin, got.Origin)
				assert.Equal(t, "amd64_v3", got.SelectedVariant)
				assert.Equal(t, payloadHex, got.PayloadSHA256)
				assert.Equal(t, payloadSize, got.PayloadSize)
			})
		}
	})

	t.Run("RejectsMalformedHintsMismatchFIFODirectoryAndCorruptContainers", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		validFat := buildSyntheticContainer(t, dir, "valid.fat", syntheticContainerOpts{
			variants: []syntheticVariant{{
				level:          "v1",
				offset:         64,
				compressedSize: 64,
				uncompSize:     uint64(payloadSize),
				shaHex:         payloadHex,
			}},
		})
		fifoPath := filepath.Join(dir, "pipe.fat")
		require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))

		badMagic := buildSyntheticContainer(t, dir, "badmagic.fat", syntheticContainerOpts{badMagic: true})
		badHash := buildSyntheticContainer(t, dir, "badhash.fat", syntheticContainerOpts{
			corruptHash: true,
			variants: []syntheticVariant{{
				level: "v1", offset: 64, compressedSize: 64, uncompSize: uint64(payloadSize), shaHex: payloadHex,
			}},
		})
		badIdxMagic := buildSyntheticContainer(t, dir, "badidxmagic.fat", syntheticContainerOpts{badIndexMagic: true})
		badVersion := buildSyntheticContainer(t, dir, "badver.fat", syntheticContainerOpts{indexVersion: 3})
		trailing := buildSyntheticContainer(t, dir, "trailing.fat", syntheticContainerOpts{
			trailingBytes: []byte{0x01},
			variants: []syntheticVariant{{
				level: "v1", offset: 64, compressedSize: 64, uncompSize: uint64(payloadSize), shaHex: payloadHex,
			}},
		})
		wrongArch := buildSyntheticContainer(t, dir, "wrongarch.fat", syntheticContainerOpts{
			arch: "riscv64",
			variants: []syntheticVariant{{
				level: "v1", offset: 64, compressedSize: 64, uncompSize: uint64(payloadSize), shaHex: payloadHex,
			}},
		})
		missingVar := buildSyntheticContainer(t, dir, "missingvar.fat", syntheticContainerOpts{
			variants: []syntheticVariant{{
				level: "v2", offset: 64, compressedSize: 64, uncompSize: uint64(payloadSize), shaHex: payloadHex,
			}},
		})
		diffSHA := strings.Repeat("a", exeSHA256HexLen)
		digestMismatch := buildSyntheticContainer(t, dir, "diffdigest.fat", syntheticContainerOpts{
			variants: []syntheticVariant{{
				level: "v1", offset: 64, compressedSize: 64, uncompSize: uint64(payloadSize), shaHex: diffSHA,
			}},
		})
		truncated := buildSyntheticContainer(t, dir, "trunc.fat", syntheticContainerOpts{truncateSize: 16})
		overlapping := buildSyntheticContainer(t, dir, "overlap.fat", syntheticContainerOpts{
			variants: []syntheticVariant{
				{level: "v1", offset: 64, compressedSize: 64, uncompSize: uint64(payloadSize), shaHex: payloadHex},
				{level: "v2", offset: 80, compressedSize: 64, uncompSize: uint64(payloadSize), shaHex: payloadHex},
			},
		})
		badDict := buildSyntheticContainer(t, dir, "baddict.fat", syntheticContainerOpts{
			dictOffset: 16,
			dictSize:   0,
		})

		baseEnv := func(overrides map[string]string) map[string]string {
			m := map[string]string{
				testOrigExeKey:         validFat,
				testDispatchModeKey:    "memfd",
				testSelectedVariantKey: "v1",
				testSelectedSizeKey:    payloadSizeStr,
				testDigestKey:          payloadHex,
			}
			for k, v := range overrides {
				m[k] = v
			}
			return m
		}

		failures := []struct {
			name    string
			env     map[string]string
			hashFn  func() (int64, string, error)
			wantErr error
		}{
			{name: "missing-original-exe", env: baseEnv(map[string]string{testOrigExeKey: ""}), wantErr: ErrInvalidExecutableHint},
			{name: "relative-original-exe", env: baseEnv(map[string]string{testOrigExeKey: "rel/app"}), wantErr: ErrInvalidExecutableHint},
			{name: "wrong-dispatch-mode", env: baseEnv(map[string]string{testDispatchModeKey: "cache"}), wantErr: ErrInvalidExecutableHint},
			{name: "missing-variant", env: baseEnv(map[string]string{testSelectedVariantKey: " "}), wantErr: ErrInvalidExecutableHint},
			{name: "bad-size", env: baseEnv(map[string]string{testSelectedSizeKey: "0"}), wantErr: ErrInvalidExecutableHint},
			{name: "bad-sha", env: baseEnv(map[string]string{testDigestKey: "xyz"}), wantErr: ErrInvalidExecutableHint},
			{
				name: "self-hash-mismatch",
				env:  baseEnv(nil),
				hashFn: func() (int64, string, error) {
					return payloadSize + 1, payloadHex, nil
				},
				wantErr: ErrPayloadMismatch,
			},
			{name: "fifo-nonblocking", env: baseEnv(map[string]string{testOrigExeKey: fifoPath}), wantErr: ErrInvalidContainer},
			{name: "directory-rejected", env: baseEnv(map[string]string{testOrigExeKey: dir}), wantErr: ErrInvalidContainer},
			{name: "truncated-file", env: baseEnv(map[string]string{testOrigExeKey: truncated}), wantErr: ErrInvalidContainer},
			{name: "bad-trailer-magic", env: baseEnv(map[string]string{testOrigExeKey: badMagic}), wantErr: ErrInvalidContainer},
			{name: "bad-index-hash", env: baseEnv(map[string]string{testOrigExeKey: badHash}), wantErr: ErrInvalidContainer},
			{name: "bad-index-magic", env: baseEnv(map[string]string{testOrigExeKey: badIdxMagic}), wantErr: ErrInvalidContainer},
			{name: "bad-index-version", env: baseEnv(map[string]string{testOrigExeKey: badVersion}), wantErr: ErrInvalidContainer},
			{name: "trailing-bytes", env: baseEnv(map[string]string{testOrigExeKey: trailing}), wantErr: ErrInvalidContainer},
			{name: "wrong-arch", env: baseEnv(map[string]string{testOrigExeKey: wrongArch}), wantErr: ErrInvalidContainer},
			{name: "bad-dict-metadata", env: baseEnv(map[string]string{testOrigExeKey: badDict}), wantErr: ErrInvalidContainer},
			{name: "overlapping-variants", env: baseEnv(map[string]string{testOrigExeKey: overlapping}), wantErr: ErrInvalidContainer},
			{name: "variant-missing", env: baseEnv(map[string]string{testOrigExeKey: missingVar}), wantErr: ErrPayloadMismatch},
			{name: "variant-digest-mismatch", env: baseEnv(map[string]string{testOrigExeKey: digestMismatch}), wantErr: ErrPayloadMismatch},
			{
				name: "nonzero-dict-exceeds-bounds",
				env: baseEnv(map[string]string{
					testOrigExeKey: buildSyntheticContainer(t, dir, "dictbounds.fat", syntheticContainerOpts{
						dictOffset: 40, dictSize: uint64(exeMaxDictionarySize) + 1, dictSHA: payloadHex,
					}),
				}),
				wantErr: ErrInvalidContainer,
			},
		}

		// Exercise binary parser truncation and integer-overflow bounds directly.
		_, err := parseContainerIndexV2([]byte("short"), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = validateContainerDictBounds(100, 80, 30, 1, payloadHex)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = decodeContainerInt64([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = decodeContainerUint16([]byte{1}, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = decodeContainerUint8Str([]byte{}, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = decodeContainerUint8Str([]byte{5, 'a'}, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, err = parseContainerVariant([]byte{2, 'v', '1'}, 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)

		for _, tc := range failures {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				deps := defaultResolverDeps()
				deps.goos = testLinuxOS
				deps.readlinkSelf = func() (string, error) { return "/memfd:microfat (deleted)", nil }
				if tc.hashFn != nil {
					deps.hashSelfExe = tc.hashFn
				} else {
					deps.hashSelfExe = func() (int64, string, error) { return payloadSize, payloadHex, nil }
				}
				deps.lookupEnv = testResolverEnv(tc.env)

				_, err := resolveVerifiedExecutableWithDeps(deps)
				require.Error(t, err)
				require.ErrorIs(t, err, tc.wantErr)
			})
		}
	})
}

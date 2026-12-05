package runtimeinfo

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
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
		badVersion := buildSyntheticContainer(t, dir, "badver.fat", syntheticContainerOpts{indexVersion: 99})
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

const testMemfdTarget = "/memfd:microfat (deleted)"

type syntheticV3Block struct {
	offset   uint64
	compSize uint32
	rawSize  uint32
	codec    byte
	sha      [digestBytes]byte
}

type syntheticV3ExecRange struct {
	start uint64
	end   uint64
}

type syntheticV3Extent struct {
	blockIdx      uint32
	variantOffset uint64
	length        uint32
	flags         byte
	filterBasePos uint32
}

type syntheticV3Variant struct {
	level      string
	flags      byte
	uncompSize uint64
	origSHA    [digestBytes]byte
	execRanges []syntheticV3ExecRange
	extents    []syntheticV3Extent
}

type syntheticV3ContainerOpts struct {
	indexMagic    string
	indexVersion  uint16
	appName       string
	targetOS      string
	targetArch    string
	machine       uint16
	flags         byte
	dictOffset    uint64
	dictSize      uint32
	dictID        uint32
	dictSHA       [digestBytes]byte
	blocks        []syntheticV3Block
	variants      []syntheticV3Variant
	trailingBytes []byte
	indexOffset   uint64
	rawIndex      []byte
}

func buildSyntheticV3Index(opts syntheticV3ContainerOpts) ([]byte, uint64) {
	if opts.indexMagic == "" {
		opts.indexMagic = exeIndexMagicV3
	}
	if opts.indexVersion == 0 {
		opts.indexVersion = exeFormatVersion3
	}
	if opts.targetArch == "" {
		opts.targetArch = runtime.GOARCH
	}

	var buf []byte
	buf = append(buf, opts.indexMagic...)
	buf = binary.LittleEndian.AppendUint16(buf, opts.indexVersion)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(opts.appName)))
	buf = append(buf, opts.appName...)
	buf = append(buf, byte(len(opts.targetOS)))
	buf = append(buf, opts.targetOS...)
	buf = append(buf, byte(len(opts.targetArch)))
	buf = append(buf, opts.targetArch...)
	buf = binary.LittleEndian.AppendUint64(buf, 1700000000)
	buf = binary.LittleEndian.AppendUint16(buf, opts.machine)
	buf = append(buf, opts.flags)

	if (opts.flags & exeV3FlagHasDict) != 0 {
		buf = binary.LittleEndian.AppendUint64(buf, opts.dictOffset)
		buf = binary.LittleEndian.AppendUint32(buf, opts.dictSize)
		buf = binary.LittleEndian.AppendUint32(buf, opts.dictID)
		buf = append(buf, opts.dictSHA[:]...)
	}

	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(opts.blocks)))
	for _, b := range opts.blocks {
		buf = binary.LittleEndian.AppendUint64(buf, b.offset)
		buf = binary.LittleEndian.AppendUint32(buf, b.compSize)
		buf = binary.LittleEndian.AppendUint32(buf, b.rawSize)
		buf = append(buf, b.codec)
		buf = append(buf, b.sha[:]...)
	}

	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(opts.variants)))
	for _, v := range opts.variants {
		buf = append(buf, byte(len(v.level)))
		buf = append(buf, v.level...)
		buf = append(buf, v.flags)
		buf = binary.LittleEndian.AppendUint64(buf, v.uncompSize)
		buf = append(buf, v.origSHA[:]...)

		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(v.execRanges)))
		for _, er := range v.execRanges {
			buf = binary.LittleEndian.AppendUint64(buf, er.start)
			buf = binary.LittleEndian.AppendUint64(buf, er.end)
		}

		buf = binary.LittleEndian.AppendUint32(buf, uint32(len(v.extents)))
		for _, ext := range v.extents {
			buf = binary.LittleEndian.AppendUint32(buf, ext.blockIdx)
			buf = binary.LittleEndian.AppendUint64(buf, ext.variantOffset)
			buf = binary.LittleEndian.AppendUint32(buf, ext.length)
			buf = append(buf, ext.flags)
			if (ext.flags & exeV3ExtentFlagFiltered) != 0 {
				buf = binary.LittleEndian.AppendUint32(buf, ext.filterBasePos)
			}
		}
	}
	buf = append(buf, opts.trailingBytes...)

	indexOffset := opts.indexOffset
	if indexOffset == 0 {
		indexOffset = 64
		if (opts.flags&exeV3FlagHasDict) != 0 && opts.dictOffset+uint64(opts.dictSize) > indexOffset {
			indexOffset = opts.dictOffset + uint64(opts.dictSize)
		}
		for _, b := range opts.blocks {
			if end := b.offset + uint64(b.compSize); end > indexOffset {
				indexOffset = end
			}
		}
	}
	return buf, indexOffset
}

func writeSyntheticV3Container(t *testing.T, dir, name string, opts syntheticV3ContainerOpts) string {
	t.Helper()
	idxBuf := opts.rawIndex
	indexOffset := opts.indexOffset
	if idxBuf == nil {
		idxBuf, indexOffset = buildSyntheticV3Index(opts)
	} else if indexOffset == 0 {
		indexOffset = 64
	}

	sum := sha256.Sum256(idxBuf)
	trailer := make([]byte, exeTrailerSize)
	binary.LittleEndian.PutUint64(trailer[0:exeUint64FieldSize], indexOffset)
	binary.LittleEndian.PutUint64(trailer[exeUint64FieldSize:exeTrailerHashStart], uint64(len(idxBuf)))
	copy(trailer[exeTrailerHashStart:exeTrailerHashEnd], sum[:])
	copy(trailer[exeTrailerMagicStart:], exeTrailerMagic)

	out := make([]byte, indexOffset)
	out = append(out, idxBuf...)
	out = append(out, trailer...)

	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, out, 0o600))
	return p
}

func TestResolveVerifiedExecutableFormatV3(t *testing.T) {
	t.Parallel()

	payload := []byte("verified-format-v3-elf-payload-bytes")
	payloadSum := sha256.Sum256(payload)
	payloadHex := hex.EncodeToString(payloadSum[:])
	payloadSize := int64(len(payload))
	payloadSizeStr := strconv.FormatInt(payloadSize, decimalBase)

	baseMachine := uint16(exeV3MachineX86_64)
	if runtime.GOARCH == "arm64" {
		baseMachine = exeV3MachineAArch64
	}

	validOpts := func() syntheticV3ContainerOpts {
		return syntheticV3ContainerOpts{
			appName:    "app-v3",
			targetOS:   testLinuxOS,
			targetArch: runtime.GOARCH,
			machine:    baseMachine,
			flags:      exeV3FlagHasDict,
			dictOffset: 64,
			dictSize:   128,
			dictID:     42,
			dictSHA:    payloadSum,
			blocks: []syntheticV3Block{
				{offset: 192, compSize: 12, rawSize: 16, codec: 1, sha: payloadSum},
				{offset: 204, compSize: uint32(payloadSize - 16), rawSize: uint32(payloadSize - 16), codec: exeV3CodecNone, sha: payloadSum},
			},
			variants: []syntheticV3Variant{
				{
					level:      "v3",
					flags:      exeV3VariantFlagFiltered,
					uncompSize: uint64(payloadSize),
					origSHA:    payloadSum,
					execRanges: []syntheticV3ExecRange{{start: 0, end: 16}},
					extents: []syntheticV3Extent{
						{blockIdx: 0, variantOffset: 0, length: 16, flags: exeV3ExtentFlagFiltered, filterBasePos: 4},
						{blockIdx: 1, variantOffset: 16, length: uint32(payloadSize - 16), flags: 0},
					},
				},
			},
		}
	}

	t.Run("MemfdAndCacheHappyPathsWithDictAndFilteredExtents", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cacheRoot := filepath.Join(dir, "cache")
		require.NoError(t, os.MkdirAll(cacheRoot, 0o700))

		fat := writeSyntheticV3Container(t, dir, "app-v3.fat", validOpts())
		linkFat := filepath.Join(dir, "app-v3.link")
		require.NoError(t, os.Symlink(fat, linkFat))

		cases := []struct {
			name       string
			exeTarget  string
			wantOrigin ExecutionOrigin
		}{
			{
				name:       string(OriginMemfd),
				exeTarget:  testMemfdTarget,
				wantOrigin: OriginMemfd,
			},
			{
				name:       "cache",
				exeTarget:  filepath.Join(cacheRoot, payloadHex),
				wantOrigin: OriginCache,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				deps := defaultResolverDeps()
				deps.goos = testLinuxOS
				deps.readlinkSelf = func() (string, error) { return tc.exeTarget, nil }
				deps.hashSelfExe = func() (int64, string, error) { return payloadSize, payloadHex, nil }
				deps.lookupEnv = testResolverEnv(map[string]string{
					testOrigExeKey:         linkFat,
					testDispatchModeKey:    string(tc.wantOrigin),
					testSelectedVariantKey: "v3",
					testSelectedSizeKey:    payloadSizeStr,
					testDigestKey:          strings.ToUpper(payloadHex),
					"MICROFAT_CACHE_DIR":   cacheRoot,
				})

				got, err := resolveVerifiedExecutableWithDeps(deps)
				require.NoError(t, err)
				assert.Equal(t, fat, got.Path)
				assert.Equal(t, tc.wantOrigin, got.Origin)
				assert.Equal(t, "v3", got.SelectedVariant)
				assert.Equal(t, payloadHex, got.PayloadSHA256)
				assert.Equal(t, payloadSize, got.PayloadSize)
			})
		}
	})

	t.Run("IndexOver1MiBAllowedForV3AndRejectedForV2", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		// 22,000 blocks * 49 bytes = 1,078,000 bytes > 1 MiB (exeMaxIndexSize).
		const largeBlockCount = 22000
		blocks := make([]syntheticV3Block, largeBlockCount)
		off := uint64(64)
		blocks[0] = syntheticV3Block{offset: off, compSize: uint32(payloadSize), rawSize: uint32(payloadSize), codec: exeV3CodecNone}
		off += uint64(payloadSize)
		for i := 1; i < largeBlockCount; i++ {
			blocks[i] = syntheticV3Block{offset: off, compSize: 1, rawSize: 1, codec: exeV3CodecNone}
			off++
		}
		largeV3 := writeSyntheticV3Container(t, dir, "large-v3.fat", syntheticV3ContainerOpts{
			targetOS:   testLinuxOS,
			targetArch: runtime.GOARCH,
			machine:    exeV3MachineNone,
			blocks:     blocks,
			variants: []syntheticV3Variant{{
				level:      "v1",
				uncompSize: uint64(payloadSize),
				origSHA:    payloadSum,
				extents:    []syntheticV3Extent{{blockIdx: 0, variantOffset: 0, length: uint32(payloadSize)}},
			}},
		})

		deps := defaultResolverDeps()
		deps.goos = testLinuxOS
		deps.readlinkSelf = func() (string, error) { return testMemfdTarget, nil }
		deps.hashSelfExe = func() (int64, string, error) { return payloadSize, payloadHex, nil }
		deps.lookupEnv = testResolverEnv(map[string]string{
			testOrigExeKey:         largeV3,
			testDispatchModeKey:    string(OriginMemfd),
			testSelectedVariantKey: "v1",
			testSelectedSizeKey:    payloadSizeStr,
			testDigestKey:          payloadHex,
		})
		got, err := resolveVerifiedExecutableWithDeps(deps)
		require.NoError(t, err)
		assert.Equal(t, largeV3, got.Path)

		// A Format v2 index exceeding 1 MiB must still fail closed.
		oversizedV2 := buildSyntheticContainer(t, dir, "oversized-v2.fat", syntheticContainerOpts{
			variants: []syntheticVariant{{
				level: "v1", offset: 64, compressedSize: 64, uncompSize: uint64(payloadSize), shaHex: payloadHex,
			}},
			trailingBytes: make([]byte, exeMaxIndexSize),
		})
		deps.lookupEnv = testResolverEnv(map[string]string{
			testOrigExeKey:         oversizedV2,
			testDispatchModeKey:    string(OriginMemfd),
			testSelectedVariantKey: "v1",
			testSelectedSizeKey:    payloadSizeStr,
			testDigestKey:          payloadHex,
		})
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.ErrorIs(t, err, ErrInvalidContainer)

		// A Format v3 index exceeding 16 MiB must fail closed.
		oversizedV3 := writeSyntheticV3Container(t, dir, "oversized-v3.fat", syntheticV3ContainerOpts{
			rawIndex: append([]byte(exeIndexMagicV3), make([]byte, exeMaxIndexSizeV3)...),
		})
		deps.lookupEnv = testResolverEnv(map[string]string{
			testOrigExeKey:         oversizedV3,
			testDispatchModeKey:    string(OriginMemfd),
			testSelectedVariantKey: "v1",
			testSelectedSizeKey:    payloadSizeStr,
			testDigestKey:          payloadHex,
		})
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.ErrorIs(t, err, ErrInvalidContainer)
	})

	t.Run("RejectsMalformedV3ContainersAndBounds", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		badCases := []struct {
			name    string
			fatPath string
			wantErr error
		}{
			{
				name: "wrong-version",
				fatPath: func() string {
					o := validOpts()
					o.indexVersion = 2
					return writeSyntheticV3Container(t, dir, "v3-badver.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "wrong-magic",
				fatPath: writeSyntheticV3Container(t, dir, "v3-badmagic.fat", syntheticV3ContainerOpts{
					rawIndex: []byte("BAD!\x03\x00"),
				}),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "truncated-magic",
				fatPath: writeSyntheticV3Container(t, dir, "v3-short.fat", syntheticV3ContainerOpts{
					rawIndex: []byte("\x00\xfa"),
				}),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "reserved-index-flags",
				fatPath: func() string {
					o := validOpts()
					o.flags |= 0x02
					return writeSyntheticV3Container(t, dir, "v3-badflags.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "invalid-machine",
				fatPath: func() string {
					o := validOpts()
					o.machine = 999
					return writeSyntheticV3Container(t, dir, "v3-badmachine.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "bad-dict-zero-size",
				fatPath: func() string {
					o := validOpts()
					o.dictSize = 0
					return writeSyntheticV3Container(t, dir, "v3-dict0.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "bad-dict-exceeds-index-offset",
				fatPath: func() string {
					o := validOpts()
					o.dictOffset = 500
					o.indexOffset = 550
					return writeSyntheticV3Container(t, dir, "v3-dictoff.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "block-overlaps-dict",
				fatPath: func() string {
					o := validOpts()
					o.blocks[0].offset = 100
					return writeSyntheticV3Container(t, dir, "v3-blkdict.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "non-monotonic-blocks",
				fatPath: func() string {
					o := validOpts()
					o.blocks[1].offset = 195
					return writeSyntheticV3Container(t, dir, "v3-blkoverlap.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "invalid-codec",
				fatPath: func() string {
					o := validOpts()
					o.blocks[0].codec = 3
					return writeSyntheticV3Container(t, dir, "v3-badcodec.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "codec-none-size-mismatch",
				fatPath: func() string {
					o := validOpts()
					o.blocks[0].codec = exeV3CodecNone
					o.blocks[0].compSize = 10
					return writeSyntheticV3Container(t, dir, "v3-nonesize.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "block-raw-size-exceeds-max",
				fatPath: func() string {
					o := validOpts()
					o.blocks[0].rawSize = uint32(exeV3MaxBlockRawSize) + 1
					return writeSyntheticV3Container(t, dir, "v3-rawmax.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "reserved-variant-flags",
				fatPath: func() string {
					o := validOpts()
					o.variants[0].flags = 0x02
					return writeSyntheticV3Container(t, dir, "v3-vflags.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "bad-exec-range",
				fatPath: func() string {
					o := validOpts()
					o.variants[0].execRanges = []syntheticV3ExecRange{{start: 10, end: 10}}
					return writeSyntheticV3Container(t, dir, "v3-execrange.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "extent-block-oob",
				fatPath: func() string {
					o := validOpts()
					o.variants[0].extents[0].blockIdx = 99
					return writeSyntheticV3Container(t, dir, "v3-extoob.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "extent-filtered-with-machine-none",
				fatPath: func() string {
					o := validOpts()
					o.machine = exeV3MachineNone
					return writeSyntheticV3Container(t, dir, "v3-extmach0.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "extent-undercoverage",
				fatPath: func() string {
					o := validOpts()
					o.variants[0].uncompSize++
					return writeSyntheticV3Container(t, dir, "v3-undercov.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "trailing-bytes",
				fatPath: func() string {
					o := validOpts()
					o.trailingBytes = []byte{0x42}
					return writeSyntheticV3Container(t, dir, "v3-trailing.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "wrong-arch",
				fatPath: func() string {
					o := validOpts()
					o.targetArch = "riscv64"
					return writeSyntheticV3Container(t, dir, "v3-wrongarch.fat", o)
				}(),
				wantErr: ErrInvalidContainer,
			},
			{
				name: "variant-digest-mismatch",
				fatPath: func() string {
					o := validOpts()
					o.variants[0].origSHA[0] ^= 0xff
					return writeSyntheticV3Container(t, dir, "v3-diffsha.fat", o)
				}(),
				wantErr: ErrPayloadMismatch,
			},
			{
				name: "variant-missing",
				fatPath: func() string {
					o := validOpts()
					o.variants[0].level = "v2"
					return writeSyntheticV3Container(t, dir, "v3-missingvar.fat", o)
				}(),
				wantErr: ErrPayloadMismatch,
			},
		}

		// Direct parser checks for truncation and overflow guards.
		_, err := parseContainerIndexV3([]byte("short"), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseContainerIndexV3([]byte("BAD!\x03\x00123456789012345"), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		validRaw, validOff := buildSyntheticV3Index(validOpts())
		_, err = parseContainerIndexV3(validRaw[:len(validRaw)-1], int64(validOff))
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, _, err = parseV3Header(append([]byte(exeIndexMagicV3), 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		// Truncations at each v3 header field:
		// 1. appNameLen exceeds remaining bytes
		hdrTruncApp := append([]byte(exeIndexMagicV3), 3, 0, 50, 0)
		hdrTruncApp = append(hdrTruncApp, make([]byte, exeV3MinHeaderLen)...)
		_, _, _, _, err = parseV3Header(hdrTruncApp, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		// 2. empty targetOS
		hdrEmptyOS := append([]byte(exeIndexMagicV3), 3, 0, 0, 0, 0, 5, 'a', 'm', 'd', '6', '4')
		hdrEmptyOS = append(hdrEmptyOS, make([]byte, 16)...)
		_, _, _, _, err = parseV3Header(hdrEmptyOS, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		// 3. truncated targetArch & empty targetArch
		hdrEmptyArch := append([]byte(exeIndexMagicV3), 3, 0, 0, 0, 5, 'l', 'i', 'n', 'u', 'x', 0)
		hdrEmptyArch = append(hdrEmptyArch, make([]byte, 16)...)
		_, _, _, _, err = parseV3Header(hdrEmptyArch, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		// 4. truncated createdUnix / machine / flags / dict
		hdrBase := append([]byte(exeIndexMagicV3), 3, 0, 0, 0, 5, 'l', 'i', 'n', 'u', 'x', 5, 'a', 'm', 'd', '6', '4')
		_, _, _, _, err = parseV3Header(append(append([]byte(nil), hdrBase...), make([]byte, 4)...), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, _, err = parseV3Header(append(append([]byte(nil), hdrBase...), make([]byte, 9)...), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		hdrNoFlags := append(append([]byte(nil), hdrBase...), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
		_, _, _, _, err = parseV3Header(hdrNoFlags, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		hdrTruncDict := append(append([]byte(nil), hdrNoFlags...), exeV3FlagHasDict, 1, 2, 3)
		_, _, _, _, err = parseV3Header(hdrTruncDict, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, _, err = parseV3Header(func() []byte {
			o := validOpts()
			o.dictOffset = math.MaxInt64
			raw, _ := buildSyntheticV3Index(o)
			return raw
		}(), 100)
		require.ErrorIs(t, err, ErrInvalidContainer)

		// Truncated block pool, variant fields, exec ranges, and extents:
		_, _, err = parseV3BlockPool([]byte{0, 0, 0, 0}, 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = parseV3BlockPool([]byte{1, 0, 0, 0, 1, 2, 3}, 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = parseV3Variants([]byte{0, 0, 0, 0}, 0, exeV3MachineNone, []uint32{16})
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = parseV3Variants([]byte{1, 0, 0, 0, 1, ' '}, 0, exeV3MachineNone, []uint32{16})
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = parseV3Variants([]byte{1, 0, 0, 0, 2, 'v', '1'}, 0, exeV3MachineNone, []uint32{16})
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = parseV3Variants([]byte{1, 0, 0, 0, 2, 'v', '1', 0, 1, 2}, 0, exeV3MachineNone, []uint32{16})
		require.ErrorIs(t, err, ErrInvalidContainer)
		zeroSizeVar := append([]byte{1, 0, 0, 0, 2, 'v', '1', 0}, make([]byte, exeUint64FieldSize+digestBytes)...)
		_, _, err = parseV3Variants(zeroSizeVar, 0, exeV3MachineNone, []uint32{16})
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseV3VariantExecRanges([]byte{1}, 0, 16)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseV3VariantExecRanges([]byte{1, 0, 0, 0, 1, 2}, 0, 16)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseV3VariantExtents([]byte{0, 0, 0, 0}, 0, exeV3MachineNone, []uint32{16}, 16)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseV3VariantExtents([]byte{1, 0, 0, 0, 1, 2}, 0, exeV3MachineNone, []uint32{16}, 16)
		require.ErrorIs(t, err, ErrInvalidContainer)
		// Filtered extent truncated before filterBasePos:
		truncFilterExt := []byte{
			1, 0, 0, 0,
			0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 0, 0,
			16, 0, 0, 0,
			exeV3ExtentFlagFiltered,
		}
		_, err = parseV3VariantExtents(truncFilterExt, 0, exeV3MachineX86_64, []uint32{16}, 16)
		require.ErrorIs(t, err, ErrInvalidContainer)
		// Two extents where second is truncated because first had 4-byte filterBasePos:
		twoExtTrunc := append(append([]byte{2, 0, 0, 0}, truncFilterExt[4:]...), 0, 0, 0, 0, 0, 0, 0, 0)
		twoExtTrunc = append(twoExtTrunc, make([]byte, 14)...)
		_, err = parseV3VariantExtents(twoExtTrunc, 0, exeV3MachineX86_64, []uint32{8, 8}, 16)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = decodeContainerUint32([]byte{1, 2}, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				deps := defaultResolverDeps()
				deps.goos = testLinuxOS
				deps.readlinkSelf = func() (string, error) { return testMemfdTarget, nil }
				deps.hashSelfExe = func() (int64, string, error) { return payloadSize, payloadHex, nil }
				deps.lookupEnv = testResolverEnv(map[string]string{
					testOrigExeKey:         tc.fatPath,
					testDispatchModeKey:    string(OriginMemfd),
					testSelectedVariantKey: "v3",
					testSelectedSizeKey:    payloadSizeStr,
					testDigestKey:          payloadHex,
				})

				_, err := resolveVerifiedExecutableWithDeps(deps)
				require.Error(t, err)
				require.ErrorIs(t, err, tc.wantErr)
			})
		}
	})
}

type stubReaderAt func(p []byte, off int64) (int, error)

func (fn stubReaderAt) ReadAt(p []byte, off int64) (int, error) {
	return fn(p, off)
}

func TestExecutableParserAndResolverEdgeCoverage(t *testing.T) {
	t.Parallel()

	payload := []byte("edge-case-payload-bytes")
	payloadSum := sha256.Sum256(payload)
	payloadHex := hex.EncodeToString(payloadSum[:])
	payloadSize := int64(len(payload))

	t.Run("ReadContainerIndexTrailerAndReadAtErrors", func(t *testing.T) {
		t.Parallel()
		_, err := readContainerIndex(stubReaderAt(func([]byte, int64) (int, error) {
			return 0, errors.New("trailer read failed")
		}), exeTrailerSize+100)
		require.ErrorIs(t, err, ErrInvalidContainer)

		// Non-adjoining index (gap before trailer).
		var trailer [exeTrailerSize]byte
		binary.LittleEndian.PutUint64(trailer[0:exeUint64FieldSize], 10)
		binary.LittleEndian.PutUint64(trailer[exeUint64FieldSize:exeTrailerHashStart], 20)
		copy(trailer[exeTrailerMagicStart:], exeTrailerMagic)
		buf := make([]byte, 128+exeTrailerSize)
		copy(buf[128:], trailer[:])
		_, err = readContainerIndex(bytes.NewReader(buf), int64(len(buf)))
		require.ErrorIs(t, err, ErrInvalidContainer)

		// Trailer read succeeds, index read fails.
		binary.LittleEndian.PutUint64(trailer[0:exeUint64FieldSize], 64)
		binary.LittleEndian.PutUint64(trailer[exeUint64FieldSize:exeTrailerHashStart], 64)
		_, err = readContainerIndex(stubReaderAt(func(p []byte, off int64) (int, error) {
			if off == 128 {
				copy(p, trailer[:])
				return len(trailer), nil
			}
			return 0, errors.New("index read failed")
		}), 128+exeTrailerSize)
		require.ErrorIs(t, err, ErrInvalidContainer)
	})

	t.Run("FormatV2ValidDictAndTruncationBranches", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		withDict := buildSyntheticContainer(t, dir, "v2-with-dict.fat", syntheticContainerOpts{
			dictOffset: 32,
			dictSize:   32,
			dictID:     7,
			dictSHA:    payloadHex,
			variants: []syntheticVariant{{
				level:          "v1",
				offset:         64,
				compressedSize: 64,
				uncompSize:     uint64(payloadSize),
				shaHex:         payloadHex,
			}},
		})
		f, err := os.Open(withDict)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()
		info, err := f.Stat()
		require.NoError(t, err)
		idx, err := readContainerIndex(f, info.Size())
		require.NoError(t, err)
		assert.Equal(t, runtime.GOARCH, idx.targetArch)

		// V2 header & field errors.
		badMagic := make([]byte, exeBinaryHeaderSize)
		copy(badMagic[:exeMagicLen], "BAD!")
		_, err = parseContainerIndexV2(badMagic, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)

		validHdr := func() []byte {
			h := make([]byte, exeBinaryHeaderSize)
			copy(h[:exeMagicLen], exeIndexMagicV2)
			binary.LittleEndian.PutUint16(h[exeVersionOffset:], exeFormatVersion2)
			return h
		}

		// Overflowing dictOffset / dictSize.
		ovOff := validHdr()
		copy(ovOff[exeDictOffsetStart:exeDictSizeStart], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		_, err = parseContainerIndexV2(ovOff, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)

		ovSize := validHdr()
		copy(ovSize[exeDictSizeStart:exeDictIDStart], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		_, err = parseContainerIndexV2(ovSize, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)

		// Truncated dictSHA, targetOS, targetArch, appNameLen, appName, varCount.
		_, err = parseContainerIndexV2(validHdr(), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseContainerIndexV2(append(validHdr(), 0), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseContainerIndexV2(append(validHdr(), 0, 1, 'l'), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseContainerIndexV2(append(validHdr(), 0, 1, 'l', 1, 'a'), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseContainerIndexV2(append(validHdr(), 0, 1, 'l', 1, 'a', 10, 0), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseContainerIndexV2(append(validHdr(), 0, 1, 'l', 1, 'a', 0, 0), 64)
		require.ErrorIs(t, err, ErrInvalidContainer)

		// V2 variant error branches.
		_, _, _, err = parseContainerVariant(nil, 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		makeV2Var := func(vOff, compSize, uncompSize uint64, sha string, withComp bool) []byte {
			b := []byte{2, 'v', '1'}
			b = binary.LittleEndian.AppendUint64(b, vOff)
			b = binary.LittleEndian.AppendUint64(b, compSize)
			b = binary.LittleEndian.AppendUint64(b, uncompSize)
			if sha != "" {
				b = append(b, byte(len(sha)))
				b = append(b, sha...)
			}
			if withComp {
				b = append(b, 4, 'z', 's', 't', 'd')
			}
			return b
		}
		_, _, _, err = parseContainerVariant(makeV2Var(math.MaxUint64, 1, 1, "", false), 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, err = parseContainerVariant(makeV2Var(64, math.MaxUint64, 1, "", false), 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, err = parseContainerVariant(makeV2Var(64, 1, math.MaxUint64, "", false), 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, err = parseContainerVariant(makeV2Var(64, 10, 10, "", false), 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, err = parseContainerVariant(makeV2Var(64, 10, 10, payloadHex, false), 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, err = parseContainerVariant(makeV2Var(0, 10, 10, payloadHex, true), 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, _, err = parseContainerVariant(makeV2Var(64, 10, 10, strings.Repeat("g", exeSHA256HexLen), true), 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
	})

	t.Run("V3AdditionalTruncationBranches", func(t *testing.T) {
		t.Parallel()
		// Truncated targetOS after appName that consumes remaining header bytes.
		v3TruncOS := append([]byte(exeIndexMagicV3), 3, 0, 13, 0)
		v3TruncOS = append(v3TruncOS, make([]byte, 13)...)
		_, _, _, _, err := parseV3Header(v3TruncOS, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)

		// Truncated targetArch after targetOS consumes remaining bytes.
		v3TruncArch := append([]byte(exeIndexMagicV3), 3, 0, 0, 0, 12)
		v3TruncArch = append(v3TruncArch, make([]byte, 12)...)
		_, _, _, _, err = parseV3Header(v3TruncArch, 64)
		require.ErrorIs(t, err, ErrInvalidContainer)

		_, _, err = parseV3BlockPool([]byte{1, 2}, 0, 100, 0)
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = parseV3Variants([]byte{1, 2}, 0, exeV3MachineNone, []uint32{16})
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, _, err = parseV3Variants([]byte{1, 0, 0, 0}, 0, exeV3MachineNone, []uint32{16})
		require.ErrorIs(t, err, ErrInvalidContainer)
		_, err = parseV3VariantExtents([]byte{1, 2}, 0, exeV3MachineNone, []uint32{16}, 16)
		require.ErrorIs(t, err, ErrInvalidContainer)
	})

	t.Run("ResolverNativeAndDispatchErrorEdges", func(t *testing.T) {
		t.Parallel()
		assert.False(t, isMemfdExeTarget("/memfd:microfat"))
		assert.Equal(t, "/no/such/dir/app", evalAncestorSymlinks("/no/such/dir/app", func(string) (string, error) {
			return "", errors.New("no symlink")
		}))

		_, _, err := openRegularNonblock(filepath.Join(t.TempDir(), "missing"))
		require.Error(t, err)

		// resolveNativeNonLinux: evalSymlinks fallback and statPath error.
		deps := defaultResolverDeps()
		deps.goos = "darwin"
		deps.osExecutable = func() (string, error) { return "/nonexistent/darwin/bin", nil }
		deps.evalSymlinks = func(string) (string, error) { return "", errors.New("eval failed") }
		deps.statPath = func(string) (os.FileInfo, error) { return nil, errors.New("stat failed") }
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)

		// resolveNativeLinux: statPath("/proc/self/exe") error and statPath(physical) error.
		deps = defaultResolverDeps()
		deps.goos = testLinuxOS
		deps.readlinkSelf = func() (string, error) { return "/usr/bin/app", nil }
		deps.osExecutable = func() (string, error) { return "/usr/bin/app", nil }
		deps.evalSymlinks = func(p string) (string, error) { return p, nil }
		deps.statPath = func(p string) (os.FileInfo, error) {
			return nil, errors.New("stat failed: " + p)
		}
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)

		dir := t.TempDir()
		selfFile := filepath.Join(dir, "self")
		require.NoError(t, os.WriteFile(selfFile, []byte("x"), 0o600))
		selfInfo, err := os.Stat(selfFile)
		require.NoError(t, err)
		deps.statPath = func(p string) (os.FileInfo, error) {
			if p == "/proc/self/exe" {
				return selfInfo, nil
			}
			return nil, errors.New("stat physical failed")
		}
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.ErrorIs(t, err, ErrPayloadMismatch)

		// Hints and dispatched errors: non-digit size, oversize, hashSelfExe error, evalSymlinks(origExe) error.
		baseEnv := map[string]string{
			testOrigExeKey:         "/opt/app.fat",
			testDispatchModeKey:    string(OriginMemfd),
			testSelectedVariantKey: "v1",
			testSelectedSizeKey:    "abc",
			testDigestKey:          payloadHex,
		}
		_, err = readAndValidateDispatchHints(OriginMemfd, testResolverEnv(baseEnv))
		require.ErrorIs(t, err, ErrInvalidExecutableHint)

		baseEnv[testSelectedSizeKey] = strconv.FormatInt(exeMaxPayloadSize+1, decimalBase)
		_, err = readAndValidateDispatchHints(OriginMemfd, testResolverEnv(baseEnv))
		require.ErrorIs(t, err, ErrInvalidExecutableHint)

		baseEnv[testSelectedSizeKey] = strconv.FormatInt(payloadSize, decimalBase)
		deps = defaultResolverDeps()
		deps.goos = testLinuxOS
		deps.readlinkSelf = func() (string, error) { return testMemfdTarget, nil }
		deps.lookupEnv = testResolverEnv(baseEnv)
		deps.hashSelfExe = func() (int64, string, error) { return 0, "", errors.New("hash error") }
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)

		deps.hashSelfExe = func() (int64, string, error) { return payloadSize, payloadHex, nil }
		deps.evalSymlinks = func(string) (string, error) { return "", errors.New("orig eval failed") }
		_, err = resolveVerifiedExecutableWithDeps(deps)
		require.Error(t, err)
	})
}

package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/stretchr/testify/require"
)

const (
	testCompression   = "zstd"
	testArchAMD64     = "amd64"
	testOSLinux       = "linux"
	testAppName       = "testapp"
	testLevelV80      = "v8.0"
	testSHA256Sample  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testSHA256Sample2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func TestFormatRoundTrip(t *testing.T) {
	buf := bytes.NewBuffer(make([]byte, 1024))
	initialOffset := int64(1024)

	originalIdx := &Index{
		AppName:     testAppName,
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: 1724540000,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           200,
				CompressedSize:   300,
				UncompressedSize: 800,
				SHA256:           testSHA256Sample,
				Compression:      testCompression,
			},
			{
				Level:            "v3",
				Offset:           500,
				CompressedSize:   400,
				UncompressedSize: 900,
				SHA256:           testSHA256Sample2,
				Compression:      testCompression,
			},
		},
	}

	writtenBytes, err := WriteIndexAndTrailer(buf, originalIdx, initialOffset)
	if err != nil {
		t.Fatalf("WriteIndexAndTrailer failed: %v", err)
	}

	data := buf.Bytes()
	totalSize := int64(len(data))
	if totalSize != initialOffset+writtenBytes {
		t.Fatalf("totalSize %d != initialOffset+writtenBytes %d", totalSize, initialOffset+writtenBytes)
	}

	reader := bytes.NewReader(data)
	if !IsFatBinary(reader, totalSize) {
		t.Errorf("expected IsFatBinary to be true")
	}

	readIdx, err := ReadTrailerAndIndex(reader, totalSize)
	if err != nil {
		t.Fatalf("ReadTrailerAndIndex failed: %v", err)
	}

	if readIdx.AppName != originalIdx.AppName {
		t.Errorf("expected AppName %s, got %s", originalIdx.AppName, readIdx.AppName)
	}
	if readIdx.TargetOS != originalIdx.TargetOS || readIdx.TargetArch != originalIdx.TargetArch {
		t.Errorf("target OS/Arch mismatch: got %s/%s", readIdx.TargetOS, readIdx.TargetArch)
	}
	if len(readIdx.Variants) != 2 {
		t.Fatalf("expected 2 variants, got %d", len(readIdx.Variants))
	}
	if readIdx.Variants[0].Level != "v1" || readIdx.Variants[1].Level != "v3" {
		t.Errorf("variant levels mismatch: %v", readIdx.Variants)
	}

	levels := readIdx.VariantLevels()
	if len(levels) != 2 || levels[0] != "v1" || levels[1] != "v3" {
		t.Errorf("VariantLevels returned unexpected slice: %v", levels)
	}

	v3, found := readIdx.FindVariant("v3")
	if !found || v3.UncompressedSize != 900 {
		t.Errorf("FindVariant(v3) failed or had incorrect size: %+v", v3)
	}

	_, foundMissing := readIdx.FindVariant("v4")
	if foundMissing {
		t.Errorf("expected FindVariant(v4) to be false")
	}
}

func TestReadTrailerErrors(t *testing.T) {
	readerSmall := bytes.NewReader([]byte("too small"))
	_, err := ReadTrailerAndIndex(readerSmall, int64(readerSmall.Len()))
	if !errors.Is(err, ErrBinaryTooSmall) {
		t.Errorf("expected ErrBinaryTooSmall, got %v", err)
	}

	// Corrupt magic
	corruptMagic := make([]byte, TrailerSize+100)
	readerCorruptMagic := bytes.NewReader(corruptMagic)
	_, err = ReadTrailerAndIndex(readerCorruptMagic, int64(len(corruptMagic)))
	if !errors.Is(err, ErrInvalidMagic) {
		t.Errorf("expected ErrInvalidMagic, got %v", err)
	}

	// Valid magic but corrupted index hash
	buf := bytes.NewBuffer(make([]byte, 500))
	idx := &Index{
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           100,
				CompressedSize:   200,
				UncompressedSize: 400,
				SHA256:           testSHA256Sample,
				Compression:      testCompression,
			},
		},
	}
	_, err = WriteIndexAndTrailer(buf, idx, 500)
	if err != nil {
		t.Fatalf("WriteIndexAndTrailer failed: %v", err)
	}
	data := buf.Bytes()
	// Tamper with index json
	data[505] ^= 0xFF
	tamperedReader := bytes.NewReader(data)
	_, err = ReadTrailerAndIndex(tamperedReader, int64(len(data)))
	if !errors.Is(err, ErrIndexCorrupted) {
		t.Errorf("expected ErrIndexCorrupted, got %v", err)
	}
}

func TestValidateBoundsErrors(t *testing.T) {
	idxInvalidVersion := &Index{
		Version:    99,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
	}
	err := idxInvalidVersion.ValidateBounds(1000)
	if !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("expected ErrUnsupportedVersion, got %v", err)
	}

	idxInvalidDimensions := &Index{
		Version:    FormatVersionCurrent,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []VariantEntry{
			{Level: "v1", Offset: -10, CompressedSize: 100, UncompressedSize: 100},
		},
	}
	err = idxInvalidDimensions.ValidateBounds(1000)
	if !errors.Is(err, ErrOutOfBounds) {
		t.Errorf("expected ErrOutOfBounds for negative offset, got %v", err)
	}

	idxOutOfBounds := &Index{
		Version:    FormatVersionCurrent,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           1000,
				CompressedSize:   500,
				UncompressedSize: 1000,
				Compression:      testCompression,
			},
		},
	}

	err = idxOutOfBounds.ValidateBounds(1200)
	if !errors.Is(err, ErrOutOfBounds) {
		t.Errorf("expected ErrOutOfBounds, got %v", err)
	}

	idxTooLarge := &Index{
		Version:    FormatVersionCurrent,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           100,
				CompressedSize:   200,
				UncompressedSize: MaxPayloadSize + 1,
				Compression:      testCompression,
			},
		},
	}
	err = idxTooLarge.ValidateBounds(1200)
	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Errorf("expected ErrPayloadTooLarge, got %v", err)
	}

	idxOverlapping := &Index{
		Version:    FormatVersionCurrent,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           100,
				CompressedSize:   300,
				UncompressedSize: 500,
				SHA256:           testSHA256Sample,
				Compression:      testCompression,
			},
			{
				Level:            "v3",
				Offset:           250, // Overlaps with v1 (ends at 400)
				CompressedSize:   200,
				UncompressedSize: 500,
				SHA256:           testSHA256Sample,
				Compression:      testCompression,
			},
		},
	}
	err = idxOverlapping.ValidateBounds(1200)
	if !errors.Is(err, ErrOverlappingVariant) {
		t.Errorf("expected ErrOverlappingVariant, got %v", err)
	}
}

func TestWriteIndexAndTrailerErrors(t *testing.T) {
	var buf bytes.Buffer
	idx := &Index{Version: FormatVersionCurrent}
	_, err := WriteIndexAndTrailer(&buf, idx, -1)
	if err == nil {
		t.Errorf("expected error for negative offset")
	}
}

func TestIsFatBinary(t *testing.T) {
	if IsFatBinary(bytes.NewReader([]byte("short")), 5) {
		t.Errorf("expected short binary to return false")
	}

	buf := make([]byte, TrailerSize)
	copy(buf[TrailerSize-MagicLen:], []byte(MagicString))
	if !IsFatBinary(bytes.NewReader(buf), TrailerSize) {
		t.Errorf("expected valid trailer to return true")
	}
}

func TestTrailerOffsetAlignment(t *testing.T) {
	trailer := make([]byte, TrailerSize)
	binary.LittleEndian.PutUint64(trailer[0:OffsetLen], 100)
	binary.LittleEndian.PutUint64(trailer[OffsetLen:OffsetLen*2], 50)
	hash := sha256.Sum256([]byte("{}"))
	copy(trailer[OffsetLen*2:OffsetLen*2+HashLen], hash[:])
	copy(trailer[OffsetLen*2+HashLen:], []byte(MagicString))

	data := make([]byte, 200+TrailerSize)
	copy(data[200:], trailer)

	_, err := ReadTrailerAndIndex(bytes.NewReader(data), int64(len(data)))
	if !errors.Is(err, ErrInvalidIndexSize) {
		t.Errorf("expected ErrInvalidIndexSize, got %v", err)
	}

	// Invalid index offset (offset > trailerOffset)
	binary.LittleEndian.PutUint64(trailer[0:OffsetLen], 500)
	binary.LittleEndian.PutUint64(trailer[OffsetLen:OffsetLen*2], 50)
	copy(data[200:], trailer)
	_, err = ReadTrailerAndIndex(bytes.NewReader(data), int64(len(data)))
	if !errors.Is(err, ErrInvalidIndexOffset) {
		t.Errorf("expected ErrInvalidIndexOffset, got %v", err)
	}

	// Valid hash over invalid JSON bytes
	invalidJSONBytes := []byte("INVALID_JSON_BYTES_123456789012")
	invalidJSONHash := sha256.Sum256(invalidJSONBytes)
	trailerJSON := make([]byte, TrailerSize)
	binary.LittleEndian.PutUint64(trailerJSON[0:OffsetLen], 100)
	binary.LittleEndian.PutUint64(trailerJSON[OffsetLen:OffsetLen*2], uint64(len(invalidJSONBytes)))
	copy(trailerJSON[OffsetLen*2:OffsetLen*2+HashLen], invalidJSONHash[:])
	copy(trailerJSON[OffsetLen*2+HashLen:], []byte(MagicString))

	dataJSON := make([]byte, 100+len(invalidJSONBytes)+TrailerSize)
	copy(dataJSON[100:], invalidJSONBytes)
	copy(dataJSON[100+len(invalidJSONBytes):], trailerJSON)
	_, err = ReadTrailerAndIndex(bytes.NewReader(dataJSON), int64(len(dataJSON)))
	if err == nil {
		t.Errorf("expected error unmarshaling invalid JSON index")
	}

	// Valid hash and binary Format v2 index, but failing bounds validation
	outOfBoundsIdx := &Index{
		Version:    FormatVersionCurrent,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []VariantEntry{{
			Level: "v1", Offset: 500, CompressedSize: 200, UncompressedSize: 300,
			SHA256: testSHA256Sample, Compression: testCompression,
		}},
	}
	outOfBoundsBin, mErr := MarshalBinaryIndex(outOfBoundsIdx)
	require.NoError(t, mErr)
	outOfBoundsHash := sha256.Sum256(outOfBoundsBin)
	trailerBounds := make([]byte, TrailerSize)
	binary.LittleEndian.PutUint64(trailerBounds[0:OffsetLen], 100)
	binary.LittleEndian.PutUint64(trailerBounds[OffsetLen:OffsetLen*2], uint64(len(outOfBoundsBin)))
	copy(trailerBounds[OffsetLen*2:OffsetLen*2+HashLen], outOfBoundsHash[:])
	copy(trailerBounds[OffsetLen*2+HashLen:], []byte(MagicString))

	dataBounds := make([]byte, 100+len(outOfBoundsBin)+TrailerSize)
	copy(dataBounds[100:], outOfBoundsBin)
	copy(dataBounds[100+len(outOfBoundsBin):], trailerBounds)
	_, err = ReadTrailerAndIndex(bytes.NewReader(dataBounds), int64(len(dataBounds)))
	if !errors.Is(err, ErrOutOfBounds) {
		t.Errorf("expected ErrOutOfBounds when index bounds validation fails, got %v", err)
	}
}

type errReader struct{}

func (r *errReader) ReadAt(p []byte, off int64) (n int, err error) {
	return 0, errors.New("read error")
}

func TestErrReader(t *testing.T) {
	if IsFatBinary(&errReader{}, 100) {
		t.Errorf("expected IsFatBinary on failing reader to return false")
	}

	_, err := ReadTrailerAndIndex(&errReader{}, 100)
	if err == nil {
		t.Errorf("expected ReadTrailerAndIndex on failing reader to return error")
	}
}

type errWriter struct {
	failOnWrite int
	writes      int
}

func (w *errWriter) Write(p []byte) (n int, err error) {
	w.writes++
	if w.writes >= w.failOnWrite {
		return 0, errors.New("write failed")
	}
	return len(p), nil
}

func TestWriteIndexAndTrailerWriterErrors(t *testing.T) {
	idx := &Index{Version: FormatVersionCurrent}

	// Fail on 1st write (index json)
	_, err := WriteIndexAndTrailer(&errWriter{failOnWrite: 1}, idx, 100)
	if err == nil {
		t.Errorf("expected error on failing index write")
	}

	// Fail on 2nd write (trailer)
	_, err = WriteIndexAndTrailer(&errWriter{failOnWrite: 2}, idx, 100)
	if err == nil {
		t.Errorf("expected error on failing trailer write")
	}

	// Negative offset
	var dummyBuf bytes.Buffer
	_, err = WriteIndexAndTrailer(&dummyBuf, idx, -5)
	if err == nil {
		t.Errorf("expected error for negative offset")
	}

	// Oversized index > MaxIndexSize
	largeIdx := &Index{
		Version: FormatVersionCurrent,
		AppName: string(make([]byte, MaxIndexSize+100)),
	}
	_, err = WriteIndexAndTrailer(&dummyBuf, largeIdx, 100)
	if err == nil {
		t.Errorf("expected error for oversized index exceeding MaxIndexSize")
	}
}

func TestTelemetryStructs(t *testing.T) {
	t.Parallel()

	dispatch := DispatchTelemetry{
		Event:                   EventDispatch,
		TimestampUnixNano:       1724540000000000000,
		HostArch:                testArchAMD64,
		HostLevel:               "v3",
		SelectedVariant:         "v3",
		SelectedSHA256:          testSHA256Sample,
		SelectedSizeBytes:       1024,
		ExecMode:                ExecModeMemfd,
		CgroupVersion:           2,
		CgroupMemLimitBytes:     1073741824,
		CgroupCPUQuota:          4.0,
		GOMEMLIMIT:              "966367641B",
		GOMAXPROCS:              "4",
		DecompressionDurationUs: 1500,
		TotalLauncherUs:         3200,
	}

	data, err := json.Marshal(dispatch)
	if err != nil {
		t.Fatalf("marshaling DispatchTelemetry: %v", err)
	}

	var roundTrip DispatchTelemetry
	if err := json.Unmarshal(data, &roundTrip); err != nil {
		t.Fatalf("unmarshaling DispatchTelemetry: %v", err)
	}

	if roundTrip.Event != EventDispatch || roundTrip.SelectedVariant != "v3" || roundTrip.DecompressionDurationUs != 1500 {
		t.Errorf("DispatchTelemetry roundtrip mismatch: %+v", roundTrip)
	}

	errTelem := ErrorTelemetry{
		Event:             EventError,
		TimestampUnixNano: 1724540000000000000,
		HostArch:          testArchAMD64,
		HostLevel:         "v3",
		SelectedVariant:   "v3",
		Stage:             "memfd_create",
		Error:             "permission denied",
		Details:           "memfd restricted in container",
	}

	errData, err := json.Marshal(errTelem)
	if err != nil {
		t.Fatalf("marshaling ErrorTelemetry: %v", err)
	}

	var roundTripErr ErrorTelemetry
	if err := json.Unmarshal(errData, &roundTripErr); err != nil {
		t.Fatalf("unmarshaling ErrorTelemetry: %v", err)
	}

	if roundTripErr.Event != EventError || roundTripErr.Stage != "memfd_create" {
		t.Errorf("ErrorTelemetry roundtrip mismatch: %+v", roundTripErr)
	}

	binInfo := BinaryInfo{
		AppName:         testAppName,
		TargetOS:        testOSLinux,
		TargetArch:      testArchAMD64,
		FatBinarySize:   2048,
		HostOS:          testOSLinux,
		HostArch:        testArchAMD64,
		HostLevel:       "v3",
		SelectedVariant: "v3",
		SelectedSize:    1024,
		ExecMode:        ExecModeMemfd,
		Cgroup: &CgroupInfo{
			Version:          2,
			MemoryLimitBytes: 1073741824,
			CPUQuota:         4.0,
			GOMEMLIMIT:       "966367641B",
			GOMAXPROCS:       4,
		},
		Variants: []VariantEntry{
			{Level: "v1", Offset: 100, CompressedSize: 200, UncompressedSize: 500, Compression: testCompression},
		},
		HostFeatures: []string{"avx2", "bmi2"},
	}

	infoData, err := json.Marshal(binInfo)
	if err != nil {
		t.Fatalf("marshaling BinaryInfo: %v", err)
	}

	var roundTripInfo BinaryInfo
	if err := json.Unmarshal(infoData, &roundTripInfo); err != nil {
		t.Fatalf("unmarshaling BinaryInfo: %v", err)
	}

	if roundTripInfo.AppName != testAppName || roundTripInfo.Cgroup == nil || roundTripInfo.Cgroup.Version != 2 {
		t.Errorf("BinaryInfo roundtrip mismatch: %+v", roundTripInfo)
	}
}

func TestPrewarmTelemetryStructs(t *testing.T) {
	t.Parallel()

	prewarm := PrewarmTelemetry{
		Event:             EventPrewarm,
		TimestampUnixNano: 1724540000000000000,
		AppName:           testAppName,
		CacheDir:          "/tmp/cache",
		Results: []PrewarmResult{
			{
				Level:            "v3",
				SHA256:           testSHA256Sample,
				UncompressedSize: 1024,
				CachedPath:       "/tmp/cache/abcdef123456",
				AlreadyCached:    false,
				DecompressionUs:  1200,
			},
		},
	}

	data, err := json.Marshal(prewarm)
	if err != nil {
		t.Fatalf("marshaling PrewarmTelemetry: %v", err)
	}

	var roundTrip PrewarmTelemetry
	if err := json.Unmarshal(data, &roundTrip); err != nil {
		t.Fatalf("unmarshaling PrewarmTelemetry: %v", err)
	}

	if roundTrip.Event != EventPrewarm || roundTrip.AppName != testAppName || len(roundTrip.Results) != 1 {
		t.Errorf("PrewarmTelemetry roundtrip mismatch: %+v", roundTrip)
	}
	if roundTrip.Results[0].Level != "v3" || roundTrip.Results[0].AlreadyCached {
		t.Errorf("PrewarmResult mismatch: %+v", roundTrip.Results[0])
	}
}

func TestResolveCacheDir(t *testing.T) {
	tempDir := t.TempDir()

	// 1. Custom directory argument
	customDir := filepath.Join(tempDir, "custom")
	dir, err := ResolveCacheDir(customDir)
	if err != nil || dir != customDir {
		t.Errorf("expected %s, got %s (err: %v)", customDir, dir, err)
	}

	// 2. MICROFAT_CACHE_DIR environment variable
	envDir := filepath.Join(tempDir, "from_env")
	t.Setenv(EnvCacheDir, envDir)
	dir, err = ResolveCacheDir("")
	if err != nil || dir != envDir {
		t.Errorf("expected %s from env, got %s (err: %v)", envDir, dir, err)
	}
	t.Setenv(EnvCacheDir, "")

	// 3. XDG_CACHE_HOME environment variable
	xdgDir := filepath.Join(tempDir, "xdg_cache")
	t.Setenv("XDG_CACHE_HOME", xdgDir)
	dir, err = ResolveCacheDir("")
	expectedXDG := filepath.Join(xdgDir, "microfat")
	if err != nil || dir != expectedXDG {
		t.Errorf("expected %s from XDG_CACHE_HOME, got %s (err: %v)", expectedXDG, dir, err)
	}
	t.Setenv("XDG_CACHE_HOME", "")

	// 4. Fallback to user home directory
	homeDir := filepath.Join(tempDir, "home")
	_ = os.MkdirAll(homeDir, 0o755)
	oldHomeFunc := userHomeDirFunc
	defer func() { userHomeDirFunc = oldHomeFunc }()
	userHomeDirFunc = func() (string, error) {
		return homeDir, nil
	}
	dir, err = ResolveCacheDir("")
	expectedHome := filepath.Join(homeDir, ".cache", "microfat")
	if err != nil || dir != expectedHome {
		t.Errorf("expected %s from user home, got %s (err: %v)", expectedHome, dir, err)
	}

	// 5. Fallback when userHomeDirFunc fails
	userHomeDirFunc = func() (string, error) {
		return "", errors.New("no home")
	}
	dir, err = ResolveCacheDir("")
	if err != nil || dir == "" {
		t.Errorf("expected success with os.TempDir fallback, got %v", err)
	}

	// 6. Error when custom dir cannot be created (e.g. parent is a regular file)
	blockFile := filepath.Join(tempDir, "blocker_file")
	_ = os.WriteFile(blockFile, []byte("data"), 0o600)
	badCustomDir := filepath.Join(blockFile, "sub")
	_, err = ResolveCacheDir(badCustomDir)
	if err == nil {
		t.Errorf("expected error for impossible custom directory")
	}

	// 7. Error when EnvCacheDir cannot be created
	t.Setenv(EnvCacheDir, badCustomDir)
	_, err = ResolveCacheDir("")
	if err == nil {
		t.Errorf("expected error for impossible MICROFAT_CACHE_DIR")
	}
}

const (
	testPerm0777   = 0o777
	testPerm0750   = 0o750
	testPerm0700   = 0o700
	testPerm0600   = 0o600
	testForeignUID = 99999
)

type mockFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	isDir   bool
	sys     any
}

func (m mockFileInfo) Name() string       { return m.name }
func (m mockFileInfo) Size() int64        { return m.size }
func (m mockFileInfo) Mode() os.FileMode  { return m.mode }
func (m mockFileInfo) ModTime() time.Time { return m.modTime }
func (m mockFileInfo) IsDir() bool        { return m.isDir }
func (m mockFileInfo) Sys() any           { return m.sys }

//revive:disable-next-line:cyclomatic Keep explicit ownership, symlink and permission attack fixtures together with their restoration hooks.
func TestResolveCacheDir_SecurityValidation(t *testing.T) {
	origOpen := openDirFunc
	origClose := closeDirFunc
	origFstat := fstatDirFunc
	origFchmod := fchmodDirFunc
	origGeteuid := geteuidFunc
	origHome := userHomeDirFunc
	defer func() {
		openDirFunc = origOpen
		closeDirFunc = origClose
		fstatDirFunc = origFstat
		fchmodDirFunc = origFchmod
		geteuidFunc = origGeteuid
		userHomeDirFunc = origHome
	}()

	t.Run("explicit customDir with permissive permissions fails fast without chmod", func(t *testing.T) {
		tempDir := t.TempDir()
		insecureDir := filepath.Join(tempDir, "insecure_custom")
		require.NoError(t, os.MkdirAll(insecureDir, testPerm0777), "mkdir failed")
		require.NoError(t, os.Chmod(insecureDir, testPerm0777), "chmod failed")

		_, err := ResolveCacheDir(insecureDir)
		require.Error(t, err, "expected error for insecure customDir, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}

		// Invariant: explicit paths must fail fast without attempting to chmod
		fi, statErr := os.Lstat(insecureDir)
		if statErr != nil {
			t.Fatalf("lstat failed: %v", statErr)
		}
		if fi.Mode().Perm() != testPerm0777 {
			t.Fatalf("expected permissions to remain 0777, got %04o", fi.Mode().Perm())
		}
	})

	t.Run("explicit customDir as symlink fails fast", func(t *testing.T) {
		tempDir := t.TempDir()
		targetDir := filepath.Join(tempDir, "symlink_target")
		require.NoError(t, os.MkdirAll(targetDir, testPerm0700), "mkdir failed")
		symlinkDir := filepath.Join(tempDir, "symlink_custom")
		require.NoError(t, os.Symlink(targetDir, symlinkDir), "symlink failed")

		_, err := ResolveCacheDir(symlinkDir)
		require.Error(t, err, "expected error for symlink customDir, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}
	})

	t.Run("explicit customDir with foreign UID fails fast", func(t *testing.T) {
		tempDir := t.TempDir()
		validDir := filepath.Join(tempDir, "foreign_custom")
		require.NoError(t, os.MkdirAll(validDir, testPerm0700), "mkdir failed")

		geteuidFunc = func() int { return testForeignUID }
		defer func() { geteuidFunc = origGeteuid }()

		_, err := ResolveCacheDir(validDir)
		require.Error(t, err, "expected error for foreign UID, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}
	})

	t.Run("explicit customDir with 0700 and 0750 succeeds", func(t *testing.T) {
		tempDir := t.TempDir()

		dir700 := filepath.Join(tempDir, "cache_700")
		require.NoError(t, os.MkdirAll(dir700, testPerm0700), "mkdir failed")
		res, err := ResolveCacheDir(dir700)
		if err != nil || res != dir700 {
			t.Fatalf("expected %s, got %s (err: %v)", dir700, res, err)
		}

		dir750 := filepath.Join(tempDir, "cache_750")
		require.NoError(t, os.MkdirAll(dir750, testPerm0750), "mkdir failed")
		require.NoError(t, os.Chmod(dir750, testPerm0750), "chmod failed")
		res, err = ResolveCacheDir(dir750)
		if err != nil || res != dir750 {
			t.Fatalf("expected %s, got %s (err: %v)", dir750, res, err)
		}
	})

	t.Run("explicit MICROFAT_CACHE_DIR fails fast on insecure dir and symlink", func(t *testing.T) {
		tempDir := t.TempDir()
		insecureDir := filepath.Join(tempDir, "insecure_env")
		require.NoError(t, os.MkdirAll(insecureDir, testPerm0777), "mkdir failed")
		require.NoError(t, os.Chmod(insecureDir, testPerm0777), "chmod failed")

		t.Setenv(EnvCacheDir, insecureDir)
		_, err := ResolveCacheDir("")
		require.Error(t, err, "expected error for insecure MICROFAT_CACHE_DIR, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}

		// Check symlink rejection via env
		symlinkDir := filepath.Join(tempDir, "symlink_env")
		targetDir := filepath.Join(tempDir, "target_env")
		require.NoError(t, os.MkdirAll(targetDir, testPerm0700), "mkdir failed")
		require.NoError(t, os.Symlink(targetDir, symlinkDir), "symlink failed")

		t.Setenv(EnvCacheDir, symlinkDir)
		_, err = ResolveCacheDir("")
		require.Error(t, err, "expected error for symlink MICROFAT_CACHE_DIR, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}
	})

	t.Run("discovery cascade tightens permissions to 0700 on own directory", func(t *testing.T) {
		tempDir := t.TempDir()
		xdgDir := filepath.Join(tempDir, "xdg_tighten")
		cacheDir := filepath.Join(xdgDir, "microfat")
		require.NoError(t, os.MkdirAll(cacheDir, testPerm0777), "mkdir failed")
		require.NoError(t, os.Chmod(cacheDir, testPerm0777), "chmod failed")

		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", xdgDir)

		res, err := ResolveCacheDir("")
		if err != nil || res != cacheDir {
			t.Fatalf("expected %s, got %s (err: %v)", cacheDir, res, err)
		}

		fi, statErr := os.Lstat(cacheDir)
		if statErr != nil {
			t.Fatalf("lstat failed: %v", statErr)
		}
		if fi.Mode().Perm() != testPerm0700 {
			t.Fatalf("expected tightened mode 0700, got %04o", fi.Mode().Perm())
		}
	})

	t.Run("discovery cascade accepts 0750 without modification", func(t *testing.T) {
		tempDir := t.TempDir()
		xdgDir := filepath.Join(tempDir, "xdg_750")
		cacheDir := filepath.Join(xdgDir, "microfat")
		require.NoError(t, os.MkdirAll(cacheDir, testPerm0750), "mkdir failed")
		require.NoError(t, os.Chmod(cacheDir, testPerm0750), "chmod failed")

		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", xdgDir)

		res, err := ResolveCacheDir("")
		if err != nil || res != cacheDir {
			t.Fatalf("expected %s, got %s (err: %v)", cacheDir, res, err)
		}

		fi, statErr := os.Lstat(cacheDir)
		if statErr != nil {
			t.Fatalf("lstat failed: %v", statErr)
		}
		if fi.Mode().Perm() != testPerm0750 {
			t.Fatalf("expected mode 0750 preserved, got %04o", fi.Mode().Perm())
		}
	})

	t.Run("discovery cascade falls through if candidate is a symlink", func(t *testing.T) {
		tempDir := t.TempDir()
		xdgDir := filepath.Join(tempDir, "xdg_symlink")
		require.NoError(t, os.MkdirAll(xdgDir, testPerm0700), "mkdir failed")
		fakeTarget := filepath.Join(tempDir, "fake_target")
		require.NoError(t, os.MkdirAll(fakeTarget, testPerm0700), "mkdir failed")
		require.NoError(t, os.Symlink(fakeTarget, filepath.Join(xdgDir, "microfat")), "symlink failed")

		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", xdgDir)
		t.Setenv("TMPDIR", tempDir)

		res, err := ResolveCacheDir("")
		require.NoError(t, err, "expected fallback to succeed, got")
		expectedFallback := filepath.Join(tempDir, fmt.Sprintf(".microfat-%d", os.Geteuid()))
		if res != expectedFallback {
			t.Fatalf("expected fallback to %s, got %s", expectedFallback, res)
		}
	})

	t.Run("discovery cascade falls through if candidate is foreign-owned", func(t *testing.T) {
		tempDir := t.TempDir()
		xdgDir := filepath.Join(tempDir, "xdg_foreign")
		xdgMicrofat := filepath.Join(xdgDir, "microfat")
		require.NoError(t, os.MkdirAll(xdgMicrofat, testPerm0700), "mkdir failed")

		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", xdgDir)
		t.Setenv("TMPDIR", tempDir)

		// Inject openDirFunc and fstatDirFunc to simulate foreign UID specifically on xdgMicrofat
		activeFDs := make(map[int]string)
		var mu sync.Mutex
		openDirFunc = func(name string) (int, error) {
			fd, err := origOpen(name)
			if err == nil {
				mu.Lock()
				activeFDs[fd] = name
				mu.Unlock()
			}
			return fd, err
		}
		closeDirFunc = func(fd int) error {
			mu.Lock()
			delete(activeFDs, fd)
			mu.Unlock()
			return origClose(fd)
		}
		fstatDirFunc = func(fd int, stat *unix.Stat_t) error {
			if err := origFstat(fd, stat); err != nil {
				return err
			}
			mu.Lock()
			p := activeFDs[fd]
			mu.Unlock()
			if p == xdgMicrofat {
				stat.Uid = uint32(os.Geteuid() + 1000)
			}
			return nil
		}
		defer func() {
			openDirFunc = origOpen
			closeDirFunc = origClose
			fstatDirFunc = origFstat
		}()

		res, err := ResolveCacheDir("")
		require.NoError(t, err, "expected fallback to succeed, got")
		expectedFallback := filepath.Join(tempDir, fmt.Sprintf(".microfat-%d", os.Geteuid()))
		if res != expectedFallback {
			t.Fatalf("expected fallback to %s, got %s", expectedFallback, res)
		}
	})

	t.Run("discovery cascade falls through if chmod fails", func(t *testing.T) {
		tempDir := t.TempDir()
		xdgDir := filepath.Join(tempDir, "xdg_chmod_fail")
		xdgMicrofat := filepath.Join(xdgDir, "microfat")
		require.NoError(t, os.MkdirAll(xdgMicrofat, testPerm0777), "mkdir failed")
		require.NoError(t, os.Chmod(xdgMicrofat, testPerm0777), "chmod failed")

		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", xdgDir)
		t.Setenv("TMPDIR", tempDir)

		activeFDs := make(map[int]string)
		var mu sync.Mutex
		openDirFunc = func(name string) (int, error) {
			fd, err := origOpen(name)
			if err == nil {
				mu.Lock()
				activeFDs[fd] = name
				mu.Unlock()
			}
			return fd, err
		}
		closeDirFunc = func(fd int) error {
			mu.Lock()
			delete(activeFDs, fd)
			mu.Unlock()
			return origClose(fd)
		}
		fchmodDirFunc = func(fd int, mode uint32) error {
			mu.Lock()
			p := activeFDs[fd]
			mu.Unlock()
			if p == xdgMicrofat {
				return errors.New("simulated chmod failure")
			}
			return origFchmod(fd, mode)
		}
		defer func() {
			openDirFunc = origOpen
			closeDirFunc = origClose
			fchmodDirFunc = origFchmod
		}()

		res, err := ResolveCacheDir("")
		require.NoError(t, err, "expected fallback to succeed, got")
		expectedFallback := filepath.Join(tempDir, fmt.Sprintf(".microfat-%d", os.Geteuid()))
		if res != expectedFallback {
			t.Fatalf("expected fallback to %s, got %s", expectedFallback, res)
		}
	})

	t.Run("discovery cascade returns ErrCacheInit when all candidates fail", func(t *testing.T) {
		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", "")
		userHomeDirFunc = func() (string, error) {
			return "", errors.New("no home")
		}

		// Simulate foreign UID for everything
		geteuidFunc = func() int { return testForeignUID }

		_, err := ResolveCacheDir("")
		require.Error(t, err, "expected error when all candidates fail, got nil")
		if !errors.Is(err, ErrCacheInit) {
			t.Fatalf("expected ErrCacheInit, got: %v", err)
		}
	})
}

func TestResolveCacheDir_NoExecMountDetection(t *testing.T) {
	origFstatfs := fstatfsDirFunc
	origOpen := openDirFunc
	origClose := closeDirFunc
	defer func() {
		fstatfsDirFunc = origFstatfs
		openDirFunc = origOpen
		closeDirFunc = origClose
	}()

	tempDir := t.TempDir()
	noExecCustom := filepath.Join(tempDir, "noexec_custom")
	noExecEnv := filepath.Join(tempDir, "noexec_env")
	xdgRoot := filepath.Join(tempDir, "xdg_noexec")
	noExecXDG := filepath.Join(xdgRoot, "microfat")
	execTmpRoot := filepath.Join(tempDir, "exec_tmp")
	for _, d := range []string{noExecCustom, noExecEnv, execTmpRoot} {
		require.NoError(t, os.MkdirAll(d, testPerm0700))
	}
	require.NoError(t, os.MkdirAll(noExecXDG, testPerm0777))
	require.NoError(t, os.Chmod(noExecXDG, testPerm0777))

	activeFDs := make(map[int]string)
	var mu sync.Mutex
	openDirFunc = func(name string) (int, error) {
		fd, err := origOpen(name)
		if err == nil {
			mu.Lock()
			activeFDs[fd] = name
			mu.Unlock()
		}
		return fd, err
	}
	closeDirFunc = func(fd int) error {
		mu.Lock()
		delete(activeFDs, fd)
		mu.Unlock()
		return origClose(fd)
	}
	noExecAll := false
	fstatfsErr := false
	fstatfsDirFunc = func(fd int, buf *unix.Statfs_t) error {
		if fstatfsErr {
			return errors.New("simulated fstatfs error")
		}
		mu.Lock()
		p := activeFDs[fd]
		mu.Unlock()
		if noExecAll || p == noExecCustom || p == noExecEnv || p == noExecXDG {
			buf.Flags = unix.ST_NOEXEC
		} else {
			buf.Flags = 0
		}
		return nil
	}

	// 1. Explicit customDir fails with ErrCacheDirNoExec.
	_, err := ResolveCacheDir(noExecCustom)
	require.ErrorIs(t, err, ErrCacheDirNoExec)
	require.Contains(t, err.Error(), "cannot execute binaries")

	// 2. Explicit ResolveExistingCacheDir fails with ErrCacheDirNoExec too.
	_, err = ResolveExistingCacheDir(noExecCustom)
	require.ErrorIs(t, err, ErrCacheDirNoExec)

	// 3. Explicit MICROFAT_CACHE_DIR fails with ErrCacheDirNoExec.
	t.Setenv(EnvCacheDir, noExecEnv)
	_, err = ResolveCacheDir("")
	require.ErrorIs(t, err, ErrCacheDirNoExec)
	require.Contains(t, err.Error(), "cannot execute binaries")

	// 4. Explicit insecure dir still fails with ErrInsecureCacheDir before mount check.
	require.NoError(t, os.Chmod(noExecEnv, testPerm0777))
	_, err = ResolveCacheDir("")
	require.ErrorIs(t, err, ErrInsecureCacheDir)

	// 5. Cascade skips noexec XDG candidate without mutating its permissions, uses exec TMPDIR.
	t.Setenv(EnvCacheDir, "")
	t.Setenv("XDG_CACHE_HOME", xdgRoot)
	t.Setenv("TMPDIR", execTmpRoot)
	resolved, err := ResolveCacheDir("")
	require.NoError(t, err)
	expectedFallback := filepath.Join(execTmpRoot, fmt.Sprintf(".microfat-%d", os.Geteuid()))
	require.Equal(t, expectedFallback, resolved)

	fi, statErr := os.Lstat(noExecXDG)
	require.NoError(t, statErr)
	require.Equal(t, os.FileMode(testPerm0777), fi.Mode().Perm(), "noexec cascade skip must not mutate permissions")

	// 6. All candidates noexec surfaces both ErrCacheInit and ErrCacheDirNoExec.
	noExecAll = true
	_, err = ResolveCacheDir("")
	require.ErrorIs(t, err, ErrCacheInit)
	require.ErrorIs(t, err, ErrCacheDirNoExec)

	// 7. fstatfs failure is non-fatal so restricted sandboxes do not false-fail.
	noExecAll = false
	fstatfsErr = true
	resolvedAfterErr, err := ResolveCacheDir(noExecCustom)
	require.NoError(t, err)
	require.Equal(t, noExecCustom, resolvedAfterErr)
}

func TestValidateCacheDirSecurity(t *testing.T) {
	origOpen := openDirFunc
	origFstat := fstatDirFunc
	origFchmod := fchmodDirFunc
	origGeteuid := geteuidFunc
	defer func() {
		openDirFunc = origOpen
		fstatDirFunc = origFstat
		fchmodDirFunc = origFchmod
		geteuidFunc = origGeteuid
	}()

	tempDir := t.TempDir()

	t.Run("non-existent directory", func(t *testing.T) {
		err := validateCacheDirSecurity(filepath.Join(tempDir, "does_not_exist"))
		require.Error(t, err, "expected error, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}
	})

	t.Run("regular file instead of directory", func(t *testing.T) {
		filePath := filepath.Join(tempDir, "regular_file")
		require.NoError(t, os.WriteFile(filePath, []byte("data"), testPerm0600), "write file failed")
		err := validateCacheDirSecurity(filePath)
		require.Error(t, err, "expected error, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}
		if !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("expected 'not a directory' in error: %v", err)
		}
	})

	t.Run("symlink to directory", func(t *testing.T) {
		target := filepath.Join(tempDir, "sym_target")
		require.NoError(t, os.MkdirAll(target, testPerm0700), "mkdir failed")
		link := filepath.Join(tempDir, "sym_link")
		require.NoError(t, os.Symlink(target, link), "symlink failed")
		err := validateCacheDirSecurity(link)
		require.Error(t, err, "expected error, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}
		if !strings.Contains(err.Error(), "cannot be a symlink") {
			t.Fatalf("expected 'cannot be a symlink' in error: %v", err)
		}
	})

	t.Run("symlink to directory with trailing slash", func(t *testing.T) {
		target := filepath.Join(tempDir, "sym_target_slash")
		require.NoError(t, os.MkdirAll(target, testPerm0700), "mkdir failed")
		link := filepath.Join(tempDir, "sym_link_slash")
		require.NoError(t, os.Symlink(target, link), "symlink failed")
		err := validateCacheDirSecurity(link + "/")
		require.Error(t, err, "expected error, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}
		if !strings.Contains(err.Error(), "cannot be a symlink") {
			t.Fatalf("expected 'cannot be a symlink' in error: %v", err)
		}
	})

	t.Run("fstat failure", func(t *testing.T) {
		fstatDirFunc = func(fd int, stat *unix.Stat_t) error {
			return errors.New("simulated fstat failure")
		}
		defer func() { fstatDirFunc = origFstat }()
		err := validateCacheDirSecurity(tempDir)
		require.Error(t, err, "expected error, got nil")
		if !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir, got: %v", err)
		}
		if !strings.Contains(err.Error(), "unable to fstat cache directory descriptor") {
			t.Fatalf("expected 'unable to fstat cache directory descriptor' in error: %v", err)
		}
	})

	t.Run("valid 0700 and 0750 directories", func(t *testing.T) {
		dir700 := filepath.Join(tempDir, "valid_700")
		require.NoError(t, os.MkdirAll(dir700, testPerm0700), "mkdir failed")
		require.NoError(t, validateCacheDirSecurity(dir700), "expected valid 0700 directory, got err")

		dir750 := filepath.Join(tempDir, "valid_750")
		require.NoError(t, os.MkdirAll(dir750, testPerm0750), "mkdir failed")
		require.NoError(t, os.Chmod(dir750, testPerm0750), "chmod failed")
		require.NoError(t, validateCacheDirSecurity(dir750), "expected valid 0750 directory, got err")
	})

	t.Run("open generic failure", func(t *testing.T) {
		openDirFunc = func(string) (int, error) {
			return -1, errors.New("simulated open permission denied")
		}
		defer func() { openDirFunc = origOpen }()
		err := validateCacheDirSecurity(tempDir)
		if err == nil || !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir on generic open failure, got: %v", err)
		}
	})

	t.Run("negative euid", func(t *testing.T) {
		geteuidFunc = func() int { return -1 }
		defer func() { geteuidFunc = origGeteuid }()
		err := validateCacheDirSecurity(tempDir)
		if err == nil || !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir on negative euid, got: %v", err)
		}
	})

	t.Run("remediate fstat failure after chmod", func(t *testing.T) {
		insecureDir := filepath.Join(tempDir, "remed_fstat_fail")
		require.NoError(t, os.MkdirAll(insecureDir, testPerm0777), "mkdir failed")
		_ = os.Chmod(insecureDir, testPerm0777)

		callCount := 0
		fstatDirFunc = func(fd int, stat *unix.Stat_t) error {
			callCount++
			if callCount == 1 {
				return origFstat(fd, stat)
			}
			return errors.New("simulated post-chmod fstat failure")
		}
		defer func() { fstatDirFunc = origFstat }()

		_, err := OpenAndValidateCacheDirFD(insecureDir, true)
		if err == nil || !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir on post-chmod fstat failure, got: %v", err)
		}
	})

	t.Run("remediate chmod leaves write bits", func(t *testing.T) {
		insecureDir := filepath.Join(tempDir, "remed_still_insecure")
		require.NoError(t, os.MkdirAll(insecureDir, testPerm0777), "mkdir failed")
		_ = os.Chmod(insecureDir, testPerm0777)

		fchmodDirFunc = func(int, uint32) error {
			return nil // simulate fchmod returned success without actually changing mode
		}
		defer func() { fchmodDirFunc = origFchmod }()

		_, err := OpenAndValidateCacheDirFD(insecureDir, true)
		if err == nil || !errors.Is(err, ErrInsecureCacheDir) {
			t.Fatalf("expected ErrInsecureCacheDir when write bits remain, got: %v", err)
		}
	})
}

func TestIsDirOwnedByCurrentUID(t *testing.T) {
	tempDir := t.TempDir()
	fi, err := os.Lstat(tempDir)
	if err != nil {
		t.Fatalf("lstat failed: %v", err)
	}
	if !isDirOwnedByCurrentUID(fi) {
		t.Fatalf("expected tempDir to be owned by current UID")
	}

	fakeFI := mockFileInfo{name: "fake", isDir: true, sys: nil}
	if isDirOwnedByCurrentUID(fakeFI) {
		t.Fatalf("expected fakeFI without Stat_t to return false")
	}

	origGeteuid := geteuidFunc
	defer func() { geteuidFunc = origGeteuid }()
	geteuidFunc = func() int { return -1 }
	if isDirOwnedByCurrentUID(fi) {
		t.Fatalf("expected negative euid to return false")
	}
}

func TestFormatEmptyCompressionDefaultsToZstd(t *testing.T) {
	t.Parallel()

	buf := bytes.NewBuffer(make([]byte, 1024))
	originalIdx := &Index{
		AppName:     "legacy-app",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: 1724540000,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           200,
				CompressedSize:   300,
				UncompressedSize: 800,
				SHA256:           testSHA256Sample,
				Compression:      "", // legacy empty compression
			},
		},
	}

	written, err := WriteIndexAndTrailer(buf, originalIdx, 1024)
	if err != nil {
		t.Fatalf("WriteIndexAndTrailer failed: %v", err)
	}

	reader := bytes.NewReader(buf.Bytes())
	idx, err := ReadTrailerAndIndex(reader, 1024+written)
	if err != nil {
		t.Fatalf("ReadTrailerAndIndex failed: %v", err)
	}

	if len(idx.Variants) != 1 {
		t.Fatalf("expected 1 variant, got %d", len(idx.Variants))
	}
	if idx.Variants[0].Compression != testCompression {
		t.Errorf("expected empty compression to default to 'zstd', got %q", idx.Variants[0].Compression)
	}
}

func TestFormatVersion1RemovedAndRejected(t *testing.T) {
	t.Parallel()

	legacyIdx := &Index{
		Version:     FormatVersion1,
		AppName:     "json-legacy-app",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: 1724541234,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           200,
				CompressedSize:   300,
				UncompressedSize: 800,
				SHA256:           testSHA256Sample,
				Compression:      "lz4",
			},
		},
	}

	t.Run("WriteIndexAndTrailerWithVersion rejects FormatVersion1", func(t *testing.T) {
		t.Parallel()
		buf := bytes.NewBuffer(make([]byte, 1024))
		_, err := WriteIndexAndTrailerWithVersion(buf, legacyIdx, 1024, FormatVersion1)
		require.ErrorIs(t, err, ErrUnsupportedVersion)
		require.ErrorContains(t, err, "Format v1 was removed in v0.4.0; use Format v2")
	})

	t.Run("WriteIndexAndTrailer rejects Index with FormatVersion1", func(t *testing.T) {
		t.Parallel()
		buf := bytes.NewBuffer(make([]byte, 1024))
		idxCopy := *legacyIdx
		_, err := WriteIndexAndTrailer(buf, &idxCopy, 1024)
		require.ErrorIs(t, err, ErrUnsupportedVersion)
		require.ErrorContains(t, err, "Format v1 was removed in v0.4.0; use Format v2")
	})

	t.Run("ValidateBounds rejects FormatVersion1 and unknown versions", func(t *testing.T) {
		t.Parallel()
		err := legacyIdx.ValidateBounds(1024)
		require.ErrorIs(t, err, ErrUnsupportedVersion)
		require.ErrorContains(t, err, "Format v1 was removed in v0.4.0; use Format v2")

		unknownIdx := *legacyIdx
		unknownIdx.Version = 99
		err = unknownIdx.ValidateBounds(1024)
		require.ErrorIs(t, err, ErrUnsupportedVersion)
		require.ErrorContains(t, err, "got version 99")
	})

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{
			name: "compact_json_index",
			raw: `{"version":1,"app_name":"legacy","os":"linux","arch":"amd64","created_unix":1724541234,` +
				`"variants":[{"level":"v1","offset":200,"compressed_size":300,"uncompressed_size":800,` +
				`"sha256":"` + testSHA256Sample + `","compression":"zstd"}]}`,
		},
		{
			name: "whitespace_prefixed_json_index",
			raw:  " \n\t\r{\"version\":1,\"os\":\"linux\",\"arch\":\"amd64\",\"variants\":[]}",
		},
	} {
		t.Run("ReadTrailerAndIndex_rejects_"+tc.name, func(t *testing.T) {
			t.Parallel()
			const indexOffset = 1024
			buf := bytes.NewBuffer(make([]byte, indexOffset))
			jsonBytes := []byte(tc.raw)
			buf.Write(jsonBytes)
			sum := sha256.Sum256(jsonBytes)
			var trailer [TrailerSize]byte
			binary.LittleEndian.PutUint64(trailer[0:OffsetLen], indexOffset)
			binary.LittleEndian.PutUint64(trailer[OffsetLen:OffsetLen*2], uint64(len(jsonBytes)))
			copy(trailer[OffsetLen*2:OffsetLen*2+HashLen], sum[:])
			copy(trailer[OffsetLen*2+HashLen:], []byte(MagicString))
			buf.Write(trailer[:])

			parsed, err := ReadTrailerAndIndex(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
			require.Nil(t, parsed)
			require.ErrorIs(t, err, ErrUnsupportedVersion)
			require.ErrorContains(t, err, "re-package with Format v2 using 'microfat pack'")
		})
	}
}

func TestFormatVersion2BinaryRoundTrip(t *testing.T) {
	t.Parallel()

	buf := bytes.NewBuffer(make([]byte, 1024))
	originalIdx := &Index{
		Version:     FormatVersion2,
		AppName:     "binary-v2-app",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: 1724545678,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           200,
				CompressedSize:   300,
				UncompressedSize: 800,
				SHA256:           testSHA256Sample,
				Compression:      codec.AlgorithmNone,
			},
			{
				Level:            "v4",
				Offset:           500,
				CompressedSize:   400,
				UncompressedSize: 950,
				SHA256:           testSHA256Sample2,
				Compression:      testCompression,
			},
		},
	}

	writtenBytes, err := WriteIndexAndTrailerWithVersion(buf, originalIdx, 1024, FormatVersion2)
	if err != nil {
		t.Fatalf("WriteIndexAndTrailerWithVersion(v2) failed: %v", err)
	}

	reader := bytes.NewReader(buf.Bytes())
	readIdx, err := ReadTrailerAndIndex(reader, 1024+writtenBytes)
	if err != nil {
		t.Fatalf("ReadTrailerAndIndex for v2 failed: %v", err)
	}

	if readIdx.Version != FormatVersion2 {
		t.Errorf("expected Version %d, got %d", FormatVersion2, readIdx.Version)
	}
	if readIdx.AppName != originalIdx.AppName {
		t.Errorf("expected AppName %s, got %s", originalIdx.AppName, readIdx.AppName)
	}
	if len(readIdx.Variants) != 2 {
		t.Fatalf("expected 2 variants, got %d", len(readIdx.Variants))
	}
	if readIdx.Variants[0].Compression != codec.AlgorithmNone || readIdx.Variants[1].Compression != defaultCompressionAlgorithm {
		t.Errorf("variant compressions mismatch: %+v", readIdx.Variants)
	}
}

func TestWriteIndexAndTrailerUnsupportedVersion(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	idx := &Index{
		Version:  99,
		TargetOS: testOSLinux,
	}
	_, err := WriteIndexAndTrailerWithVersion(&buf, idx, 100, 99)
	if !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("expected ErrUnsupportedVersion for version 99, got %v", err)
	}
}

func TestMarshalBinaryIndexFieldLimits(t *testing.T) {
	t.Parallel()

	longString := string(make([]byte, 300))
	idxBadOS := &Index{TargetOS: longString}
	if _, err := MarshalBinaryIndex(idxBadOS); err == nil {
		t.Errorf("expected error for oversized TargetOS")
	}

	idxBadLevel := &Index{
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []VariantEntry{
			{Level: longString},
		},
	}
	if _, err := MarshalBinaryIndex(idxBadLevel); err == nil {
		t.Errorf("expected error for oversized Variant.Level")
	}
}

func TestUnmarshalBinaryIndexErrors(t *testing.T) {
	t.Parallel()

	// Short data
	if _, err := UnmarshalBinaryIndex([]byte("short")); !errors.Is(err, ErrTruncatedIndex) {
		t.Errorf("expected ErrTruncatedIndex for short data, got %v", err)
	}

	// Bad magic
	badMagic := make([]byte, 40)
	copy(badMagic, []byte("BADM"))
	if _, err := UnmarshalBinaryIndex(badMagic); !errors.Is(err, ErrInvalidMagic) {
		t.Errorf("expected ErrInvalidMagic for bad magic, got %v", err)
	}

	// Bad version
	badVersion := make([]byte, 40)
	copy(badVersion, []byte(IndexMagicV2))
	binary.LittleEndian.PutUint16(badVersion[4:6], 99)
	if _, err := UnmarshalBinaryIndex(badVersion); !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("expected ErrUnsupportedVersion for version 99, got %v", err)
	}

	// Truncated at various offsets
	goodIdx := &Index{
		Version:     FormatVersion2,
		AppName:     "test",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: 123456,
		Variants: []VariantEntry{
			{Level: "v1", Offset: 100, CompressedSize: 200, UncompressedSize: 300, SHA256: testSHA256Sample, Compression: testCompression},
		},
	}
	goodData, err := MarshalBinaryIndex(goodIdx)
	if err != nil {
		t.Fatalf("MarshalBinaryIndex failed: %v", err)
	}

	for cut := 14; cut < len(goodData)-1; cut++ {
		truncated := goodData[:cut]
		if _, err := UnmarshalBinaryIndex(truncated); !errors.Is(err, ErrTruncatedIndex) {
			t.Errorf("expected ErrTruncatedIndex when cutting at %d, got %v", cut, err)
		}
	}
}

func BenchmarkUnmarshalBinaryIndex(b *testing.B) {
	idx := &Index{
		Version:     FormatVersion2,
		AppName:     "benchmark-demo-service",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: 1724540000,
		Variants: []VariantEntry{
			{
				Level: "v1", Offset: 1000, CompressedSize: 2000000, UncompressedSize: 5000000,
				SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Compression: testCompression,
			},
			{
				Level: "v2", Offset: 2001000, CompressedSize: 2100000, UncompressedSize: 5100000,
				SHA256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", Compression: testCompression,
			},
			{
				Level: "v3", Offset: 4101000, CompressedSize: 2200000, UncompressedSize: 5200000,
				SHA256: "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", Compression: testCompression,
			},
			{
				Level: "v4", Offset: 6301000, CompressedSize: 2300000, UncompressedSize: 5300000,
				SHA256: "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211", Compression: testCompression,
			},
		},
	}
	binBytes, err := MarshalBinaryIndex(idx)
	if err != nil {
		b.Fatalf("MarshalBinaryIndex failed: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		_, err := UnmarshalBinaryIndex(binBytes)
		if err != nil {
			b.Fatalf("UnmarshalBinaryIndex failed: %v", err)
		}
	}
}

func TestEscapeJSONString(t *testing.T) {
	input := "test\b\f\n\r\t\"\\hello\x01world"
	escaped := EscapeJSONString(input)
	hasAll := bytes.Contains([]byte(escaped), []byte(`\b`)) &&
		bytes.Contains([]byte(escaped), []byte(`\n`)) &&
		bytes.Contains([]byte(escaped), []byte(`\u0001`))
	if !hasAll {
		t.Fatalf("unexpected escape string result: %s", escaped)
	}
}

func TestDictionaryBinaryIndexSerialization(t *testing.T) {
	t.Parallel()

	idx := &Index{
		Version:          FormatVersion2,
		AppName:          "dict-test-app",
		TargetOS:         "linux",
		TargetArch:       testArchAMD64,
		CreatedUnix:      1700000000,
		DictionaryOffset: 4096,
		DictionarySize:   110592,
		DictionarySHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		DictionaryID:     0x4D464154,
		Variants: []VariantEntry{
			{
				Level:            "v1",
				Offset:           114688,
				CompressedSize:   10000,
				UncompressedSize: 25000,
				SHA256:           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				Compression:      "zstd",
			},
			{
				Level:            "v3",
				Offset:           124688,
				CompressedSize:   9000,
				UncompressedSize: 26000,
				SHA256:           "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				Compression:      "zstd",
			},
		},
	}

	data, err := MarshalBinaryIndex(idx)
	if err != nil {
		t.Fatalf("MarshalBinaryIndex failed: %v", err)
	}

	decoded, err := UnmarshalBinaryIndex(data)
	if err != nil {
		t.Fatalf("UnmarshalBinaryIndex failed: %v", err)
	}

	if decoded.Version != idx.Version {
		t.Errorf("expected version %d, got %d", idx.Version, decoded.Version)
	}
	if decoded.DictionaryOffset != idx.DictionaryOffset {
		t.Errorf("expected DictOffset %d, got %d", idx.DictionaryOffset, decoded.DictionaryOffset)
	}
	if decoded.DictionarySize != idx.DictionarySize {
		t.Errorf("expected DictSize %d, got %d", idx.DictionarySize, decoded.DictionarySize)
	}
	if decoded.DictionarySHA256 != idx.DictionarySHA256 {
		t.Errorf("expected DictSHA256 %s, got %s", idx.DictionarySHA256, decoded.DictionarySHA256)
	}
	if decoded.DictionaryID != idx.DictionaryID {
		t.Errorf("expected DictID 0x%x, got 0x%x", idx.DictionaryID, decoded.DictionaryID)
	}
	if len(decoded.Variants) != 2 {
		t.Fatalf("expected 2 variants, got %d", len(decoded.Variants))
	}
	if decoded.Variants[0].Level != "v1" || decoded.Variants[1].Level != "v3" {
		t.Errorf("variant levels mismatch: %v", decoded.Variants)
	}
}

func TestDictionaryBoundsValidation(t *testing.T) {
	t.Parallel()

	t.Run("Valid dictionary bounds", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: 1000,
			DictionarySize:   500,
			DictionarySHA256: testSHA256Sample,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 1500, CompressedSize: 500, UncompressedSize: 1000, SHA256: testSHA256Sample},
				{Level: "v2", Offset: 2000, CompressedSize: 500, UncompressedSize: 1000, SHA256: testSHA256Sample},
			},
		}
		if err := idx.ValidateBounds(3000); err != nil {
			t.Fatalf("expected valid bounds, got %v", err)
		}
	})

	t.Run("Negative dictionary offset", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: -10,
			DictionarySize:   500,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 1500, CompressedSize: 500, UncompressedSize: 1000},
			},
		}
		if err := idx.ValidateBounds(3000); !errors.Is(err, ErrInvalidDictionary) {
			t.Fatalf("expected ErrInvalidDictionary for negative offset, got %v", err)
		}
	})

	t.Run("Dictionary extends past index offset", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: 2500,
			DictionarySize:   1000,
			DictionarySHA256: testSHA256Sample,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 1500, CompressedSize: 500, UncompressedSize: 1000, SHA256: testSHA256Sample},
			},
		}
		if err := idx.ValidateBounds(3000); !errors.Is(err, ErrOutOfBounds) {
			t.Fatalf("expected ErrOutOfBounds when dict extends past index, got %v", err)
		}
	})

	t.Run("Variant overlaps with dictionary", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: 1000,
			DictionarySize:   1000,
			DictionarySHA256: testSHA256Sample,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 1500, CompressedSize: 500, UncompressedSize: 1000, SHA256: testSHA256Sample},
			},
		}
		if err := idx.ValidateBounds(3000); !errors.Is(err, ErrOverlappingVariant) {
			t.Fatalf("expected ErrOverlappingVariant when variant overlaps dict, got %v", err)
		}
	})

	t.Run("Negative dictionary size", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: 1000,
			DictionarySize:   -1,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 1500, CompressedSize: 500, UncompressedSize: 1000},
			},
		}
		if err := idx.ValidateBounds(3000); !errors.Is(err, ErrInvalidDictionary) {
			t.Fatalf("expected ErrInvalidDictionary for negative dictionary size, got %v", err)
		}
	})

	t.Run("Max allowed dictionary size boundary", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: 1000,
			DictionarySize:   MaxDictionarySize,
			DictionarySHA256: testSHA256Sample,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 1000 + MaxDictionarySize, CompressedSize: 500, UncompressedSize: 1000, SHA256: testSHA256Sample},
			},
		}
		if err := idx.ValidateBounds(1000 + MaxDictionarySize + 1000); err != nil {
			t.Fatalf("expected valid bounds for exact MaxDictionarySize, got %v", err)
		}
	})

	t.Run("Exceeded MaxDictionarySize boundary", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: 1000,
			DictionarySize:   MaxDictionarySize + 1,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 1000 + MaxDictionarySize + 1000, CompressedSize: 500, UncompressedSize: 1000},
			},
		}
		if err := idx.ValidateBounds(1000 + MaxDictionarySize + 2000); !errors.Is(err, ErrInvalidDictionary) {
			t.Fatalf("expected ErrInvalidDictionary when DictionarySize exceeds MaxDictionarySize, got %v", err)
		}
	})

	t.Run("Extreme oversized dictionary size DoS protection", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: 1000,
			DictionarySize:   500 * 1024 * 1024,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 600 * 1024 * 1024, CompressedSize: 500, UncompressedSize: 1000},
			},
		}
		if err := idx.ValidateBounds(700 * 1024 * 1024); !errors.Is(err, ErrInvalidDictionary) {
			t.Fatalf("expected ErrInvalidDictionary for massive dictionary size, got %v", err)
		}
	})

	t.Run("Oversized DictionarySHA256 limit error", func(t *testing.T) {
		t.Parallel()
		longSHA := strings.Repeat("A", 300)
		idx := &Index{
			Version:          FormatVersion2,
			DictionarySHA256: longSHA,
		}
		if _, err := MarshalBinaryIndex(idx); err == nil {
			t.Fatalf("expected error for oversized DictionarySHA256")
		}
	})
}

func TestValidateBounds_IntegerOverflow(t *testing.T) {
	t.Parallel()

	t.Run("Variant offset near MaxInt64 overflowing addition", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersion2,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{
					Level:            "v1",
					Offset:           math.MaxInt64 - 100,
					CompressedSize:   200,
					UncompressedSize: 1000,
				},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrOutOfBounds) {
			t.Fatalf("expected ErrOutOfBounds for near-MaxInt64 offset, got %v", err)
		}
	})

	t.Run("Variant compressed size near MaxInt64 overflowing addition", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersion2,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{
					Level:            "v1",
					Offset:           100,
					CompressedSize:   math.MaxInt64 - 50,
					UncompressedSize: 1000,
				},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrOutOfBounds) {
			t.Fatalf("expected ErrOutOfBounds for near-MaxInt64 compressed size, got %v", err)
		}
	})

	t.Run("Dictionary offset near MaxInt64 overflowing addition", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: math.MaxInt64 - 50,
			DictionarySize:   100,
			DictionarySHA256: testSHA256Sample,
			Variants: []VariantEntry{
				{
					Level:            "v1",
					Offset:           200,
					CompressedSize:   300,
					UncompressedSize: 1000,
					SHA256:           testSHA256Sample,
				},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrOutOfBounds) {
			t.Fatalf("expected ErrOutOfBounds for near-MaxInt64 dictionary offset, got %v", err)
		}
	})

	t.Run("Negative index offset", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersion2,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{
					Level:            "v1",
					Offset:           100,
					CompressedSize:   200,
					UncompressedSize: 1000,
				},
			},
		}
		err := idx.ValidateBounds(-500)
		if !errors.Is(err, ErrOutOfBounds) {
			t.Fatalf("expected ErrOutOfBounds for negative index offset, got %v", err)
		}
	})

	t.Run("ReadTrailerAndIndex with overflowing trailer offset check", func(t *testing.T) {
		t.Parallel()
		// Construct full file buffer where indexOffset is near MaxInt64
		fileBuf := make([]byte, TrailerSize+1000)
		trailerBuf := fileBuf[1000:]
		binary.LittleEndian.PutUint64(trailerBuf[0:OffsetLen], uint64(math.MaxInt64-100))
		binary.LittleEndian.PutUint64(trailerBuf[OffsetLen:OffsetLen+SizeLen], 200)
		copy(trailerBuf[TrailerSize-MagicLen:], []byte(MagicString))

		totalSize := int64(len(fileBuf))
		_, err := ReadTrailerAndIndex(bytes.NewReader(fileBuf), totalSize)
		if !errors.Is(err, ErrInvalidIndexOffset) {
			t.Fatalf("expected ErrInvalidIndexOffset for extreme indexOffset, got %v", err)
		}
	})

	t.Run("ReadTrailerAndIndex with mismatched index size vs trailer boundary", func(t *testing.T) {
		t.Parallel()
		fileBuf := make([]byte, TrailerSize+1000)
		trailerBuf := fileBuf[1000:]
		// trailerOffset = 1000; set indexOffset = 200, indexSize = 900 (200 + 900 = 1100 != 1000)
		binary.LittleEndian.PutUint64(trailerBuf[0:OffsetLen], 200)
		binary.LittleEndian.PutUint64(trailerBuf[OffsetLen:OffsetLen+SizeLen], 900)
		copy(trailerBuf[TrailerSize-MagicLen:], []byte(MagicString))

		totalSize := int64(len(fileBuf))
		_, err := ReadTrailerAndIndex(bytes.NewReader(fileBuf), totalSize)
		if !errors.Is(err, ErrInvalidIndexSize) {
			t.Fatalf("expected ErrInvalidIndexSize for boundary mismatch, got %v", err)
		}
	})
}

func TestValidateChecksum(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{
			name:     "empty string allowed for optional fields",
			input:    "",
			expected: true,
		},
		{
			name:     "valid lowercase 64 hex characters",
			input:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			expected: true,
		},
		{
			name:     "valid uppercase 64 hex characters",
			input:    "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			expected: true,
		},
		{
			name:     "valid mixed-case 64 hex characters",
			input:    "0123456789aBcDeF0123456789AbCdEf0123456789aBcDeF0123456789AbCdEf",
			expected: true,
		},
		{
			name:     "single character hex string rejected",
			input:    "a",
			expected: false,
		},
		{
			name:     "truncated 63 hex characters rejected",
			input:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			expected: false,
		},
		{
			name:     "oversized 65 hex characters rejected",
			input:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
			expected: false,
		},
		{
			name:     "64 characters containing invalid character g",
			input:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
			expected: false,
		},
		{
			name:     "64 characters containing path traversal characters",
			input:    "../../../../tmp/malicious_payload_with_enough_padding_to_reach_64",
			expected: false,
		},
		{
			name:     "64 characters containing control or punctuation characters",
			input:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde-",
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ValidateChecksum(tc.input)
			if got != tc.expected {
				t.Fatalf("ValidateChecksum(%q) = %v, expected %v", tc.input, got, tc.expected)
			}
		})
	}
}

func TestNormalizeVariant(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    string
		expected string
	}{
		{input: "", expected: "v1"},
		{input: "  ", expected: "v1"},
		{input: "v1", expected: "v1"},
		{input: "v2", expected: "v2"},
		{input: "v3", expected: "v3"},
		{input: "v4", expected: "v4"},
		{input: "V3", expected: "v3"},
		{input: "  v3  ", expected: "v3"},
		{input: "3", expected: "v3"},
		{input: "amd64_v1", expected: "v1"},
		{input: "amd64_v3", expected: "v3"},
		{input: "linux_amd64_v3", expected: "v3"},
		{input: "darwin_amd64_v2", expected: "v2"},
		{input: "windows_amd64_v4", expected: "v4"},
		{input: "x86_64_v3", expected: "v3"},
		{input: "arm64_v8.0", expected: testLevelV80},
		{input: "arm64-v8.2", expected: "v8.2"},
		{input: "aarch64_v9.0", expected: "v9.0"},
		{input: "aarch64-v8.0", expected: testLevelV80},
		{input: "8.0", expected: testLevelV80},
		{input: "v8.0", expected: testLevelV80},
		{input: "v9.5", expected: "v9.5"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Parallel()
			actual := NormalizeVariant(tt.input)
			if actual != tt.expected {
				t.Errorf("NormalizeVariant(%q) = %q; want %q", tt.input, actual, tt.expected)
			}
		})
	}
}

func TestFindVariant_NormalizedMatching(t *testing.T) {
	t.Parallel()

	idx := &Index{
		Version: FormatVersionCurrent,
		Variants: []VariantEntry{
			{Level: "v1", Offset: 100, CompressedSize: 100, UncompressedSize: 200},
			{Level: "v3", Offset: 200, CompressedSize: 100, UncompressedSize: 200},
		},
	}

	tests := []struct {
		query       string
		shouldFind  bool
		expectedLvl string
	}{
		{query: "v1", shouldFind: true, expectedLvl: "v1"},
		{query: "amd64_v1", shouldFind: true, expectedLvl: "v1"},
		{query: "AMD64_V3", shouldFind: true, expectedLvl: "v3"},
		{query: "linux_amd64_v3", shouldFind: true, expectedLvl: "v3"},
		{query: "3", shouldFind: true, expectedLvl: "v3"},
		{query: "v2", shouldFind: false, expectedLvl: ""},
		{query: "v4", shouldFind: false, expectedLvl: ""},
	}

	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			t.Parallel()
			entry, found := idx.FindVariant(tt.query)
			if found != tt.shouldFind {
				t.Fatalf("FindVariant(%q) found = %v; want %v", tt.query, found, tt.shouldFind)
			}
			if found && entry.Level != tt.expectedLvl {
				t.Errorf("FindVariant(%q).Level = %q; want %q", tt.query, entry.Level, tt.expectedLvl)
			}
		})
	}
}

func TestValidateBounds_VariantValidation(t *testing.T) {
	t.Parallel()

	t.Run("Empty variants slice returns ErrNoVariantsSpecified", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:  FormatVersionCurrent,
			Variants: []VariantEntry{},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrNoVariantsSpecified) {
			t.Fatalf("expected ErrNoVariantsSpecified, got %v", err)
		}
	})

	t.Run("Nil variants slice returns ErrNoVariantsSpecified", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:  FormatVersionCurrent,
			Variants: nil,
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrNoVariantsSpecified) {
			t.Fatalf("expected ErrNoVariantsSpecified, got %v", err)
		}
	})

	t.Run("Variant with empty level returns ErrInvalidVariant", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "   ", Offset: 100, CompressedSize: 100, UncompressedSize: 200},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrInvalidVariant) {
			t.Fatalf("expected ErrInvalidVariant for whitespace level, got %v", err)
		}
	})

	t.Run("Duplicate exact variant level returns ErrDuplicateVariant", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 100, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
				{Level: "v1", Offset: 200, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrDuplicateVariant) {
			t.Fatalf("expected ErrDuplicateVariant for identical level, got %v", err)
		}
	})

	t.Run("Duplicate normalized variant aliases return ErrDuplicateVariant", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v3", Offset: 100, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
				{Level: "amd64_v3", Offset: 200, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrDuplicateVariant) {
			t.Fatalf("expected ErrDuplicateVariant for aliased levels, got %v", err)
		}
	})

	t.Run("Duplicate case-insensitive variant levels return ErrDuplicateVariant", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v3", Offset: 100, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
				{Level: "V3", Offset: 200, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrDuplicateVariant) {
			t.Fatalf("expected ErrDuplicateVariant for case mismatch, got %v", err)
		}
	})

	t.Run("Unrecognized target architecture returns ErrInvalidVariant", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: "mips64",
			Variants: []VariantEntry{
				{Level: "v1", Offset: 100, CompressedSize: 100, UncompressedSize: 200},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrInvalidVariant) {
			t.Fatalf("expected ErrInvalidVariant for unrecognized arch, got %v", err)
		}
	})

	t.Run("Empty target architecture returns ErrInvalidVariant", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: "",
			Variants: []VariantEntry{
				{Level: "v1", Offset: 100, CompressedSize: 100, UncompressedSize: 200},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrInvalidVariant) {
			t.Fatalf("expected ErrInvalidVariant for empty target arch, got %v", err)
		}
	})

	t.Run("AMD64 binary rejects ARM64 level", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v8.2", Offset: 100, CompressedSize: 100, UncompressedSize: 200},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrInvalidVariant) {
			t.Fatalf("expected ErrInvalidVariant for arm64 tier in amd64 index, got %v", err)
		}
	})

	t.Run("ARM64 binary rejects AMD64 level", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: "arm64",
			Variants: []VariantEntry{
				{Level: "v3", Offset: 100, CompressedSize: 100, UncompressedSize: 200},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrInvalidVariant) {
			t.Fatalf("expected ErrInvalidVariant for amd64 tier in arm64 index, got %v", err)
		}
	})

	t.Run("Unknown tier level returns ErrInvalidVariant", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v999", Offset: 100, CompressedSize: 100, UncompressedSize: 200},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrInvalidVariant) {
			t.Fatalf("expected ErrInvalidVariant for unknown tier v999, got %v", err)
		}
	})

	t.Run("Valid ARM64 variants pass ValidateBounds", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersionCurrent,
			TargetArch: "arm64",
			Variants: []VariantEntry{
				{Level: "v8.0", Offset: 100, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
				{Level: "v8.8", Offset: 300, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
				{Level: "v9.5", Offset: 500, CompressedSize: 100, UncompressedSize: 200, SHA256: testSHA256Sample},
			},
		}
		require.NoError(t, idx.ValidateBounds(1000), "expected valid bounds for arm64 variants, got")
	})

	t.Run("Format v2 rejects empty variant SHA256 in ValidateBounds", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersion2,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 100, CompressedSize: 100, UncompressedSize: 200, SHA256: ""},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum for empty SHA256 in Format v2, got %v", err)
		}
	})

	t.Run("Format v2 rejects malformed variant SHA256 in ValidateBounds", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersion2,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 100, CompressedSize: 100, UncompressedSize: 200, SHA256: "not-a-valid-sha256"},
			},
		}
		err := idx.ValidateBounds(1000)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum for malformed SHA256 in Format v2, got %v", err)
		}
	})

	t.Run("Format v2 MarshalBinaryIndex rejects missing SHA256", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersion2,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 100, CompressedSize: 100, UncompressedSize: 200, SHA256: ""},
			},
		}
		_, err := MarshalBinaryIndex(idx)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum from MarshalBinaryIndex with empty SHA256, got %v", err)
		}
	})

	t.Run("Format v2 MarshalBinaryIndex rejects malformed SHA256", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersion2,
			TargetArch: testArchAMD64,
			Variants: []VariantEntry{
				{Level: "v1", Offset: 100, CompressedSize: 100, UncompressedSize: 200, SHA256: "invalid-hex"},
			},
		}
		_, err := MarshalBinaryIndex(idx)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum from MarshalBinaryIndex with invalid SHA256, got %v", err)
		}
	})
}

func TestReadTrailerAndIndex_IndexBoundsBoundaryEnforcement(t *testing.T) {
	t.Parallel()

	const (
		baseIndexOffset        = int64(1000)
		payloadStartOffset     = int64(700)
		exactBoundaryLength    = int64(300) // 700 + 300 = 1000 == baseIndexOffset (terminates exactly at index)
		overrunByOneLength     = int64(301) // 700 + 301 = 1001 == baseIndexOffset + 1 (overruns index by 1 byte)
		uncompressedTestSize   = int64(800)
		testDictOffset         = int64(100)
		testDictValidLength    = int64(200)
		testDictOverrunByOne   = int64(901) // 100 + 901 = 1001 == baseIndexOffset + 1 (overruns index by 1 byte)
		testVariantPostDict    = int64(300)
		testVariantPostDictLen = int64(700) // 300 + 700 = 1000 == baseIndexOffset (terminates exactly at index)
		dummyFutureOffset      = int64(1100)
		dummyVariantLength     = int64(50)
	)

	tests := []struct {
		name              string
		version           int
		buildIndex        func() *Index
		expectError       error
		expectErrorSubstr string
	}{
		{
			name:    "Format v2 rejects variant extending past indexOffset by 1 byte",
			version: FormatVersion2,
			buildIndex: func() *Index {
				return &Index{
					AppName:    testAppName,
					TargetOS:   testOSLinux,
					TargetArch: testArchAMD64,
					Variants: []VariantEntry{
						{
							Level:            "v1",
							Offset:           payloadStartOffset,
							CompressedSize:   overrunByOneLength,
							UncompressedSize: uncompressedTestSize,
							SHA256:           testSHA256Sample,
							Compression:      testCompression,
						},
					},
				}
			},
			expectError:       ErrOutOfBounds,
			expectErrorSubstr: "variant v1 payload extends past index offset 1000",
		},
		{
			name:    "Format v2 rejects dictionary extending past indexOffset by 1 byte",
			version: FormatVersion2,
			buildIndex: func() *Index {
				return &Index{
					AppName:          testAppName,
					TargetOS:         testOSLinux,
					TargetArch:       testArchAMD64,
					DictionaryOffset: testDictOffset,
					DictionarySize:   testDictOverrunByOne,
					DictionarySHA256: testSHA256Sample,
					Variants: []VariantEntry{
						{
							Level:            "v1",
							Offset:           dummyFutureOffset,
							CompressedSize:   dummyVariantLength,
							UncompressedSize: uncompressedTestSize,
							SHA256:           testSHA256Sample,
							Compression:      testCompression,
						},
					},
				}
			},
			expectError:       ErrOutOfBounds,
			expectErrorSubstr: "dictionary payload extends past index offset 1000",
		},
		{
			name:    "Format v2 accepts variant payload terminating exactly at indexOffset",
			version: FormatVersion2,
			buildIndex: func() *Index {
				return &Index{
					AppName:    testAppName,
					TargetOS:   testOSLinux,
					TargetArch: testArchAMD64,
					Variants: []VariantEntry{
						{
							Level:            "v1",
							Offset:           payloadStartOffset,
							CompressedSize:   exactBoundaryLength,
							UncompressedSize: uncompressedTestSize,
							SHA256:           testSHA256Sample,
							Compression:      testCompression,
						},
					},
				}
			},
			expectError: nil,
		},
		{
			name:    "Format v2 accepts dictionary and variant terminating exactly at indexOffset",
			version: FormatVersion2,
			buildIndex: func() *Index {
				return &Index{
					AppName:          testAppName,
					TargetOS:         testOSLinux,
					TargetArch:       testArchAMD64,
					DictionaryOffset: testDictOffset,
					DictionarySize:   testDictValidLength,
					DictionarySHA256: testSHA256Sample,
					Variants: []VariantEntry{
						{
							Level:            "v1",
							Offset:           testVariantPostDict,
							CompressedSize:   testVariantPostDictLen,
							UncompressedSize: uncompressedTestSize,
							SHA256:           testSHA256Sample,
							Compression:      testCompression,
						},
					},
				}
			},
			expectError: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			idx := tt.buildIndex()
			buf := bytes.NewBuffer(make([]byte, baseIndexOffset))
			writtenBytes, err := WriteIndexAndTrailerWithVersion(buf, idx, baseIndexOffset, tt.version)
			if err != nil {
				t.Fatalf("WriteIndexAndTrailerWithVersion failed: %v", err)
			}

			data := buf.Bytes()
			totalSize := baseIndexOffset + writtenBytes
			if int64(len(data)) != totalSize {
				t.Fatalf("expected totalSize %d, got %d", totalSize, len(data))
			}

			readIdx, err := ReadTrailerAndIndex(bytes.NewReader(data), totalSize)
			if tt.expectError != nil {
				if !errors.Is(err, tt.expectError) {
					t.Fatalf("expected error wrapping %v, got %v", tt.expectError, err)
				}
				if tt.expectErrorSubstr != "" && !strings.Contains(err.Error(), tt.expectErrorSubstr) {
					t.Fatalf("expected error message to contain %q, got %q", tt.expectErrorSubstr, err.Error())
				}
				if readIdx != nil {
					t.Fatalf("expected nil index on error, got %+v", readIdx)
				}
			} else {
				if err != nil {
					t.Fatalf("expected clean deserialization, got %v", err)
				}
				if readIdx == nil {
					t.Fatal("expected non-nil index on success")
				}
			}
		})
	}
}

func TestFormat_MandatoryDictionarySHA256(t *testing.T) {
	t.Parallel()

	const (
		baseOffset   = 1000
		dictOffset   = 1000
		dictSize     = 500
		variantOff   = 1500
		variantComp  = 500
		variantUncmp = 1000
		boundaryMax  = 3000
	)

	validVariant := VariantEntry{
		Level:            "v1",
		Offset:           variantOff,
		CompressedSize:   variantComp,
		UncompressedSize: variantUncmp,
		SHA256:           testSHA256Sample,
		Compression:      testCompression,
	}

	t.Run("Format v2 rejects empty dictionary SHA256 in ValidateBounds", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: dictOffset,
			DictionarySize:   dictSize,
			DictionarySHA256: "",
			Variants:         []VariantEntry{validVariant},
		}
		err := idx.ValidateBounds(boundaryMax)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum for empty dict SHA256 in Format v2, got %v", err)
		}
		if !strings.Contains(err.Error(), "dictionary missing or invalid sha256 checksum") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Format v2 rejects malformed dictionary SHA256 in ValidateBounds", func(t *testing.T) {
		t.Parallel()
		malformedCases := []struct {
			name   string
			sha256 string
		}{
			{name: "too short", sha256: "0123456789abcdef"},
			{name: "too long", sha256: testSHA256Sample + "0"},
			{name: "invalid characters", sha256: strings.Repeat("z", maxSHA256HexLen)},
		}

		for _, tc := range malformedCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				idx := &Index{
					Version:          FormatVersion2,
					TargetArch:       testArchAMD64,
					DictionaryOffset: dictOffset,
					DictionarySize:   dictSize,
					DictionarySHA256: tc.sha256,
					Variants:         []VariantEntry{validVariant},
				}
				err := idx.ValidateBounds(boundaryMax)
				if !errors.Is(err, ErrInvalidChecksum) {
					t.Fatalf("expected ErrInvalidChecksum for %s, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("Format v2 accepts valid dictionary SHA256 in ValidateBounds", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: dictOffset,
			DictionarySize:   dictSize,
			DictionarySHA256: testSHA256Sample,
			Variants:         []VariantEntry{validVariant},
		}
		require.NoError(t, idx.ValidateBounds(boundaryMax), "expected valid bounds, got")
	})

	t.Run("Format v2 allows empty dictionary SHA256 when DictionarySize is zero", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			TargetArch:       testArchAMD64,
			DictionaryOffset: 0,
			DictionarySize:   0,
			DictionarySHA256: "",
			Variants:         []VariantEntry{validVariant},
		}
		require.NoError(t, idx.ValidateBounds(boundaryMax), "expected valid bounds with zero-size dictionary, got")
	})

	t.Run("Format v2 MarshalBinaryIndex rejects non-zero dictionary with empty SHA256", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			AppName:          testAppName,
			TargetOS:         testOSLinux,
			TargetArch:       testArchAMD64,
			DictionaryOffset: dictOffset,
			DictionarySize:   dictSize,
			DictionarySHA256: "",
			Variants:         []VariantEntry{validVariant},
		}
		_, err := MarshalBinaryIndex(idx)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum from MarshalBinaryIndex, got %v", err)
		}
	})

	t.Run("Format v2 MarshalBinaryIndex rejects non-zero dictionary with malformed SHA256", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:          FormatVersion2,
			AppName:          testAppName,
			TargetOS:         testOSLinux,
			TargetArch:       testArchAMD64,
			DictionaryOffset: dictOffset,
			DictionarySize:   dictSize,
			DictionarySHA256: "malformed-sha",
			Variants:         []VariantEntry{validVariant},
		}
		_, err := MarshalBinaryIndex(idx)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum from MarshalBinaryIndex, got %v", err)
		}
	})

	t.Run("Format v2 UnmarshalBinaryIndex rejects crafted non-zero dictionary with empty SHA256", func(t *testing.T) {
		t.Parallel()
		goodIdx := &Index{
			Version:          FormatVersion2,
			AppName:          testAppName,
			TargetOS:         testOSLinux,
			TargetArch:       testArchAMD64,
			DictionaryOffset: dictOffset,
			DictionarySize:   dictSize,
			DictionarySHA256: testSHA256Sample,
			Variants:         []VariantEntry{validVariant},
		}
		goodBytes, err := MarshalBinaryIndex(goodIdx)
		require.NoError(t, err, "MarshalBinaryIndex failed")

		// In goodBytes: offset 34 is dictSHALen (64).
		// Splice out the 64 SHA bytes and set length prefix to 0.
		const dictSHALenOffset = 34
		crafted := make([]byte, 0, len(goodBytes)-maxSHA256HexLen)
		crafted = append(crafted, goodBytes[:dictSHALenOffset]...)
		crafted = append(crafted, 0)
		crafted = append(crafted, goodBytes[dictSHALenOffset+1+maxSHA256HexLen:]...)

		_, err = UnmarshalBinaryIndex(crafted)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum from UnmarshalBinaryIndex on crafted empty dict SHA, got %v", err)
		}
	})

	t.Run("Format v2 UnmarshalBinaryIndex rejects crafted non-zero dictionary with malformed SHA256", func(t *testing.T) {
		t.Parallel()
		goodIdx := &Index{
			Version:          FormatVersion2,
			AppName:          testAppName,
			TargetOS:         testOSLinux,
			TargetArch:       testArchAMD64,
			DictionaryOffset: dictOffset,
			DictionarySize:   dictSize,
			DictionarySHA256: testSHA256Sample,
			Variants:         []VariantEntry{validVariant},
		}
		goodBytes, err := MarshalBinaryIndex(goodIdx)
		require.NoError(t, err, "MarshalBinaryIndex failed")

		// Mutate SHA256 bytes to non-hex
		const dictSHAStart = 35
		crafted := make([]byte, len(goodBytes))
		copy(crafted, goodBytes)
		copy(crafted[dictSHAStart:dictSHAStart+maxSHA256HexLen], []byte(strings.Repeat("?", maxSHA256HexLen)))

		_, err = UnmarshalBinaryIndex(crafted)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum from UnmarshalBinaryIndex on malformed dict SHA, got %v", err)
		}
	})

	t.Run("ReadTrailerAndIndex rejects crafted Format v2 binary with non-zero dictionary and empty SHA256", func(t *testing.T) {
		t.Parallel()
		goodIdx := &Index{
			Version:          FormatVersion2,
			AppName:          testAppName,
			TargetOS:         testOSLinux,
			TargetArch:       testArchAMD64,
			DictionaryOffset: dictOffset,
			DictionarySize:   dictSize,
			DictionarySHA256: testSHA256Sample,
			Variants:         []VariantEntry{validVariant},
		}
		goodBytes, err := MarshalBinaryIndex(goodIdx)
		require.NoError(t, err, "MarshalBinaryIndex failed")

		const dictSHALenOffset = 34
		craftedIndex := make([]byte, 0, len(goodBytes)-maxSHA256HexLen)
		craftedIndex = append(craftedIndex, goodBytes[:dictSHALenOffset]...)
		craftedIndex = append(craftedIndex, 0)
		craftedIndex = append(craftedIndex, goodBytes[dictSHALenOffset+1+maxSHA256HexLen:]...)

		buf := bytes.NewBuffer(make([]byte, boundaryMax))
		idxOffset := int64(buf.Len())
		buf.Write(craftedIndex)
		idxSize := int64(len(craftedIndex))

		trailer := make([]byte, TrailerSize)
		binary.LittleEndian.PutUint64(trailer[0:8], uint64(idxOffset))
		binary.LittleEndian.PutUint64(trailer[8:16], uint64(idxSize))
		h := sha256.Sum256(craftedIndex)
		copy(trailer[16:48], h[:])
		copy(trailer[48:56], []byte(MagicString))
		buf.Write(trailer)

		totalSize := int64(buf.Len())
		_, err = ReadTrailerAndIndex(bytes.NewReader(buf.Bytes()), totalSize)
		if !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("expected ErrInvalidChecksum from ReadTrailerAndIndex, got %v", err)
		}
	})
}

func TestBinaryIndex_ValidationAndBounds(t *testing.T) {
	t.Parallel()

	const (
		validBoundary      = 4000
		validVarOffset     = 1000
		validVarCompSize   = 500
		validVarUncompSize = 1000
		pre1970Epoch       = int64(-123456789)
	)

	validVariant := VariantEntry{
		Level:            "v1",
		Offset:           validVarOffset,
		CompressedSize:   validVarCompSize,
		UncompressedSize: validVarUncompSize,
		SHA256:           testSHA256Sample,
		Compression:      testCompression,
	}

	t.Run("MarshalBinaryIndex rejects negative offsets and sizes", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			mutate  func(*Index)
			wantErr error
		}{
			{
				name:    "negative DictionaryOffset",
				mutate:  func(idx *Index) { idx.DictionaryOffset = -1 },
				wantErr: ErrInvalidDictionary,
			},
			{
				name:    "negative DictionarySize",
				mutate:  func(idx *Index) { idx.DictionarySize = -1 },
				wantErr: ErrInvalidDictionary,
			},
			{
				name:    "negative variant Offset",
				mutate:  func(idx *Index) { idx.Variants[0].Offset = -1 },
				wantErr: ErrOutOfBounds,
			},
			{
				name:    "negative variant CompressedSize",
				mutate:  func(idx *Index) { idx.Variants[0].CompressedSize = -1 },
				wantErr: ErrOutOfBounds,
			},
			{
				name:    "negative variant UncompressedSize",
				mutate:  func(idx *Index) { idx.Variants[0].UncompressedSize = -1 },
				wantErr: ErrOutOfBounds,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				idx := &Index{
					Version:    FormatVersion2,
					AppName:    testAppName,
					TargetOS:   testOSLinux,
					TargetArch: testArchAMD64,
					Variants:   []VariantEntry{validVariant},
				}
				tc.mutate(idx)
				_, err := MarshalBinaryIndex(idx)
				require.ErrorIs(t, err, tc.wantErr)
			})
		}
	})

	t.Run("Zero-size dictionary metadata rejected across Marshal, ValidateBounds, and Unmarshal", func(t *testing.T) {
		t.Parallel()
		const dictIDOffset = 30
		const dictOffsetPos = 14
		const dictIDNonZero = uint32(42)

		validIdx := &Index{
			Version:    FormatVersion2,
			AppName:    testAppName,
			TargetOS:   testOSLinux,
			TargetArch: testArchAMD64,
			Variants:   []VariantEntry{validVariant},
		}
		goodBytes, err := MarshalBinaryIndex(validIdx)
		require.NoError(t, err)

		metaCases := []struct {
			name       string
			mutateIdx  func(*Index)
			craftBytes func([]byte) []byte
		}{
			{
				name:      "non-zero DictionaryOffset",
				mutateIdx: func(idx *Index) { idx.DictionaryOffset = validVarOffset },
				craftBytes: func(base []byte) []byte {
					buf := append([]byte(nil), base...)
					binary.LittleEndian.PutUint64(buf[dictOffsetPos:dictOffsetPos+uint64FieldSize], uint64(validVarOffset))
					return buf
				},
			},
			{
				name:      "non-zero DictionaryID",
				mutateIdx: func(idx *Index) { idx.DictionaryID = dictIDNonZero },
				craftBytes: func(base []byte) []byte {
					buf := append([]byte(nil), base...)
					binary.LittleEndian.PutUint32(buf[dictIDOffset:dictIDOffset+4], dictIDNonZero)
					return buf
				},
			},
			{
				name:      "non-empty DictionarySHA256",
				mutateIdx: func(idx *Index) { idx.DictionarySHA256 = "not-empty" },
				craftBytes: func(base []byte) []byte {
					const dictSHALenPos = 34
					buf := make([]byte, 0, len(base)+1)
					buf = append(buf, base[:dictSHALenPos]...)
					buf = append(buf, 1, 'x')
					buf = append(buf, base[dictSHALenPos+1:]...)
					return buf
				},
			},
		}
		for _, tc := range metaCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				idx := &Index{
					Version:    FormatVersion2,
					AppName:    testAppName,
					TargetOS:   testOSLinux,
					TargetArch: testArchAMD64,
					Variants:   []VariantEntry{validVariant},
				}
				tc.mutateIdx(idx)
				_, marshalErr := MarshalBinaryIndex(idx)
				require.ErrorIs(t, marshalErr, ErrInvalidDictionary)
				require.ErrorIs(t, idx.ValidateBounds(validBoundary), ErrInvalidDictionary)

				crafted := tc.craftBytes(goodBytes)
				_, unmarshalErr := UnmarshalBinaryIndex(crafted)
				require.ErrorIs(t, unmarshalErr, ErrInvalidDictionary)
			})
		}
	})

	t.Run("UnmarshalBinaryIndex rejects trailing bytes", func(t *testing.T) {
		t.Parallel()
		idx := &Index{
			Version:    FormatVersion2,
			AppName:    testAppName,
			TargetOS:   testOSLinux,
			TargetArch: testArchAMD64,
			Variants:   []VariantEntry{validVariant},
		}
		raw, err := MarshalBinaryIndex(idx)
		require.NoError(t, err)

		withTrailing := append(append([]byte(nil), raw...), 0xDE, 0xAD)
		_, err = UnmarshalBinaryIndex(withTrailing)
		require.ErrorIs(t, err, ErrInvalidIndexSize)
	})

	t.Run("UnmarshalBinaryIndex rejects uint64 > MaxInt64 for offsets and sizes but preserves signed CreatedUnix", func(t *testing.T) {
		t.Parallel()
		const highBitUint64 = uint64(math.MaxInt64) + 1

		idx := &Index{
			Version:          FormatVersion2,
			AppName:          testAppName,
			TargetOS:         testOSLinux,
			TargetArch:       testArchAMD64,
			CreatedUnix:      pre1970Epoch,
			DictionaryOffset: 100,
			DictionarySize:   200,
			DictionarySHA256: testSHA256Sample,
			Variants:         []VariantEntry{validVariant},
		}
		base, err := MarshalBinaryIndex(idx)
		require.NoError(t, err)

		decoded, err := UnmarshalBinaryIndex(base)
		require.NoError(t, err)
		require.Equal(t, pre1970Epoch, decoded.CreatedUnix)

		const (
			dictOffPos      = 14
			dictSizePos     = 22
			dictSHALenPos   = 34
			varLevelPosBase = dictSHALenPos + 1 + maxSHA256HexLen
		)
		// Locate variant numeric fields dynamically right after AppName and variant level.
		varNumericOffset := func(buf []byte) int {
			pos := dictSHALenPos
			pos += 1 + int(buf[pos])
			pos += 1 + int(buf[pos])
			pos += 1 + int(buf[pos])
			pos += uint16LenPrefixSize + int(binary.LittleEndian.Uint16(buf[pos:pos+uint16LenPrefixSize]))
			pos += uint16LenPrefixSize // variantCount
			pos += 1 + int(buf[pos])   // variant[0].Level
			return pos
		}
		vPos := varNumericOffset(base)
		require.Greater(t, vPos, varLevelPosBase)

		overflowCases := []struct {
			name    string
			pos     int
			wantErr error
		}{
			{name: "DictionaryOffset overflow", pos: dictOffPos, wantErr: ErrInvalidDictionary},
			{name: "DictionarySize overflow", pos: dictSizePos, wantErr: ErrInvalidDictionary},
			{name: "variant Offset overflow", pos: vPos, wantErr: ErrOutOfBounds},
			{name: "variant CompressedSize overflow", pos: vPos + uint64FieldSize, wantErr: ErrOutOfBounds},
			{name: "variant UncompressedSize overflow", pos: vPos + 2*uint64FieldSize, wantErr: ErrOutOfBounds},
		}
		for _, tc := range overflowCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				buf := append([]byte(nil), base...)
				binary.LittleEndian.PutUint64(buf[tc.pos:tc.pos+uint64FieldSize], highBitUint64)
				_, err := UnmarshalBinaryIndex(buf)
				require.ErrorIs(t, err, tc.wantErr)
			})
		}
	})
}

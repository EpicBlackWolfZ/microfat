package pack

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSourceDateEpoch(t *testing.T) {
	t.Run("unset returns nil", func(t *testing.T) {
		t.Setenv(SourceDateEpochEnv, "")
		require.NoError(t, os.Unsetenv(SourceDateEpochEnv))
		epoch, err := ParseSourceDateEpoch()
		require.NoError(t, err)
		assert.Nil(t, epoch)
	})

	t.Run("valid epoch parsed without altering env", func(t *testing.T) {
		t.Setenv(SourceDateEpochEnv, "1700000000")
		epoch, err := ParseSourceDateEpoch()
		require.NoError(t, err)
		require.NotNil(t, epoch)
		assert.Equal(t, int64(1700000000), *epoch)
	})

	t.Run("invalid epoch fails fast", func(t *testing.T) {
		t.Setenv(SourceDateEpochEnv, "not-an-int")
		epoch, err := ParseSourceDateEpoch()
		require.ErrorContains(t, err, "invalid SOURCE_DATE_EPOCH")
		assert.Nil(t, epoch)
	})
}

func TestTrimBinaryTimestampDeterminism(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub")
	v1 := filepath.Join(dir, "v1")
	v3 := filepath.Join(dir, "v3")
	require.NoError(t, os.WriteFile(stub, []byte("stub-binary-bytes"), 0o755))
	require.NoError(t, os.WriteFile(v1, []byte("v1-payload-bytes"), 0o755))
	require.NoError(t, os.WriteFile(v3, []byte("v3-payload-bytes"), 0o755))

	const sourceEpoch int64 = 1600000000
	epochPtr := sourceEpoch
	fatPath := filepath.Join(dir, "source.fat")
	_, err := Pack(Options{
		StubPath:          stub,
		OutputPath:        fatPath,
		SkipELFValidation: true,
		Compression:       codec.AlgorithmNone,
		CreatedUnix:       &epochPtr,
		Variants:          map[string]string{"v1": v1, "v3": v3},
	})
	require.NoError(t, err)

	f, err := os.Open(fatPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	require.NoError(t, err)

	// Without an override, TrimBinary preserves source CreatedUnix identically across invocations.
	var outA, outB bytes.Buffer
	idxA, err := TrimBinary(f, stat.Size(), "v3", &outA)
	require.NoError(t, err)
	idxB, err := TrimBinary(f, stat.Size(), "v3", &outB)
	require.NoError(t, err)
	assert.Equal(t, sourceEpoch, idxA.CreatedUnix)
	assert.Equal(t, sourceEpoch, idxB.CreatedUnix)
	assert.Equal(t, outA.Bytes(), outB.Bytes())

	// With explicit override, TrimBinaryWithOptions records the requested epoch deterministically.
	const overrideEpoch int64 = 1700000000
	overridePtr := overrideEpoch
	var outOverride bytes.Buffer
	idxOverride, err := TrimBinaryWithOptions(f, stat.Size(), "v3", &outOverride, TrimOptions{CreatedUnix: &overridePtr})
	require.NoError(t, err)
	assert.Equal(t, overrideEpoch, idxOverride.CreatedUnix)

	parsed, err := format.ReadTrailerAndIndex(bytes.NewReader(outOverride.Bytes()), int64(outOverride.Len()))
	require.NoError(t, err)
	assert.Equal(t, overrideEpoch, parsed.CreatedUnix)
}

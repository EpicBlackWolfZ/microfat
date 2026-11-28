//go:build !minimal

package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/EpicBlackWolfZ/microfat/internal/lifecycle"
	"github.com/EpicBlackWolfZ/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStubTrimSourceDateEpochAndPreservation(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub")
	v1 := filepath.Join(dir, "v1")
	v3 := filepath.Join(dir, "v3")
	require.NoError(t, os.WriteFile(stub, []byte("stub-binary-bytes"), 0o755))
	require.NoError(t, os.WriteFile(v1, []byte("v1-payload-bytes"), 0o755))
	require.NoError(t, os.WriteFile(v3, []byte("v3-payload-bytes"), 0o755))

	const sourceEpoch int64 = 1600000000
	srcEpochPtr := sourceEpoch
	fatPath := filepath.Join(dir, "source.fat")
	_, err := pack.Pack(pack.Options{
		StubPath:          stub,
		OutputPath:        fatPath,
		SkipELFValidation: true,
		Compression:       codec.AlgorithmNone,
		CreatedUnix:       &srcEpochPtr,
		Variants:          map[string]string{"v1": v1, "v3": v3},
	})
	require.NoError(t, err)

	f, err := os.Open(fatPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	require.NoError(t, err)

	t.Run("invalid SOURCE_DATE_EPOCH fails fast in trimTo and trimInPlace", func(t *testing.T) {
		t.Setenv(pack.SourceDateEpochEnv, "invalid")
		dest := filepath.Join(dir, "unused-dest")
		err := trimTo(dest, f, st.Size(), "v3", lifecycle.DefaultOptions())
		require.ErrorContains(t, err, "invalid SOURCE_DATE_EPOCH")
		assert.NoFileExists(t, dest)

		err = trimInPlace(fatPath, f, st.Size(), "v3", lifecycle.DefaultOptions())
		require.ErrorContains(t, err, "invalid SOURCE_DATE_EPOCH")
	})

	t.Run("unset preserves source epoch and set overrides deterministically", func(t *testing.T) {
		t.Setenv(pack.SourceDateEpochEnv, "")
		require.NoError(t, os.Unsetenv(pack.SourceDateEpochEnv))
		preserved := filepath.Join(dir, "preserved-dest")
		require.NoError(t, trimTo(preserved, f, st.Size(), "v3", lifecycle.DefaultOptions()))
		pf, err := os.Open(preserved)
		require.NoError(t, err)
		defer func() { _ = pf.Close() }()
		pst, err := pf.Stat()
		require.NoError(t, err)
		pidx, err := format.ReadTrailerAndIndex(pf, pst.Size())
		require.NoError(t, err)
		assert.Equal(t, sourceEpoch, pidx.CreatedUnix)

		t.Setenv(pack.SourceDateEpochEnv, "1700000000")
		dest1 := filepath.Join(dir, "sde-dest-1")
		dest2 := filepath.Join(dir, "sde-dest-2")
		require.NoError(t, trimTo(dest1, f, st.Size(), "v3", lifecycle.DefaultOptions()))
		require.NoError(t, trimTo(dest2, f, st.Size(), "v3", lifecycle.DefaultOptions()))
		b1, err := os.ReadFile(dest1)
		require.NoError(t, err)
		b2, err := os.ReadFile(dest2)
		require.NoError(t, err)
		assert.Equal(t, sha256.Sum256(b1), sha256.Sum256(b2))

		s1, err := os.Open(dest1)
		require.NoError(t, err)
		defer func() { _ = s1.Close() }()
		st1, err := s1.Stat()
		require.NoError(t, err)
		idxRead, err := format.ReadTrailerAndIndex(s1, st1.Size())
		require.NoError(t, err)
		assert.Equal(t, int64(1700000000), idxRead.CreatedUnix)

		// Also verify trimInPlace honors SOURCE_DATE_EPOCH.
		copyFat := filepath.Join(dir, "copy.fat")
		rawSrc, err := os.ReadFile(fatPath)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(copyFat, rawSrc, 0o755))
		cf, err := os.Open(copyFat)
		require.NoError(t, err)
		defer func() { _ = cf.Close() }()
		cst, err := cf.Stat()
		require.NoError(t, err)
		require.NoError(t, trimInPlace(copyFat, cf, cst.Size(), "v3", lifecycle.DefaultOptions()))

		rf, err := os.Open(copyFat)
		require.NoError(t, err)
		defer func() { _ = rf.Close() }()
		rst, err := rf.Stat()
		require.NoError(t, err)
		ridx, err := format.ReadTrailerAndIndex(rf, rst.Size())
		require.NoError(t, err)
		assert.Equal(t, int64(1700000000), ridx.CreatedUnix)
	})
}

package codec

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestZstdBlockWindowSize(t *testing.T) {
	t.Parallel()

	assert.Equal(t, zstd.MinWindowSize, zstdBlockWindowSize(-1))
	assert.Equal(t, zstd.MinWindowSize, zstdBlockWindowSize(0))
	assert.Equal(t, zstd.MinWindowSize, zstdBlockWindowSize(zstd.MinWindowSize-1))
	assert.Equal(t, zstd.MinWindowSize, zstdBlockWindowSize(zstd.MinWindowSize))
	assert.Equal(t, 2048, zstdBlockWindowSize(zstd.MinWindowSize+1))
	assert.Equal(t, 64*1024, zstdBlockWindowSize(64*1024))
	assert.Equal(t, 128*1024, zstdBlockWindowSize(64*1024+1))
	assert.Equal(t, int(DefaultDecoderMaxWindow), zstdBlockWindowSize(int(DefaultDecoderMaxWindow)))
	assert.Equal(t, int(DefaultDecoderMaxWindow), zstdBlockWindowSize(int(DefaultDecoderMaxWindow)*2))
}

func TestZstdBlockEncoderRoundTripAndDict(t *testing.T) {
	t.Parallel()

	var nilEnc *ZstdBlockEncoder
	require.NoError(t, nilEnc.Close())
	require.NoError(t, (&ZstdBlockEncoder{}).Close())

	_, err := NewZstdBlockEncoder("not-a-valid-level", nil, 64*1024)
	require.Error(t, err)

	_, err = NewZstdBlockEncoder("best", []byte("corrupt-dict"), 64*1024)
	require.Error(t, err)

	zc := NewZstdCodec()

	enc, err := NewZstdBlockEncoder("best", nil, 128*1024)
	require.NoError(t, err)
	defer func() { _ = enc.Close() }()

	emptyCompressed := enc.Encode(nil, nil)
	require.NotEmpty(t, emptyCompressed, "WithZeroFrames should emit valid frame for empty block")
	var emptyOut bytes.Buffer
	require.NoError(t, DecompressWithOptionalDictAndWindow(zc, &emptyOut, bytes.NewReader(emptyCompressed), 0, nil, 0))
	assert.Empty(t, emptyOut.Bytes())

	var sampleA, sampleB bytes.Buffer
	for i := range 300 {
		_, writeErr := fmt.Fprintf(&sampleA, "block_encoder_alpha_%04d_val_%x\n", i, (i*17)^0x3c)
		require.NoError(t, writeErr)
		_, writeErr = fmt.Fprintf(&sampleB, "block_encoder_beta_%04d_val_%x\n", i, (i*29)^0x5a)
		require.NoError(t, writeErr)
	}

	for _, payload := range [][]byte{sampleA.Bytes(), sampleB.Bytes()} {
		comp := enc.Encode(make([]byte, 0, len(payload)/2+64), payload)
		var out bytes.Buffer
		require.NoError(t, DecompressWithOptionalDictAndWindow(zc, &out, bytes.NewReader(comp), int64(len(payload)), nil, 0))
		assert.Equal(t, payload, out.Bytes())
	}

	samples := make([][]byte, 0, 8)
	for i := range 8 {
		var s bytes.Buffer
		for j := range 64 {
			_, writeErr := fmt.Fprintf(&s, "dict_train_%02d_%03d_%x\n", i, j, (i+1)*(j+3))
			require.NoError(t, writeErr)
		}
		samples = append(samples, s.Bytes())
	}
	dict, err := TrainDictionary(samples, 4096, "best")
	require.NoError(t, err)

	dictEnc, err := NewZstdBlockEncoder("best", dict, 64*1024)
	require.NoError(t, err)
	defer func() { _ = dictEnc.Close() }()

	for _, s := range samples[:2] {
		comp := dictEnc.Encode(nil, s)
		var out bytes.Buffer
		require.NoError(t, DecompressWithOptionalDictAndWindow(zc, &out, bytes.NewReader(comp), int64(len(s)), dict, 0))
		assert.Equal(t, s, out.Bytes())
	}
}

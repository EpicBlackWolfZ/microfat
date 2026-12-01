package format

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestElfFilterX86_64RoundTripAndSnap(t *testing.T) {
	t.Parallel()

	assert.Nil(t, TransformX86_64(nil, 0, true))
	assert.Equal(t, []byte{}, TransformX86_64([]byte{}, 0, true))

	orig := []byte{
		0x55,
		0xE8, 0x10, 0x00, 0x00, 0x00,
		0xE9, 0xFE, 0xFF, 0xFF, 0xFF,
		0x0F, 0x84, 0x20, 0x00, 0x00, 0x00,
		0x48, 0x8D, 0x05, 0x40, 0x01, 0x00, 0x00,
		0x4C, 0x8B, 0x0D, 0x10, 0x02, 0x00, 0x00,
		0x48, 0x89, 0x15, 0x30, 0x03, 0x00, 0x00,
		0x90, 0xC3,
	}

	enc := FilterX86_64(orig, 0x401000)
	assert.NotEqual(t, orig, enc)
	assert.Len(t, enc, len(orig))

	dec := UnfilterX86_64(enc, 0x401000)
	assert.Equal(t, orig, dec)

	assert.Nil(t, SnapX86FilterCuts(nil, []uint64{1}))
	assert.Nil(t, SnapX86FilterCuts(orig, nil))
	assert.Nil(t, SnapX86FilterCuts(orig, []uint64{0, uint64(len(orig))}))

	// Offset 2 falls inside E8 [1..6), offset 13 inside 0F 84 [11..17), offset 19 inside 48 8D 05 [17..24).
	snapped := SnapX86FilterCuts(orig, []uint64{2, 13, 19})
	require.Equal(t, []uint64{6, 17, 24}, snapped)

	// Reassemble chunk-locally using snapped cuts with different basePos!
	cut := snapped[0]
	leftEnc := FilterX86_64(orig[:cut], 0)
	rightEnc := FilterX86_64(orig[cut:], uint32(cut))
	assert.Equal(t, FilterX86_64(orig, 0), append(leftEnc, rightEnc...))
	assert.Equal(t, orig[:cut], UnfilterX86_64(leftEnc, 0))
	assert.Equal(t, orig[cut:], UnfilterX86_64(rightEnc, uint32(cut)))
}

func TestElfFilterARM64RoundTripAndSnap(t *testing.T) {
	t.Parallel()

	assert.Nil(t, TransformARM64(nil, 0, true))
	assert.Equal(t, []byte{}, TransformARM64([]byte{}, 0, true))

	orig := make([]byte, 0, 22)
	words := []uint32{
		arm64OpBL | 0x0000010,
		arm64OpB | 0x03FFFFE,
		arm64ADRPTag | (1 << arm64HiShift),
		0xD503201F, // NOP
		0xD65F03C0, // RET
	}
	for _, w := range words {
		var b [arm64InsnLen]byte
		binary.LittleEndian.PutUint32(b[:], w)
		orig = append(orig, b[:]...)
	}
	orig = append(orig, 0xAA, 0xBB) // Unaligned tail must stay verbatim.

	enc := FilterARM64(orig, 0x2000)
	assert.NotEqual(t, orig, enc)
	assert.Equal(t, []byte{0xAA, 0xBB}, enc[len(enc)-2:])
	assert.Equal(t, orig, UnfilterARM64(enc, 0x2000))

	assert.Nil(t, SnapARM64FilterCuts(0, []uint64{4}))
	assert.Nil(t, SnapARM64FilterCuts(20, nil))
	assert.Nil(t, SnapARM64FilterCuts(20, []uint64{0, 20}))
	assert.Equal(t, []uint64{4, 8, 12}, SnapARM64FilterCuts(20, []uint64{1, 2, 7, 12}))
}

func TestApplyELFFilterAndMachineErrors(t *testing.T) {
	t.Parallel()

	buf := make([]byte, 64)
	copy(buf[16:21], []byte{0xE8, 0x04, 0x00, 0x00, 0x00})
	orig := bytes.Clone(buf)

	ranges := []V3ExecRange{{Start: 16, End: 32}}
	require.NoError(t, ApplyELFFilter(buf, ranges, V3MachineX86_64, true))
	assert.NotEqual(t, orig, buf)
	require.NoError(t, ApplyELFFilter(buf, ranges, V3MachineX86_64, false))
	assert.Equal(t, orig, buf)

	err := ApplyExtentFilterInPlace(buf, V3MachineNone, 0, true)
	require.ErrorIs(t, err, ErrInvalidELFRange)

	require.NoError(t, ApplyExtentFilterInPlace(buf, V3MachineAArch64, 0, true))
	require.NoError(t, ApplyExtentFilterInPlace(buf, V3MachineAArch64, 0, false))

	err = ApplyELFFilter(buf, []V3ExecRange{{Start: 40, End: 80}}, V3MachineX86_64, true)
	require.ErrorIs(t, err, ErrInvalidELFRange)

	err = ApplyELFFilter(buf, ranges, V3MachineNone, true)
	require.ErrorIs(t, err, ErrInvalidELFRange)

	// Duplicate / prior interior cuts snap cleanly to next instruction boundary.
	assert.Equal(t, []uint64{21}, SnapX86FilterCuts(orig, []uint64{17, 17, 18, 21}))
	assert.Equal(t, []uint64{1, 6, 21}, SnapX86FilterCuts(orig, []uint64{0, 1, 1, 6, 17, 64}))
}

func TestAlignChunksToExecRanges(t *testing.T) {
	t.Parallel()

	t.Run("empty_inputs_returned_unchanged", func(t *testing.T) {
		t.Parallel()
		rawChunks := []V3ExecRange{{Start: 0, End: 16}}
		assert.Nil(t, AlignChunksToExecRanges(nil, nil, []V3ExecRange{{Start: 0, End: 8}}, V3MachineX86_64))
		assert.Equal(t, rawChunks, AlignChunksToExecRanges(rawChunks, make([]byte, 16), nil, V3MachineX86_64))
	})

	t.Run("x86_64_snaps_interior_call_and_preserves_non_exec", func(t *testing.T) {
		t.Parallel()
		raw := make([]byte, 40)
		// Exec range [10, 26): CALL rel32 at relative [0, 5), NOPs afterward.
		copy(raw[10:15], []byte{0xE8, 0x04, 0x00, 0x00, 0x00})
		rawChunks := []V3ExecRange{
			{Start: 0, End: 5},
			{Start: 5, End: 12},
			{Start: 12, End: 26},
			{Start: 26, End: 40},
		}
		execRanges := []V3ExecRange{{Start: 10, End: 26}}
		got := AlignChunksToExecRanges(rawChunks, raw, execRanges, V3MachineX86_64)
		want := []V3ExecRange{
			{Start: 0, End: 5},
			{Start: 5, End: 10},
			{Start: 10, End: 15},
			{Start: 15, End: 26},
			{Start: 26, End: 40},
		}
		assert.Equal(t, want, got)
	})

	t.Run("arm64_and_other_machines", func(t *testing.T) {
		t.Parallel()
		raw := make([]byte, 24)
		rawChunks := []V3ExecRange{{Start: 0, End: 6}, {Start: 6, End: 24}}
		execRanges := []V3ExecRange{{Start: 4, End: 20}}

		gotARM64 := AlignChunksToExecRanges(rawChunks, raw, execRanges, V3MachineAArch64)
		assert.Equal(t, []V3ExecRange{
			{Start: 0, End: 4},
			{Start: 4, End: 8},
			{Start: 8, End: 20},
			{Start: 20, End: 24},
		}, gotARM64)

		gotNone := AlignChunksToExecRanges(rawChunks, raw, execRanges, V3MachineNone)
		assert.Equal(t, []V3ExecRange{
			{Start: 0, End: 4},
			{Start: 4, End: 6},
			{Start: 6, End: 20},
			{Start: 20, End: 24},
		}, gotNone)
	})
}

package format

import (
	"testing"
)

func FuzzUnmarshalV3Index(f *testing.F) {
	seed := &V3Index{
		Version:     FormatVersion3,
		AppName:     "fuzz-v3",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: 1724540000,
		Machine:     V3MachineX86_64,
		Blocks: []V3BlockMeta{
			{Offset: 64, CompressedSize: 32, RawSize: 32, Codec: V3CodecNone},
		},
		Variants: []V3VariantMeta{
			{
				Level:            "v1",
				Filtered:         true,
				UncompressedSize: 32,
				ExecRanges:       []V3ExecRange{{Start: 0, End: 32}},
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: 32, Filtered: true, FilterBasePos: 0},
				},
			},
		},
	}
	if wire, err := MarshalV3Index(seed); err == nil {
		f.Add(wire)
	}
	f.Add([]byte("\x00\xFAM3\x03\x00"))
	f.Add([]byte("garbage"))

	f.Fuzz(func(t *testing.T, data []byte) {
		idx, err := UnmarshalV3Index(data)
		if err != nil {
			if idx != nil {
				t.Fatalf("expected nil index on error, got %+v", idx)
			}
			return
		}
		if idx == nil {
			t.Fatal("expected non-nil index on success")
		}
		_ = idx.ValidateBounds(1 << 40)
		_ = idx.ToIndex().Diagnostics()
		if remarshaled, mErr := MarshalV3Index(idx); mErr == nil {
			if _, rtErr := UnmarshalV3Index(remarshaled); rtErr != nil {
				t.Fatalf("re-unmarshaling marshaled v3 index failed: %v", rtErr)
			}
		}
	})
}

func FuzzElfFilterRoundTrip(f *testing.F) {
	f.Add([]byte{0x55, 0xE8, 0x10, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x05, 0x20, 0x00, 0x00, 0x00}, uint32(0x1000))
	f.Add([]byte{0x01, 0x00, 0x00, 0x94, 0xFE, 0xFF, 0xFF, 0x17, 0x00, 0x00, 0x00, 0x90, 0xAA, 0xBB}, uint32(0x2000))

	f.Fuzz(func(t *testing.T, data []byte, basePos uint32) {
		if len(data) > 64*1024 {
			return
		}
		x86Enc := FilterX86_64(data, basePos)
		x86Dec := UnfilterX86_64(x86Enc, basePos)
		if string(x86Dec) != string(data) {
			t.Fatalf("x86 filter round-trip mismatch at basePos=%d", basePos)
		}

		armEnc := FilterARM64(data, basePos)
		armDec := UnfilterARM64(armEnc, basePos)
		if string(armDec) != string(data) {
			t.Fatalf("arm64 filter round-trip mismatch at basePos=%d", basePos)
		}
	})
}

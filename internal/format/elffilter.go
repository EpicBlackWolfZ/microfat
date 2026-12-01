package format

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

const (
	// V3ElfFilterVersion identifies the reversible ISA displacement normalization schema.
	V3ElfFilterVersion = "bcj-rip+arm64-v1"

	// V3ElfFilterNone identifies unfiltered Format v3 containers or binaries.
	V3ElfFilterNone = "none"

	x86OpCall         byte = 0xE8
	x86OpJmp          byte = 0xE9
	x86OpEsc0F        byte = 0x0F
	x86JccMask        byte = 0xF0
	x86JccTag         byte = 0x80
	x86RexW           byte = 0x48
	x86RexWR          byte = 0x4C
	x86OpLea          byte = 0x8D
	x86OpMovLoad      byte = 0x8B
	x86OpMovStore     byte = 0x89
	x86ModRMNoIndex   byte = 0xC7
	x86ModRMRIPRelTag byte = 0x05

	x86Rel8InsnLen     = 5
	x86JccInsnLen      = 6
	x86RipInsnLen      = 7
	x86ImmOffset1      = 1
	x86ImmOffset2      = 2
	x86ImmOffset3      = 3
	x86ModRMOffset     = 2
	arm64InsnLen       = 4
	arm64AlignMask     = uint64(arm64InsnLen - 1)
	arm64AlignRound    = uint64(arm64InsnLen - 1)
	arm64PageShift     = 12
	arm64WordShift     = 2
	arm64LoShift       = 29
	arm64HiShift       = 5
	arm64Imm26Mask     = uint32(0x03FFFFFF)
	arm64Op26Mask      = uint32(0xFC000000)
	arm64OpBL          = uint32(0x94000000)
	arm64OpB           = uint32(0x14000000)
	arm64ADRPCheck     = uint32(0x9F000000)
	arm64ADRPTag       = uint32(0x90000000)
	arm64ADRPKeep      = uint32(0x9F00001F)
	arm64Imm21Mask     = uint32(0x001FFFFF)
	arm64ImmLoMask     = uint32(0x3)
	arm64ImmHiMask     = uint32(0x7FFFF)
	adrpLoBitCount     = 2
	rangeEndpointCount = 2
)

// ErrInvalidELFRange indicates an executable section range lies outside the ELF buffer or unsupported machine.
var ErrInvalidELFRange = errors.New("invalid ELF executable section range")

// V3ExecRange identifies a half-open executable section byte interval [Start, End) inside a variant ELF.
type V3ExecRange struct {
	Start uint64 `json:"start"`
	End   uint64 `json:"end"`
}

func shiftImm32LE(dst []byte, pos uint32, encode bool) {
	v := binary.LittleEndian.Uint32(dst)
	if encode {
		v += pos
	} else {
		v -= pos
	}
	binary.LittleEndian.PutUint32(dst, v)
}

func x86StepImm(buf []byte, i int) (step, immOff int) {
	n := len(buf)
	b0 := buf[i]
	if (b0 == x86OpCall || b0 == x86OpJmp) && i+x86Rel8InsnLen <= n {
		return x86Rel8InsnLen, x86ImmOffset1
	}
	if b0 == x86OpEsc0F && i+x86JccInsnLen <= n && (buf[i+x86ImmOffset1]&x86JccMask) == x86JccTag {
		return x86JccInsnLen, x86ImmOffset2
	}
	if (b0 == x86RexW || b0 == x86RexWR) && i+x86RipInsnLen <= n {
		op := buf[i+x86ImmOffset1]
		if (op == x86OpLea || op == x86OpMovLoad || op == x86OpMovStore) &&
			(buf[i+x86ModRMOffset]&x86ModRMNoIndex) == x86ModRMRIPRelTag {
			return x86RipInsnLen, x86ImmOffset3
		}
	}
	return 1, 0
}

// TransformX86_64 applies the reversible x86-64 BCJ+RIP filter matching Lean `Microfat.ElfFilter.x86Transform`.
func TransformX86_64(data []byte, basePos uint32, encode bool) []byte {
	if len(data) == 0 {
		if data == nil {
			return nil
		}
		return []byte{}
	}
	out := make([]byte, len(data))
	copy(out, data)
	TransformX86_64InPlace(out, basePos, encode)
	return out
}

// FilterX86_64 encodes x86-64 PC-relative instructions into section-relative constants.
func FilterX86_64(data []byte, basePos uint32) []byte {
	return TransformX86_64(data, basePos, true)
}

// UnfilterX86_64 decodes BCJ+RIP-filtered x86-64 bytes back to their exact original encoding.
func UnfilterX86_64(data []byte, basePos uint32) []byte {
	return TransformX86_64(data, basePos, false)
}

// TransformX86_64InPlace transforms an x86-64 code buffer in place using BCJ+RIP address normalization.
func TransformX86_64InPlace(buf []byte, basePos uint32, encode bool) {
	n := len(buf)
	for i := 0; i < n; {
		step, immOff := x86StepImm(buf, i)
		if immOff > 0 {
			pos := basePos + uint32(i+step) // #nosec G115 -- deliberate mod-2^32 PC arithmetic matching Lean spec
			shiftImm32LE(buf[i+immOff:i+step], pos, encode)
		}
		i += step
	}
}

// SnapX86FilterCuts advances interior cut offsets within section onto exact x86-64 BCJ+RIP instruction boundaries.
func SnapX86FilterCuts(section []byte, relCuts []uint64) []uint64 {
	n := uint64(len(section))
	if n == 0 || len(relCuts) == 0 {
		return nil
	}
	sorted := make([]uint64, 0, len(relCuts))
	for _, c := range relCuts {
		if c > 0 && c < n {
			sorted = append(sorted, c)
		}
	}
	if len(sorted) == 0 {
		return nil
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	out := make([]uint64, 0, len(sorted))
	bufLen := len(section)
	k := 0
	for i := 0; i < bufLen && k < len(sorted); {
		step, _ := x86StepImm(section, i)
		end := uint64(i + step) // #nosec G115 -- non-negative slice index
		emitted := false
		for k < len(sorted) && sorted[k] <= end {
			if !emitted && end < n {
				out = append(out, end)
				emitted = true
			}
			k++
		}
		i += step
	}
	return out
}

func arm64StepWord(encode bool, pos, insn uint32) uint32 {
	top6 := insn & arm64Op26Mask
	if top6 == arm64OpBL || top6 == arm64OpB {
		imm26 := insn & arm64Imm26Mask
		pcWords := pos >> arm64WordShift
		var nextImm uint32
		if encode {
			nextImm = (imm26 + pcWords) & arm64Imm26Mask
		} else {
			nextImm = (imm26 - pcWords) & arm64Imm26Mask
		}
		return top6 | nextImm
	}
	if (insn & arm64ADRPCheck) == arm64ADRPTag {
		immlo := (insn >> arm64LoShift) & arm64ImmLoMask
		immhi := (insn >> arm64HiShift) & arm64ImmHiMask
		imm21 := (immhi << adrpLoBitCount) | immlo
		pcPages := pos >> arm64PageShift
		var nextImm21 uint32
		if encode {
			nextImm21 = (imm21 + pcPages) & arm64Imm21Mask
		} else {
			nextImm21 = (imm21 - pcPages) & arm64Imm21Mask
		}
		nextLo := nextImm21 & arm64ImmLoMask
		nextHi := (nextImm21 >> adrpLoBitCount) & arm64ImmHiMask
		return (insn & arm64ADRPKeep) | (nextLo << arm64LoShift) | (nextHi << arm64HiShift)
	}
	return insn
}

// TransformARM64 applies the reversible ARM64 (BL, B, ADRP) filter matching Lean `Microfat.ElfFilter.arm64Transform`.
func TransformARM64(data []byte, basePos uint32, encode bool) []byte {
	if len(data) == 0 {
		if data == nil {
			return nil
		}
		return []byte{}
	}
	out := make([]byte, len(data))
	copy(out, data)
	TransformARM64InPlace(out, basePos, encode)
	return out
}

// FilterARM64 encodes ARM64 BL/B/ADRP immediates into page/word-normalized constants.
func FilterARM64(data []byte, basePos uint32) []byte {
	return TransformARM64(data, basePos, true)
}

// UnfilterARM64 decodes ARM64 BL/B/ADRP-filtered bytes back to their exact original encoding.
func UnfilterARM64(data []byte, basePos uint32) []byte {
	return TransformARM64(data, basePos, false)
}

// TransformARM64InPlace transforms an aligned ARM64 code buffer in place.
func TransformARM64InPlace(buf []byte, basePos uint32, encode bool) {
	limit := len(buf) - (len(buf) % arm64InsnLen)
	for i := 0; i < limit; i += arm64InsnLen {
		pos := basePos + uint32(i) // #nosec G115 -- deliberate mod-2^32 PC arithmetic matching Lean spec
		insn := binary.LittleEndian.Uint32(buf[i : i+arm64InsnLen])
		next := arm64StepWord(encode, pos, insn)
		binary.LittleEndian.PutUint32(buf[i:i+arm64InsnLen], next)
	}
}

// SnapARM64FilterCuts advances interior cut offsets within section onto exact 4-byte ARM64 instruction boundaries.
func SnapARM64FilterCuts(sectionLen uint64, relCuts []uint64) []uint64 {
	if sectionLen == 0 || len(relCuts) == 0 {
		return nil
	}
	sorted := make([]uint64, 0, len(relCuts))
	for _, c := range relCuts {
		if c > 0 && c < sectionLen {
			sorted = append(sorted, c)
		}
	}
	if len(sorted) == 0 {
		return nil
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	out := make([]uint64, 0, len(sorted))
	var prev uint64
	for _, c := range sorted {
		snapped := (c + arm64AlignRound) &^ arm64AlignMask
		if snapped > prev && snapped < sectionLen {
			out = append(out, snapped)
			prev = snapped
		}
	}
	return out
}

// ApplyExtentFilterInPlace transforms one contiguous code extent at section-relative basePos in place.
func ApplyExtentFilterInPlace(buf []byte, machine uint16, basePos uint32, encode bool) error {
	switch machine {
	case V3MachineX86_64:
		TransformX86_64InPlace(buf, basePos, encode)
		return nil
	case V3MachineAArch64:
		TransformARM64InPlace(buf, basePos, encode)
		return nil
	default:
		return fmt.Errorf("%w: unsupported ELF machine %d", ErrInvalidELFRange, machine)
	}
}

// ApplyELFFilter transforms executable section ranges in place according to target machine ISA.
func ApplyELFFilter(buf []byte, ranges []V3ExecRange, machine uint16, encode bool) error {
	totalLen := uint64(len(buf))
	for _, r := range ranges {
		if r.End <= r.Start || r.End > totalLen {
			return fmt.Errorf("%w: range [%d,%d) exceeds buffer %d", ErrInvalidELFRange, r.Start, r.End, totalLen)
		}
		if err := ApplyExtentFilterInPlace(buf[r.Start:r.End], machine, 0, encode); err != nil {
			return err
		}
	}
	return nil
}

func dedupeSortedRangeCuts(rawChunks, execRanges []V3ExecRange, totalLen uint64) []uint64 {
	cuts := make([]uint64, 0, rangeEndpointCount+len(rawChunks)*rangeEndpointCount+len(execRanges)*rangeEndpointCount)
	cuts = append(cuts, 0, totalLen)
	for _, ch := range rawChunks {
		cuts = append(cuts, ch.Start, ch.End)
	}
	for _, er := range execRanges {
		cuts = append(cuts, er.Start, er.End)
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i] < cuts[j] })

	uniq := make([]uint64, 0, len(cuts))
	for _, c := range cuts {
		if len(uniq) == 0 || c > uniq[len(uniq)-1] {
			uniq = append(uniq, c)
		}
	}
	return uniq
}

// AlignChunksToExecRanges splits chunk boundaries at executable section edges and snaps interior cuts
// inside executable ranges to instruction-safe offsets for the target ELF machine architecture.
func AlignChunksToExecRanges(
	rawChunks []V3ExecRange,
	raw []byte,
	execRanges []V3ExecRange,
	machine uint16,
) []V3ExecRange {
	if len(rawChunks) == 0 || len(execRanges) == 0 {
		return rawChunks
	}
	uniq := dedupeSortedRangeCuts(rawChunks, execRanges, uint64(len(raw)))

	finalCuts := make([]uint64, 0, len(uniq))
	finalCuts = append(finalCuts, 0)
	appendCut := func(c uint64) {
		if c > finalCuts[len(finalCuts)-1] {
			finalCuts = append(finalCuts, c)
		}
	}

	ci := 0
	for ci < len(uniq) && uniq[ci] == 0 {
		ci++
	}
	for _, er := range execRanges {
		for ci < len(uniq) && uniq[ci] <= er.Start {
			appendCut(uniq[ci])
			ci++
		}
		appendCut(er.Start)
		var relCuts []uint64
		for ci < len(uniq) && uniq[ci] < er.End {
			relCuts = append(relCuts, uniq[ci]-er.Start)
			ci++
		}
		switch machine {
		case V3MachineX86_64:
			relCuts = SnapX86FilterCuts(raw[er.Start:er.End], relCuts)
		case V3MachineAArch64:
			relCuts = SnapARM64FilterCuts(er.End-er.Start, relCuts)
		}
		for _, rc := range relCuts {
			appendCut(er.Start + rc)
		}
		appendCut(er.End)
		for ci < len(uniq) && uniq[ci] == er.End {
			ci++
		}
	}
	for ci < len(uniq) {
		appendCut(uniq[ci])
		ci++
	}

	out := make([]V3ExecRange, 0, len(finalCuts)-1)
	for i := 0; i+1 < len(finalCuts); i++ {
		out = append(out, V3ExecRange{Start: finalCuts[i], End: finalCuts[i+1]})
	}
	return out
}

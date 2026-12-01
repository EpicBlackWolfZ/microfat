// Package compress hosts isolated Format v3 compression and filter prototypes.
package compress

import (
	"bytes"
	"debug/elf"
	"fmt"
	"sort"

	"github.com/EpicBlackWolfZ/microfat/internal/format"
)

// ErrInvalidELFRange indicates an executable section range lies outside the ELF buffer.
var ErrInvalidELFRange = format.ErrInvalidELFRange

// SectionRange identifies a half-open byte interval [Start, End) inside an ELF image.
type SectionRange = format.V3ExecRange

// TransformX86_64 applies the reversible x86-64 BCJ+RIP filter matching Lean `Microfat.ElfFilter.x86Transform`.
func TransformX86_64(data []byte, basePos uint32, encode bool) []byte {
	return format.TransformX86_64(data, basePos, encode)
}

// TransformX86_64InPlace transforms an x86-64 code buffer in place using BCJ+RIP address normalization.
func TransformX86_64InPlace(buf []byte, basePos uint32, encode bool) {
	format.TransformX86_64InPlace(buf, basePos, encode)
}

// SnapX86FilterCuts advances interior cut offsets within section onto exact x86-64 BCJ+RIP instruction-step boundaries.
func SnapX86FilterCuts(section []byte, relCuts []uint64) []uint64 {
	return format.SnapX86FilterCuts(section, relCuts)
}

// FilterX86_64 encodes x86-64 PC-relative instructions into section-relative constants.
func FilterX86_64(data []byte, basePos uint32) []byte {
	return TransformX86_64(data, basePos, true)
}

// UnfilterX86_64 decodes BCJ+RIP-filtered x86-64 bytes back to their exact original encoding.
func UnfilterX86_64(data []byte, basePos uint32) []byte {
	return TransformX86_64(data, basePos, false)
}

// TransformARM64 applies the reversible ARM64 (BL, B, ADRP) filter matching Lean `Microfat.ElfFilter.arm64Transform`.
func TransformARM64(data []byte, basePos uint32, encode bool) []byte {
	return format.TransformARM64(data, basePos, encode)
}

// TransformARM64InPlace transforms an aligned ARM64 code buffer in place.
func TransformARM64InPlace(buf []byte, basePos uint32, encode bool) {
	format.TransformARM64InPlace(buf, basePos, encode)
}

// FilterARM64 encodes ARM64 BL/B/ADRP immediates into page/word-normalized constants.
func FilterARM64(data []byte, basePos uint32) []byte {
	return TransformARM64(data, basePos, true)
}

// UnfilterARM64 decodes ARM64 BL/B/ADRP-filtered bytes back to their exact original encoding.
func UnfilterARM64(data []byte, basePos uint32) []byte {
	return TransformARM64(data, basePos, false)
}

// ExecutableRangesELF parses file-backed SHF_EXECINSTR section intervals from an ELF image.
func ExecutableRangesELF(elfBytes []byte) ([]SectionRange, elf.Machine, error) {
	ef, err := elf.NewFile(bytes.NewReader(elfBytes))
	if err != nil {
		return nil, elf.EM_NONE, fmt.Errorf("parse ELF executable ranges: %w", err)
	}
	defer func() {
		_ = ef.Close()
	}()

	totalLen := uint64(len(elfBytes))
	var ranges []SectionRange
	for _, s := range ef.Sections {
		if s.Type == elf.SHT_NOBITS || (s.Flags&elf.SHF_EXECINSTR) == 0 || s.Size == 0 {
			continue
		}
		if s.Offset > totalLen || s.Size > totalLen-s.Offset {
			return nil, ef.Machine, fmt.Errorf("%w: section %s [%d,+%d) outside %d",
				ErrInvalidELFRange, s.Name, s.Offset, s.Size, totalLen)
		}
		ranges = append(ranges, SectionRange{Start: s.Offset, End: s.Offset + s.Size})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].Start == ranges[j].Start {
			return ranges[i].End < ranges[j].End
		}
		return ranges[i].Start < ranges[j].Start
	})
	merged := make([]SectionRange, 0, len(ranges))
	for _, r := range ranges {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if r.Start < last.End {
			return nil, ef.Machine, fmt.Errorf("%w: overlapping executable ranges [%d,%d) and [%d,%d)",
				ErrInvalidELFRange, last.Start, last.End, r.Start, r.End)
		}
		if r.Start == last.End {
			last.End = r.End
			continue
		}
		merged = append(merged, r)
	}
	return merged, ef.Machine, nil
}

// ApplyExtentFilterInPlace transforms one contiguous code extent at section-relative basePos in place.
func ApplyExtentFilterInPlace(buf []byte, machine elf.Machine, basePos uint32, encode bool) error {
	return format.ApplyExtentFilterInPlace(buf, uint16(machine), basePos, encode)
}

// ApplyELFFilter transforms executable section ranges in place according to target machine ISA.
func ApplyELFFilter(buf []byte, ranges []SectionRange, machine elf.Machine, encode bool) error {
	return format.ApplyELFFilter(buf, ranges, uint16(machine), encode)
}

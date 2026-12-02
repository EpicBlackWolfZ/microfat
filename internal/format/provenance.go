package format

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/EpicBlackWolfZ/microfat/internal/inputfile"
)

const (
	// StubEngineRustMinimal identifies the Rust minimal launcher stub.
	StubEngineRustMinimal = "rust-minimal"
	// StubEngineRustFull identifies the Rust full launcher stub.
	StubEngineRustFull = "rust-full"
	// StubEngineGoMinimal identifies the retired Go minimal launcher stub.
	StubEngineGoMinimal = "go-minimal"
	// StubEngineGoFull identifies the retired Go full launcher stub.
	StubEngineGoFull = "go-full"
	// StubEngineUnknown indicates no recognized stub provenance was found.
	StubEngineUnknown = "unknown"

	// MicrofatNoteOwner is the ELF PT_NOTE vendor name emitted by Rust stubs.
	MicrofatNoteOwner = "MICROFAT"
	// MicrofatStubNoteType is the PT_NOTE type identifier for stub metadata.
	MicrofatStubNoteType uint32 = 1
	// MicrofatDepsNoteType is the PT_NOTE type identifier for linked crates.
	MicrofatDepsNoteType uint32 = 2

	elfNoteHeaderBytes    = 12
	elfNoteAlignMask      = 3
	maxNoteSegmentBytes   = 1024 * 1024
	stubImplRust          = "rust"
	stubProfileMin        = "minimal"
	stubProfileFull       = "full"
	legacyGoStubPkgSuffix = "cmd/microfat-stub"
)

// StubProvenance records structured ELF PT_NOTE metadata embedded by Rust stubs.
type StubProvenance struct {
	StubImpl     string
	Profile      string
	RustcVersion string
	TargetTriple string
	BaselineTier string
	CrateVersion string
	Commit       string
	Dependencies map[string]string
}

// Engine maps embedded Rust provenance fields to a canonical stub_engine identifier.
func (p *StubProvenance) Engine() string {
	if p == nil || p.StubImpl != stubImplRust {
		return StubEngineUnknown
	}
	switch p.Profile {
	case stubProfileMin:
		return StubEngineRustMinimal
	case stubProfileFull:
		return StubEngineRustFull
	default:
		return StubEngineUnknown
	}
}

// ReadStubProvenance reads Rust stub PT_NOTE provenance from an ELF file on disk.
func ReadStubProvenance(path string) (*StubProvenance, error) {
	f, err := inputfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ReadStubProvenanceFromReader(f)
}

// ReadStubProvenanceFromReader parses MICROFAT PT_NOTE provenance records from r.
// Returns (nil, nil) if r is not an ELF image or carries no MICROFAT stub note.
func ReadStubProvenanceFromReader(r io.ReaderAt) (*StubProvenance, error) {
	if r == nil {
		return nil, nil
	}
	ef, err := elf.NewFile(r)
	if err != nil {
		return nil, nil
	}
	defer func() { _ = ef.Close() }()

	prov := &StubProvenance{}
	hasStubNote := false

	for _, prog := range ef.Progs {
		if prog.Type != elf.PT_NOTE || prog.Filesz == 0 || prog.Filesz > maxNoteSegmentBytes {
			continue
		}
		seg, readErr := io.ReadAll(io.LimitReader(prog.Open(), int64(prog.Filesz)))
		if readErr != nil || uint64(len(seg)) != prog.Filesz {
			continue
		}
		if parseNoteSegment(seg, ef.ByteOrder, prov) {
			hasStubNote = true
		}
	}

	if !hasStubNote {
		return nil, nil
	}
	return prov, nil
}

// DetectStubEngine inspects path and returns the launcher engine identifier.
func DetectStubEngine(path string) string {
	f, err := inputfile.Open(path)
	if err != nil {
		return StubEngineUnknown
	}
	defer func() { _ = f.Close() }()
	return DetectStubEngineFromReader(f)
}

// DetectStubEngineFromReader inspects r and returns rust-minimal, rust-full,
// go-minimal, go-full, or unknown.
func DetectStubEngineFromReader(r io.ReaderAt) string {
	if r == nil {
		return StubEngineUnknown
	}
	if prov, err := ReadStubProvenanceFromReader(r); err == nil && prov != nil {
		if engine := prov.Engine(); engine != StubEngineUnknown {
			return engine
		}
	}
	if bi, err := buildinfo.Read(r); err == nil && bi != nil {
		return detectGoBuildInfoEngine(bi)
	}
	return StubEngineUnknown
}

func detectGoBuildInfoEngine(bi *buildinfo.BuildInfo) string {
	if bi == nil {
		return StubEngineUnknown
	}
	for _, setting := range bi.Settings {
		if setting.Key == "-tags" {
			for tag := range strings.SplitSeq(setting.Value, ",") {
				if strings.TrimSpace(tag) == stubProfileMin {
					return StubEngineGoMinimal
				}
			}
		}
	}
	if strings.HasSuffix(bi.Path, legacyGoStubPkgSuffix) {
		return StubEngineGoFull
	}
	return StubEngineUnknown
}

func alignUp4(n uint32) (int, bool) {
	sum := uint64(n) + elfNoteAlignMask
	aligned := sum &^ elfNoteAlignMask
	if aligned > uint64(maxNoteSegmentBytes) {
		return 0, false
	}
	return int(aligned), true
}

func parseNoteSegment(seg []byte, order binary.ByteOrder, prov *StubProvenance) bool {
	hasStubNote := false
	pos := 0
	for pos < len(seg) {
		if len(seg)-pos < elfNoteHeaderBytes {
			return hasStubNote
		}
		nameSize := order.Uint32(seg[pos : pos+4])
		descSize := order.Uint32(seg[pos+4 : pos+8])
		noteType := order.Uint32(seg[pos+8 : pos+12])
		pos += elfNoteHeaderBytes

		namePadded, ok := alignUp4(nameSize)
		if !ok || namePadded > len(seg)-pos || int(nameSize) > namePadded {
			return hasStubNote
		}
		rawName := seg[pos : pos+int(nameSize)]
		pos += namePadded

		descPadded, ok := alignUp4(descSize)
		if !ok || descPadded > len(seg)-pos || int(descSize) > descPadded {
			return hasStubNote
		}
		rawDesc := seg[pos : pos+int(descSize)]
		pos += descPadded

		owner := string(bytes.TrimRight(rawName, "\x00"))
		if owner != MicrofatNoteOwner {
			continue
		}
		desc := string(bytes.TrimRight(rawDesc, "\x00"))
		switch noteType {
		case MicrofatStubNoteType:
			applyStubNote(desc, prov)
			hasStubNote = true
		case MicrofatDepsNoteType:
			applyDepsNote(desc, prov)
		}
	}
	return hasStubNote
}

func applyStubNote(desc string, prov *StubProvenance) {
	for line := range strings.SplitSeq(desc, "\n") {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "stub_impl":
			prov.StubImpl = value
		case "profile":
			prov.Profile = value
		case "rustc_version":
			prov.RustcVersion = value
		case "target_triple":
			prov.TargetTriple = value
		case "baseline_tier":
			prov.BaselineTier = value
		case "crate_version":
			prov.CrateVersion = value
		case "commit":
			prov.Commit = value
		}
	}
}

func applyDepsNote(desc string, prov *StubProvenance) {
	if prov.Dependencies == nil {
		prov.Dependencies = make(map[string]string)
	}
	for line := range strings.SplitSeq(desc, "\n") {
		if line == "" {
			continue
		}
		name, version, ok := strings.Cut(line, "=")
		if !ok || name == "" || version == "" {
			continue
		}
		prov.Dependencies[name] = version
	}
}

// FormatStubProvenanceSettings formats Rust stub metadata for build-settings diagnostics.
func FormatStubProvenanceSettings(prov *StubProvenance) string {
	if prov == nil {
		return ""
	}
	return fmt.Sprintf(
		"stub_impl=%s\nprofile=%s\nrustc_version=%s\ntarget_triple=%s\nbaseline_tier=%s\ncrate_version=%s\ncommit=%s\n",
		prov.StubImpl, prov.Profile, prov.RustcVersion, prov.TargetTriple, prov.BaselineTier, prov.CrateVersion, prov.Commit,
	)
}

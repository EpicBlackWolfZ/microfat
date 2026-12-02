package releasecheck

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
)

const (
	maxSingleFileBytes   = 250 * 1024 * 1024 // 250 MB
	maxTotalExtractBytes = 500 * 1024 * 1024 // 500 MB
	maxArchiveBytes      = 512 * 1024 * 1024 // Includes tar headers and padding.
	maxArchivePadding    = 1024 * 1024
	dirPerms             = 0o755
	filePerms            = 0o644
	execPerms            = 0o755
	drainBufferSize      = 4096
	releaseOSLinux       = "linux"
)

var rustSemverPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+`)

// VariantFacts contains facts extracted from a single variant inside a fat binary.
type VariantFacts struct {
	Level            string
	Offset           int64
	CompressedSize   int64
	UncompressedSize int64
	SHA256           string
	Compression      string
	BuildInfo        *buildinfo.BuildInfo
	ELFHeader        *elf.FileHeader
	Data             []byte
}

// ExecutableFacts contains facts about an extracted executable binary.
type ExecutableFacts struct {
	Name           string
	SHA256         string
	Size           int64
	HasInterp      bool
	BuildInfo      *buildinfo.BuildInfo
	StubProvenance *format.StubProvenance
	ELFHeader      *elf.FileHeader
}

// ArchiveFacts contains verified facts extracted from a release archive.
type ArchiveFacts struct {
	Kind             ArtifactKind // empty means a historical product archive
	ArchiveName      string
	ArchiveSHA256    string
	TargetArch       string
	StagingDir       string
	ExtractedDir     string
	Entries          map[string]bool
	Executables      map[string]*ExecutableFacts
	EmbeddedVariants map[string]*VariantFacts
}

// Cleanup safely removes the temporary staging directory and clears paths.
func (af *ArchiveFacts) Cleanup() error {
	if af == nil || af.StagingDir == "" {
		return nil
	}
	err := os.RemoveAll(af.StagingDir)
	af.StagingDir = ""
	af.ExtractedDir = ""
	return err
}

func sanitizeTarEntryName(rawName string) (string, error) {
	if strings.HasPrefix(rawName, "/") || strings.Contains(rawName, "\\") || strings.Contains(rawName, "\x00") {
		return "", fmt.Errorf("illegal relative or absolute path in archive: %s", rawName)
	}

	cleanName := path.Clean(rawName)
	if cleanName == "." {
		return "", nil // harmless root directory entry
	}
	cleanName = strings.TrimPrefix(cleanName, "./")
	if cleanName == "" || cleanName == "." {
		return "", nil // harmless root directory entry
	}

	if cleanName == ".." || strings.HasPrefix(cleanName, "../") {
		return "", fmt.Errorf("illegal relative or absolute path in archive: %s", rawName)
	}
	return cleanName, nil
}

func extractArchiveFileToDisk(tr io.Reader, hdr *tar.Header, destPath string, isRequiredExe bool, total *int64) (*ExecutableFacts, error) {
	if hdr.Size > maxSingleFileBytes {
		return nil, fmt.Errorf("file %s exceeds size limit (%d > %d)", hdr.Name, hdr.Size, maxSingleFileBytes)
	}
	*total += hdr.Size
	if *total > maxTotalExtractBytes {
		return nil, fmt.Errorf("archive exceeds total size limit (%d)", maxTotalExtractBytes)
	}

	if isRequiredExe && (hdr.Mode&0o111 == 0) {
		return nil, fmt.Errorf("required executable %s must have executable permissions, got mode %o", destPath, hdr.Mode)
	}

	perms := os.FileMode(filePerms)
	if hdr.Mode&0o111 != 0 {
		perms = execPerms
	}

	if err := os.MkdirAll(filepath.Dir(destPath), dirPerms); err != nil {
		return nil, fmt.Errorf("creating parent dir for %s: %w", destPath, err)
	}

	// #nosec G304 -- destPath generated inside staging directory
	outFile, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perms)
	if err != nil {
		return nil, fmt.Errorf("creating output file %s: %w", destPath, err)
	}

	fileHasher := sha256.New()
	mw := io.MultiWriter(outFile, fileHasher)
	written, copyErr := io.Copy(mw, io.LimitReader(tr, maxSingleFileBytes))
	closeErr := outFile.Close()
	if copyErr != nil {
		return nil, fmt.Errorf("extracting file %s: %w", destPath, copyErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("closing extracted file %s: %w", destPath, closeErr)
	}
	if written != hdr.Size {
		return nil, fmt.Errorf("size mismatch for %s: expected %d, got %d", destPath, hdr.Size, written)
	}

	if !isRequiredExe {
		return nil, nil
	}

	ef := &ExecutableFacts{
		Name:   filepath.Base(destPath),
		SHA256: hex.EncodeToString(fileHasher.Sum(nil)),
		Size:   written,
	}
	if bi, err := buildinfo.ReadFile(destPath); err == nil {
		ef.BuildInfo = bi
	}
	if prov, err := format.ReadStubProvenance(destPath); err == nil {
		ef.StubProvenance = prov
	}
	if efHeader, err := elf.Open(destPath); err == nil {
		ef.ELFHeader = &efHeader.FileHeader
		for _, prog := range efHeader.Progs {
			if prog.Type == elf.PT_INTERP {
				ef.HasInterp = true
				break
			}
		}
		_ = efHeader.Close()
	}
	return ef, nil
}

// ValidateArchive safely preflights, extracts, and validates an archive according to the contract.
func ValidateArchive(archivePath, expectedArch string, contract *ReleaseContract) (*ArchiveFacts, error) {
	// #nosec G304 -- archivePath provided by caller
	af, err := os.Open(archivePath)
	if err != nil {
		return nil, fmt.Errorf("opening archive: %w", err)
	}
	defer func() { _ = af.Close() }()

	h := sha256.New()
	trArchive := io.TeeReader(af, h)

	gzr, err := gzip.NewReader(trArchive)
	if err != nil {
		return nil, fmt.Errorf("reading gzip header: %w", err)
	}
	defer func() { _ = gzr.Close() }()

	stagingDir, err := os.MkdirTemp("", "microfat-archive-check-*")
	if err != nil {
		return nil, fmt.Errorf("creating staging directory: %w", err)
	}

	var success bool
	defer func() {
		if !success {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	extractedDir := filepath.Join(stagingDir, "archive")
	if err := os.MkdirAll(extractedDir, dirPerms); err != nil {
		return nil, fmt.Errorf("creating archive extraction directory: %w", err)
	}

	facts := &ArchiveFacts{
		ArchiveName:      filepath.Base(archivePath),
		TargetArch:       expectedArch,
		StagingDir:       stagingDir,
		ExtractedDir:     extractedDir,
		Entries:          make(map[string]bool),
		Executables:      make(map[string]*ExecutableFacts),
		EmbeddedVariants: make(map[string]*VariantFacts),
	}

	decoded := &io.LimitedReader{R: gzr, N: maxArchiveBytes + 1}
	if err := processArchiveEntries(tar.NewReader(decoded), extractedDir, facts); err != nil {
		return nil, err
	}

	if err := drainArchiveTrailer(decoded); err != nil {
		return nil, err
	}
	facts.ArchiveSHA256 = hex.EncodeToString(h.Sum(nil))

	for _, req := range contract.RequiredExecutables {
		if _, ok := facts.Executables[req]; !ok {
			return nil, fmt.Errorf("missing required root executable in archive: %s", req)
		}
	}

	microfatPath := filepath.Join(extractedDir, ReleaseProjectName)
	if err := inspectFatBinary(microfatPath, expectedArch, contract, facts); err != nil {
		return nil, fmt.Errorf("validating fat binary in archive: %w", err)
	}

	if err := validateISABuildSettings(expectedArch, contract, facts); err != nil {
		return nil, fmt.Errorf("validating ISA build settings: %w", err)
	}

	success = true
	return facts, nil
}

func processArchiveEntries(tr *tar.Reader, stagingDir string, facts *ArchiveFacts) error {
	var totalExtracted int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar entry: %w", err)
		}

		cleanName, err := sanitizeTarEntryName(hdr.Name)
		if err != nil {
			return err
		}
		if cleanName == "" {
			continue
		}

		if facts.Entries[cleanName] {
			return fmt.Errorf("duplicate entry in archive: %q", cleanName)
		}
		facts.Entries[cleanName] = true

		base := path.Base(cleanName)
		isRequiredExe := base == ReleaseProjectName || base == ReleaseFullStub || base == ReleaseMinStub
		if isRequiredExe && cleanName != base {
			return fmt.Errorf("nested collision with required executable name: %q", cleanName)
		}

		destPath := filepath.Join(stagingDir, filepath.FromSlash(cleanName))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(destPath, dirPerms); err != nil {
				return fmt.Errorf("creating directory %s: %w", cleanName, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			ef, err := extractArchiveFileToDisk(tr, hdr, destPath, isRequiredExe, &totalExtracted)
			if err != nil {
				return err
			}
			if isRequiredExe && ef != nil {
				facts.Executables[cleanName] = ef
			}
		default:
			return fmt.Errorf("unsupported entry type %v for %s", hdr.Typeflag, cleanName)
		}
	}
	return nil
}

// drainArchiveTrailer verifies gzip through EOF, allowing only bounded zero tar padding.
// Gzip's default multistream decoding also verifies empty and padding-only extra members.
func drainArchiveTrailer(r *io.LimitedReader) error {
	var drainBuf [drainBufferSize]byte
	var padding int64
	for {
		n, err := r.Read(drainBuf[:])
		if r.N == 0 {
			return fmt.Errorf("archive exceeds decompressed size limit (%d)", maxArchiveBytes)
		}
		padding += int64(n)
		if padding > maxArchivePadding {
			return fmt.Errorf("archive trailer exceeds padding limit (%d)", maxArchivePadding)
		}
		for _, value := range drainBuf[:n] {
			if value != 0 {
				return errors.New("unexpected data after tar archive")
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading archive trailer: %w", err)
		}
	}
}

func inspectFatBinary(fatPath, expectedArch string, contract *ReleaseContract, facts *ArchiveFacts) error {
	// #nosec G304 -- fatPath within validated staging directory
	f, err := os.Open(fatPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return err
	}

	idx, err := format.ReadTrailerAndIndex(f, fi.Size())
	if err != nil {
		return fmt.Errorf("reading index and trailer: %w", err)
	}

	if idx.TargetArch != expectedArch {
		return fmt.Errorf("target arch mismatch: expected %s, got %s", expectedArch, idx.TargetArch)
	}
	if idx.TargetOS != releaseOSLinux {
		return fmt.Errorf("target OS mismatch: expected %s, got %q", releaseOSLinux, idx.TargetOS)
	}

	expectedTiers, ok := contract.ExpectedTiers[expectedArch]
	if !ok {
		return fmt.Errorf("unknown architecture in contract: %s", expectedArch)
	}

	dictBytes, err := readSharedDictBytes(f, idx)
	if err != nil {
		return err
	}

	if err := decompressAndVerifyVariants(f, idx, expectedTiers, dictBytes, facts); err != nil {
		return err
	}

	return nil
}

func readSharedDictBytes(f *os.File, idx *format.Index) ([]byte, error) {
	if idx.DictionarySize <= 0 {
		return nil, nil
	}
	dictBytes := make([]byte, idx.DictionarySize)
	if _, err := f.ReadAt(dictBytes, idx.DictionaryOffset); err != nil {
		return nil, fmt.Errorf("reading shared dictionary: %w", err)
	}
	digest := sha256.Sum256(dictBytes)
	actual := hex.EncodeToString(digest[:])
	if actual != idx.DictionarySHA256 {
		return nil, fmt.Errorf("%w: expected %s, got %s", format.ErrDictionaryCorrupted, idx.DictionarySHA256, actual)
	}
	return dictBytes, nil
}

func decompressAndVerifyVariants(f *os.File, idx *format.Index, expectedTiers []string, dictBytes []byte, facts *ArchiveFacts) error {
	tierMap := make(map[string]bool)
	for _, t := range expectedTiers {
		tierMap[t] = true
	}

	for _, v := range idx.Variants {
		if !tierMap[v.Level] {
			return fmt.Errorf("unexpected variant level %s in %s fat binary", v.Level, idx.TargetArch)
		}

		var decompBuf bytes.Buffer
		hasher := sha256.New()
		mw := io.MultiWriter(&decompBuf, hasher)
		var decompErr error
		if idx.Version == format.FormatVersion3 && idx.V3 != nil {
			decompErr = format.ReconstructV3Variant(f, idx.V3, v.Level, mw, dictBytes, 0)
		} else {
			c, err := codec.Get(v.Compression)
			if err != nil {
				return fmt.Errorf("getting codec %s: %w", v.Compression, err)
			}
			secReader := io.NewSectionReader(f, v.Offset, v.CompressedSize)
			decompErr = codec.DecompressWithOptionalDict(c, mw, secReader, v.UncompressedSize, dictBytes)
		}
		if decompErr != nil {
			return fmt.Errorf("decompressing variant %s: %w", v.Level, decompErr)
		}

		actualHash := hex.EncodeToString(hasher.Sum(nil))
		if actualHash != v.SHA256 {
			return fmt.Errorf("checksum mismatch for variant %s: expected %s, got %s", v.Level, v.SHA256, actualHash)
		}

		payloadBytes := decompBuf.Bytes()
		vf := &VariantFacts{
			Level:            v.Level,
			Offset:           v.Offset,
			CompressedSize:   v.CompressedSize,
			UncompressedSize: v.UncompressedSize,
			SHA256:           actualHash,
			Compression:      v.Compression,
			Data:             payloadBytes,
		}

		if bi, err := buildinfo.Read(bytes.NewReader(payloadBytes)); err == nil {
			vf.BuildInfo = bi
		}
		if elfFile, err := elf.NewFile(bytes.NewReader(payloadBytes)); err == nil {
			vf.ELFHeader = &elfFile.FileHeader
			_ = elfFile.Close()
		}

		facts.EmbeddedVariants[v.Level] = vf
	}

	for _, expectedTier := range expectedTiers {
		if _, ok := facts.EmbeddedVariants[expectedTier]; !ok {
			return fmt.Errorf("missing expected tier %s in %s fat binary", expectedTier, idx.TargetArch)
		}
	}
	return nil
}

// ExtractArchiveSafely preflights and safely extracts an archive to targetDir.
func ExtractArchiveSafely(archivePath, targetDir string) error {
	// #nosec G304 -- archivePath provided by caller
	af, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("opening archive %s: %w", archivePath, err)
	}
	defer func() { _ = af.Close() }()

	gzr, err := gzip.NewReader(af)
	if err != nil {
		return fmt.Errorf("creating gzip reader: %w", err)
	}
	defer func() { _ = gzr.Close() }()

	decoded := &io.LimitedReader{R: gzr, N: maxArchiveBytes + 1}
	tr := tar.NewReader(decoded)
	seenEntries := make(map[string]bool)
	var totalExtracted int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar header: %w", err)
		}

		cleanName, err := sanitizeTarEntryName(hdr.Name)
		if err != nil {
			return err
		}
		if cleanName == "" {
			continue
		}

		if seenEntries[cleanName] {
			return fmt.Errorf("duplicate entry in archive: %s", cleanName)
		}
		seenEntries[cleanName] = true

		destPath := filepath.Join(targetDir, filepath.FromSlash(cleanName))
		cleanTargetDir := filepath.Clean(targetDir) + string(filepath.Separator)
		if !strings.HasPrefix(destPath, cleanTargetDir) && destPath != filepath.Clean(targetDir) {
			return fmt.Errorf("path escapes target directory: %s", destPath)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(destPath, dirPerms); err != nil {
				return fmt.Errorf("creating directory %s: %w", destPath, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if _, err := extractArchiveFileToDisk(tr, hdr, destPath, false, &totalExtracted); err != nil {
				return err
			}
		default:
			return fmt.Errorf("refusing to extract unsafe archive entry %s of type %v", hdr.Name, hdr.Typeflag)
		}
	}

	return drainArchiveTrailer(decoded)
}

// ExtractFileFromArchive safely validates the entire archive and extracts targetName at root to destPath.
func ExtractFileFromArchive(archivePath, targetName, destPath string) error {
	if targetName == "" || targetName == "." || targetName == ".." || path.Base(targetName) != targetName ||
		strings.Contains(targetName, "/") || strings.Contains(targetName, "\\") {
		return fmt.Errorf("invalid target name: %q", targetName)
	}

	// #nosec G304 -- archivePath provided by caller
	af, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer func() { _ = af.Close() }()

	gzr, err := gzip.NewReader(af)
	if err != nil {
		return err
	}
	defer func() { _ = gzr.Close() }()

	decoded := &io.LimitedReader{R: gzr, N: maxArchiveBytes + 1}
	tr := tar.NewReader(decoded)
	seenEntries := make(map[string]bool)
	var matchedBytes []byte
	found := false

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}

		cleanName, err := sanitizeTarEntryName(hdr.Name)
		if err != nil {
			return err
		}
		if cleanName == "" {
			continue
		}

		if seenEntries[cleanName] {
			return fmt.Errorf("duplicate entry in archive: %s", cleanName)
		}
		seenEntries[cleanName] = true

		if cleanName == targetName {
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				return fmt.Errorf("target entry %s is not a regular file", targetName)
			}
			if hdr.Size < 0 {
				return fmt.Errorf("target entry %s has negative size %d", targetName, hdr.Size)
			}
			if hdr.Size > maxSingleFileBytes {
				return fmt.Errorf("target entry %s exceeds size limit (%d > %d)", targetName, hdr.Size, maxSingleFileBytes)
			}
			data := make([]byte, hdr.Size)
			if _, err := io.ReadFull(tr, data); err != nil {
				return fmt.Errorf("reading target entry %s: %w", targetName, err)
			}
			matchedBytes = data
			found = true
		}
	}

	if err := drainArchiveTrailer(decoded); err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("target file %q not found in archive %s", targetName, archivePath)
	}

	if err := os.MkdirAll(filepath.Dir(destPath), dirPerms); err != nil {
		return err
	}

	return os.WriteFile(destPath, matchedBytes, execPerms)
}

func getBuildSetting(bi *buildinfo.BuildInfo, key string) (string, bool) {
	if bi == nil {
		return "", false
	}
	for _, s := range bi.Settings {
		if s.Key == key {
			return s.Value, true
		}
	}
	return "", false
}

func validateLinuxExecutableOS(header *elf.FileHeader, bi *buildinfo.BuildInfo) error {
	if header.OSABI != elf.ELFOSABI_NONE && header.OSABI != elf.ELFOSABI_LINUX {
		return fmt.Errorf("ELF OSABI %s is incompatible with Linux", header.OSABI)
	}
	found := false
	for _, setting := range bi.Settings {
		if setting.Key != "GOOS" {
			continue
		}
		if setting.Value != releaseOSLinux {
			return fmt.Errorf("GOOS setting mismatch: expected %s, got %q", releaseOSLinux, setting.Value)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("missing GOOS setting (expected %s)", releaseOSLinux)
	}
	return nil
}

func validateRustStubProvenance(expectedArch, req, expectedBaseline string, exe *ExecutableFacts) error {
	if exe.HasInterp {
		return fmt.Errorf("root executable %s must be a statically linked musl binary without PT_INTERP", req)
	}
	if exe.ELFHeader.OSABI != elf.ELFOSABI_NONE && exe.ELFHeader.OSABI != elf.ELFOSABI_LINUX {
		return fmt.Errorf("root executable %s: ELF OSABI %s is incompatible with Linux", req, exe.ELFHeader.OSABI)
	}
	prov := exe.StubProvenance
	if prov.StubImpl != "rust" {
		return fmt.Errorf("root executable %s has unexpected stub implementation %q", req, prov.StubImpl)
	}
	expectedTriple := "x86_64-unknown-linux-musl"
	if expectedArch == ArchARM64 {
		expectedTriple = "aarch64-unknown-linux-musl"
	}
	if prov.TargetTriple != expectedTriple {
		return fmt.Errorf("root executable %s target triple mismatch: expected %s, got %q", req, expectedTriple, prov.TargetTriple)
	}
	if prov.BaselineTier != expectedBaseline {
		return fmt.Errorf("root executable %s baseline tier mismatch: expected %s, got %q", req, expectedBaseline, prov.BaselineTier)
	}
	if !rustSemverPattern.MatchString(prov.RustcVersion) {
		return fmt.Errorf("root executable %s has invalid rustc version %q", req, prov.RustcVersion)
	}
	if strings.TrimSpace(prov.CrateVersion) == "" || prov.CrateVersion == "unknown" {
		return fmt.Errorf("root executable %s has invalid crate version %q", req, prov.CrateVersion)
	}
	switch req {
	case ReleaseFullStub:
		if prov.Profile != "full" {
			return fmt.Errorf("root executable %s profile mismatch: expected full, got %q", req, prov.Profile)
		}
	case ReleaseMinStub:
		if prov.Profile != "minimal" {
			return fmt.Errorf("root executable %s profile mismatch: expected minimal, got %q", req, prov.Profile)
		}
	case ReleaseProjectName:
		if prov.Profile != "full" && prov.Profile != "minimal" {
			return fmt.Errorf("root executable %s profile mismatch: expected full or minimal, got %q", req, prov.Profile)
		}
	}
	return nil
}

func validateRootExecutableISA(expectedArch, req string, exe *ExecutableFacts) error {
	if exe == nil {
		return fmt.Errorf("missing executable facts for %s", req)
	}
	expectedMachine := elf.EM_X86_64
	expectedSettingKey := "GOAMD64"
	expectedSettingVal := "v1"
	if expectedArch == ArchARM64 {
		expectedMachine = elf.EM_AARCH64
		expectedSettingKey = "GOARM64"
		expectedSettingVal = "v8.0"
	}

	if exe.ELFHeader == nil || exe.ELFHeader.Machine != expectedMachine {
		return fmt.Errorf("root executable %s is not a valid %s ELF binary", req, expectedArch)
	}
	if exe.BuildInfo == nil {
		if req != ReleaseInstaller && exe.StubProvenance != nil {
			return validateRustStubProvenance(expectedArch, req, expectedSettingVal, exe)
		}
		return fmt.Errorf("root executable %s is missing Go buildinfo", req)
	}
	if err := validateLinuxExecutableOS(exe.ELFHeader, exe.BuildInfo); err != nil {
		return fmt.Errorf("root executable %s: %w", req, err)
	}

	val, found := getBuildSetting(exe.BuildInfo, expectedSettingKey)
	if found && val != expectedSettingVal {
		return fmt.Errorf("root executable %s %s setting mismatch: expected %s, got %s", req, expectedSettingKey, expectedSettingVal, val)
	}
	return nil
}

func validateEmbeddedVariantISA(expectedArch, tier string, vf *VariantFacts) error {
	if vf == nil {
		return fmt.Errorf("missing variant facts for tier %s", tier)
	}
	expectedMachine := elf.EM_X86_64
	settingKey := "GOAMD64"
	expectedVal := tier
	baseline := "v1"
	if expectedArch == ArchARM64 {
		expectedMachine = elf.EM_AARCH64
		settingKey = "GOARM64"
		baseline = "v8.0"
	}

	if vf.ELFHeader == nil || vf.ELFHeader.Machine != expectedMachine {
		return fmt.Errorf("embedded variant %s is not a valid %s ELF binary", tier, expectedArch)
	}
	if vf.BuildInfo == nil {
		return fmt.Errorf("embedded variant %s is missing Go buildinfo", tier)
	}
	if err := validateLinuxExecutableOS(vf.ELFHeader, vf.BuildInfo); err != nil {
		return fmt.Errorf("embedded variant %s: %w", tier, err)
	}

	val, found := getBuildSetting(vf.BuildInfo, settingKey)
	if !found {
		if tier != baseline {
			return fmt.Errorf("embedded variant %s missing required %s setting (expected %s)", tier, settingKey, expectedVal)
		}
	} else if val != expectedVal {
		return fmt.Errorf("embedded variant %s %s mismatch: expected %s, got %s", tier, settingKey, expectedVal, val)
	}
	return nil
}

func validateISABuildSettings(expectedArch string, contract *ReleaseContract, facts *ArchiveFacts) error {
	requireRustStubs := UsesRustStubs(contract.Version)
	for _, req := range contract.RequiredExecutables {
		exe := facts.Executables[req]
		if err := validateRootExecutableISA(expectedArch, req, exe); err != nil {
			return err
		}
		if requireRustStubs && exe.StubProvenance == nil {
			return fmt.Errorf("root executable %s must use a Rust musl stub in v%s+", req, contract.Version)
		}
	}

	for tier, vf := range facts.EmbeddedVariants {
		if err := validateEmbeddedVariantISA(expectedArch, tier, vf); err != nil {
			return err
		}
	}
	return nil
}

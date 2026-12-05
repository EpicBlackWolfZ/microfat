package runtimeinfo

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// ExecutionOrigin describes how the current executable image was launched.
type ExecutionOrigin string

const (
	OriginNative ExecutionOrigin = "native"
	OriginMemfd  ExecutionOrigin = "memfd"
	OriginCache  ExecutionOrigin = "cache"
)

// VerifiedExecutable reports the verified outer executable path and consistency metadata.
//
// Matching payload size and SHA-256 against the outer fat binary index confirms
// payload-to-container consistency for dispatch discovery, not publisher authenticity or
// cryptographic authorization.
type VerifiedExecutable struct {
	Path            string          `json:"path"`
	Origin          ExecutionOrigin `json:"origin"`
	SelectedVariant string          `json:"selected_variant,omitempty"`
	PayloadSHA256   string          `json:"payload_sha256,omitempty"`
	PayloadSize     int64           `json:"payload_size,omitempty"`
}

var (
	// ErrInvalidExecutableHint indicates missing or malformed MICROFAT_* dispatch hints.
	ErrInvalidExecutableHint = errors.New("runtimeinfo: invalid or missing outer executable hint")
	// ErrPayloadMismatch indicates the running image does not match claimed or indexed payload bytes.
	ErrPayloadMismatch = errors.New("runtimeinfo: running payload does not match outer executable index")
	// ErrInvalidContainer indicates the claimed outer executable is malformed or not a valid microfat binary.
	ErrInvalidContainer = errors.New("runtimeinfo: outer executable is not a valid microfat container")
)

const (
	exeTrailerSize             = 56
	exeTrailerHashStart        = 16
	exeTrailerHashEnd          = 48
	exeTrailerMagicStart       = 48
	exeTrailerMagic            = "\x00\xFA\x7FMICRO"
	exeIndexMagicV2            = "\x00\xFAM2"
	exeFormatVersion2          = 2
	exeIndexMagicV3            = "\x00\xFAM3"
	exeFormatVersion3          = 3
	exeMaxIndexSize      int64 = 1024 * 1024
	exeMaxIndexSizeV3    int64 = 16 * 1024 * 1024
	exeMaxDictionarySize int64 = 1024 * 1024
	exeMaxPayloadSize    int64 = 1024 * 1024 * 1024
	exeBinaryHeaderSize        = 34
	exeMagicLen                = 4
	exeVersionOffset           = 4
	exeDictOffsetStart         = 14
	exeDictSizeStart           = 22
	exeDictIDStart             = 30
	exeSHA256HexLen            = 64
	exeUint16LenSize           = 2
	exeUint32FieldSize         = 4
	exeUint64FieldSize         = 8
	exeVariantNumericCnt       = 3
	exeDeletedSuffix           = " (deleted)"

	exeV3MinHeaderLen              = 21
	exeV3DictHdrLen                = 48
	exeV3BlockWireSize             = 49
	exeV3MaxBlocks                 = 65536
	exeV3MaxVariants               = 32
	exeV3MaxExtents                = 65536
	exeV3MaxBlockRawSize     int64 = 4 * 1024 * 1024
	exeV3FlagHasDict         byte  = 0x01
	exeV3VariantFlagFiltered byte  = 0x01
	exeV3ExtentFlagFiltered  byte  = 0x01
	exeV3CodecNone           byte  = 0
	exeV3CodecLZ4            byte  = 2
	exeV3MachineNone               = 0
	exeV3MachineX86_64             = 62
	exeV3MachineAArch64            = 183
	exeV3ExecRangeLen              = 16
	exeV3MinExtentLen              = 17
)

type resolverDeps struct {
	goos         string
	goarch       string
	lookupEnv    func(string) (string, bool)
	osExecutable func() (string, error)
	evalSymlinks func(string) (string, error)
	readlinkSelf func() (string, error)
	statPath     func(string) (os.FileInfo, error)
	openRegular  func(string) (*os.File, os.FileInfo, error)
	hashSelfExe  func() (int64, string, error)
	userHomeDir  func() (string, error)
	tempDir      func() string
	geteuid      func() int
}

func defaultResolverDeps() resolverDeps {
	return resolverDeps{
		goos:         runtime.GOOS,
		goarch:       runtime.GOARCH,
		lookupEnv:    os.LookupEnv,
		osExecutable: os.Executable,
		evalSymlinks: filepath.EvalSymlinks,
		readlinkSelf: func() (string, error) { return os.Readlink("/proc/self/exe") },
		statPath:     os.Stat,
		openRegular:  openRegularNonblock,
		hashSelfExe:  defaultHashSelfExe,
		userHomeDir:  os.UserHomeDir,
		tempDir:      os.TempDir,
		geteuid:      os.Geteuid,
	}
}

func defaultHashSelfExe() (int64, string, error) {
	// #nosec G304 -- /proc/self/exe is the kernel-exposed running executable image
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return 0, "", fmt.Errorf("opening /proc/self/exe: %w", err)
	}
	defer func() { _ = f.Close() }()

	hasher := sha256.New()
	lr := io.LimitReader(f, exeMaxPayloadSize+1)
	n, err := io.Copy(hasher, lr)
	if err != nil {
		return 0, "", fmt.Errorf("hashing /proc/self/exe: %w", err)
	}
	if n > exeMaxPayloadSize {
		return 0, "", fmt.Errorf("%w: running image exceeds %d bytes", ErrPayloadMismatch, exeMaxPayloadSize)
	}
	return n, hex.EncodeToString(hasher.Sum(nil)), nil
}

// ResolveVerifiedExecutable resolves the physical executable path for native or microfat-dispatched processes.
//
// For native execution it ignores inherited MICROFAT_* environment variables and verifies the
// resolved physical executable matches the kernel's running image. For memfd or cache dispatch on Linux,
// it verifies MICROFAT_ORIGINAL_EXE against the running payload's size, SHA-256 digest, and embedded
// Format v2 or Format v3 index before returning the outer fat binary path.
func ResolveVerifiedExecutable() (VerifiedExecutable, error) {
	return resolveVerifiedExecutableWithDeps(defaultResolverDeps())
}

func resolveVerifiedExecutableWithDeps(deps resolverDeps) (VerifiedExecutable, error) {
	if deps.goos != "linux" {
		return resolveNativeNonLinux(deps)
	}

	target, err := deps.readlinkSelf()
	if err != nil {
		return resolveNativeNonLinux(deps)
	}

	var origin ExecutionOrigin
	switch {
	case isMemfdExeTarget(target):
		origin = OriginMemfd
	case isInsideCacheExeTarget(target, deps):
		origin = OriginCache
	default:
		return resolveNativeLinux(deps)
	}

	return resolveDispatchedExecutable(origin, deps)
}

func resolveNativeNonLinux(deps resolverDeps) (VerifiedExecutable, error) {
	exePath, err := deps.osExecutable()
	if err != nil {
		return VerifiedExecutable{}, fmt.Errorf("resolving executable: %w", err)
	}
	physical, err := deps.evalSymlinks(exePath)
	if err != nil {
		physical = exePath
	}
	info, err := deps.statPath(physical)
	if err != nil {
		return VerifiedExecutable{}, fmt.Errorf("stat executable %q: %w", physical, err)
	}
	if !info.Mode().IsRegular() {
		return VerifiedExecutable{}, fmt.Errorf("%w: %q is not a regular file", ErrInvalidContainer, physical)
	}
	return VerifiedExecutable{Path: physical, Origin: OriginNative}, nil
}

func resolveNativeLinux(deps resolverDeps) (VerifiedExecutable, error) {
	exePath, err := deps.osExecutable()
	if err != nil {
		return VerifiedExecutable{}, fmt.Errorf("resolving executable: %w", err)
	}
	physical, err := deps.evalSymlinks(exePath)
	if err != nil {
		return VerifiedExecutable{}, fmt.Errorf("%w: resolving symlinks for %q: %w", ErrPayloadMismatch, exePath, err)
	}
	running, err := deps.statPath("/proc/self/exe")
	if err != nil {
		return VerifiedExecutable{}, fmt.Errorf("stat /proc/self/exe: %w", err)
	}
	current, err := deps.statPath(physical)
	if err != nil {
		return VerifiedExecutable{}, fmt.Errorf("%w: stat %q: %w", ErrPayloadMismatch, physical, err)
	}
	if !os.SameFile(running, current) {
		return VerifiedExecutable{}, fmt.Errorf("%w: running image differs from %q", ErrPayloadMismatch, physical)
	}
	return VerifiedExecutable{Path: physical, Origin: OriginNative}, nil
}

type dispatchHints struct {
	origExe string
	variant string
	size    int64
	sha256  string
}

func readAndValidateDispatchHints(origin ExecutionOrigin, lookup lookupEnv) (dispatchHints, error) {
	origExe, _ := lookup("MICROFAT_ORIGINAL_EXE")
	if origExe == "" || !filepath.IsAbs(origExe) {
		return dispatchHints{}, fmt.Errorf("%w: missing or non-absolute MICROFAT_ORIGINAL_EXE", ErrInvalidExecutableHint)
	}

	mode, ok := lookup("MICROFAT_DISPATCH_MODE")
	if !ok || mode == "" {
		mode, _ = lookup("MICROFAT_EXEC_MODE")
	}
	if mode != string(origin) {
		return dispatchHints{}, fmt.Errorf(
			"%w: dispatch mode %q does not match origin %q", ErrInvalidExecutableHint, mode, origin,
		)
	}

	variant, _ := lookup("MICROFAT_SELECTED_VARIANT")
	if strings.TrimSpace(variant) == "" {
		return dispatchHints{}, fmt.Errorf("%w: missing MICROFAT_SELECTED_VARIANT", ErrInvalidExecutableHint)
	}

	sizeStr, _ := lookup("MICROFAT_SELECTED_SIZE")
	if !decimalDigits(sizeStr) {
		return dispatchHints{}, fmt.Errorf("%w: invalid MICROFAT_SELECTED_SIZE %q", ErrInvalidExecutableHint, sizeStr)
	}
	size, err := strconv.ParseInt(sizeStr, decimalBase, integerBits)
	if err != nil || size <= 0 || size > exeMaxPayloadSize {
		return dispatchHints{}, fmt.Errorf("%w: MICROFAT_SELECTED_SIZE %q out of bounds", ErrInvalidExecutableHint, sizeStr)
	}

	shaStr, _ := lookup("MICROFAT_SELECTED_SHA256")
	if !isHexSHA256(shaStr) {
		return dispatchHints{}, fmt.Errorf("%w: invalid MICROFAT_SELECTED_SHA256", ErrInvalidExecutableHint)
	}

	return dispatchHints{
		origExe: origExe,
		variant: variant,
		size:    size,
		sha256:  strings.ToLower(shaStr),
	}, nil
}

func resolveDispatchedExecutable(origin ExecutionOrigin, deps resolverDeps) (VerifiedExecutable, error) {
	hints, err := readAndValidateDispatchHints(origin, deps.lookupEnv)
	if err != nil {
		return VerifiedExecutable{}, err
	}

	actualSize, actualDigest, err := deps.hashSelfExe()
	if err != nil {
		return VerifiedExecutable{}, err
	}
	if actualSize != hints.size || !strings.EqualFold(actualDigest, hints.sha256) {
		return VerifiedExecutable{}, fmt.Errorf(
			"%w: /proc/self/exe (%d bytes, %s) mismatches hints (%d bytes, %s)",
			ErrPayloadMismatch, actualSize, actualDigest, hints.size, hints.sha256,
		)
	}

	physicalOrig, err := deps.evalSymlinks(hints.origExe)
	if err != nil {
		return VerifiedExecutable{}, fmt.Errorf("resolving outer executable %q: %w", hints.origExe, err)
	}

	f, info, err := deps.openRegular(physicalOrig)
	if err != nil {
		return VerifiedExecutable{}, err
	}
	defer func() { _ = f.Close() }()

	idx, err := readContainerIndex(f, info.Size())
	if err != nil {
		return VerifiedExecutable{}, err
	}
	if idx.targetArch != deps.goarch {
		return VerifiedExecutable{}, fmt.Errorf(
			"%w: container arch %q does not match host %q", ErrInvalidContainer, idx.targetArch, deps.goarch,
		)
	}

	entry, found := idx.findVariant(hints.variant)
	if !found {
		return VerifiedExecutable{}, fmt.Errorf(
			"%w: variant %q missing from %q", ErrPayloadMismatch, hints.variant, physicalOrig,
		)
	}
	if entry.uncompressedSize != actualSize || !strings.EqualFold(entry.sha256, actualDigest) {
		return VerifiedExecutable{}, fmt.Errorf(
			"%w: variant %q (%d bytes, %s) mismatches running image (%d bytes, %s)",
			ErrPayloadMismatch, entry.level, entry.uncompressedSize, entry.sha256, actualSize, actualDigest,
		)
	}

	return VerifiedExecutable{
		Path:            physicalOrig,
		Origin:          origin,
		SelectedVariant: entry.level,
		PayloadSHA256:   strings.ToLower(actualDigest),
		PayloadSize:     actualSize,
	}, nil
}

func isMemfdExeTarget(target string) bool {
	prefix := ""
	switch {
	case strings.HasPrefix(target, "/memfd:"):
		prefix = "/memfd:"
	case strings.HasPrefix(target, "memfd:"):
		prefix = "memfd:"
	default:
		return false
	}
	if !strings.HasSuffix(target, exeDeletedSuffix) {
		return false
	}
	name := target[len(prefix) : len(target)-len(exeDeletedSuffix)]
	return name != "" && !strings.Contains(name, "/") && !strings.Contains(name, "\x00")
}

func evalAncestorSymlinks(p string, evalSymlinks func(string) (string, error)) string {
	cleanTarget := strings.TrimSuffix(p, exeDeletedSuffix)
	if eval, err := evalSymlinks(cleanTarget); err == nil && eval != "" {
		return eval
	}
	dir := filepath.Dir(cleanTarget)
	if evalDir, err := evalSymlinks(dir); err == nil && evalDir != "" {
		return filepath.Join(evalDir, filepath.Base(cleanTarget))
	}
	return cleanTarget
}

func candidateCacheRoots(deps resolverDeps) []string {
	var roots []string
	if envDir, ok := deps.lookupEnv("MICROFAT_CACHE_DIR"); ok && envDir != "" {
		roots = append(roots, envDir)
	}
	if xdg, ok := deps.lookupEnv("XDG_CACHE_HOME"); ok && xdg != "" {
		roots = append(roots, filepath.Join(xdg, "microfat"))
	} else if home, err := deps.userHomeDir(); err == nil && home != "" {
		roots = append(roots, filepath.Join(home, ".cache", "microfat"))
	}
	if tmp := deps.tempDir(); tmp != "" {
		roots = append(roots, filepath.Join(tmp, fmt.Sprintf(".microfat-%d", deps.geteuid())))
	}
	return roots
}

func isInsideCacheExeTarget(target string, deps resolverDeps) bool {
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	targetAbs = evalAncestorSymlinks(targetAbs, deps.evalSymlinks)

	for _, root := range candidateCacheRoots(deps) {
		rootAbs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		rootAbs = evalAncestorSymlinks(rootAbs, deps.evalSymlinks)
		if rootAbs == string(filepath.Separator) {
			continue
		}
		rel, err := filepath.Rel(rootAbs, targetAbs)
		if err != nil {
			continue
		}
		if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			continue
		}
		return true
	}
	return false
}

type containerVariant struct {
	level            string
	uncompressedSize int64
	sha256           string
}

type containerIndex struct {
	targetArch string
	variants   []containerVariant
}

func (idx *containerIndex) findVariant(level string) (containerVariant, bool) {
	want := normalizeVariantLevel(level)
	for _, v := range idx.variants {
		if normalizeVariantLevel(v.level) == want {
			return v, true
		}
	}
	return containerVariant{}, false
}

func normalizeVariantLevel(level string) string {
	s := strings.ToLower(strings.TrimSpace(level))
	s = strings.TrimPrefix(s, "amd64_")
	s = strings.TrimPrefix(s, "arm64_")
	if s == "x86_64" || s == "x86-64" {
		return "v1"
	}
	return s
}

func readContainerIndex(r io.ReaderAt, totalSize int64) (*containerIndex, error) {
	if totalSize < exeTrailerSize {
		return nil, fmt.Errorf("%w: file size %d smaller than trailer", ErrInvalidContainer, totalSize)
	}
	trailer := make([]byte, exeTrailerSize)
	if _, err := r.ReadAt(trailer, totalSize-exeTrailerSize); err != nil {
		return nil, fmt.Errorf("%w: reading trailer: %w", ErrInvalidContainer, err)
	}
	if string(trailer[exeTrailerMagicStart:]) != exeTrailerMagic {
		return nil, fmt.Errorf("%w: invalid trailer magic", ErrInvalidContainer)
	}

	idxOffU64 := binary.LittleEndian.Uint64(trailer[0:exeUint64FieldSize])
	idxSizeU64 := binary.LittleEndian.Uint64(trailer[exeUint64FieldSize:exeTrailerHashStart])
	if idxOffU64 > math.MaxInt64 || idxSizeU64 == 0 || idxSizeU64 > uint64(exeMaxIndexSizeV3) {
		return nil, fmt.Errorf("%w: invalid index offset or size", ErrInvalidContainer)
	}
	// #nosec G115 -- bounds checked against math.MaxInt64 and exeMaxIndexSizeV3 above
	idxOffset := int64(idxOffU64)
	// #nosec G115 -- bounded <= exeMaxIndexSizeV3
	idxSize := int64(idxSizeU64)
	trailerPos := totalSize - exeTrailerSize
	if idxOffset > trailerPos || idxSize != trailerPos-idxOffset {
		return nil, fmt.Errorf("%w: index does not adjoin trailer", ErrInvalidContainer)
	}

	rawIdx := make([]byte, int(idxSize))
	if _, err := r.ReadAt(rawIdx, idxOffset); err != nil {
		return nil, fmt.Errorf("%w: reading index: %w", ErrInvalidContainer, err)
	}
	sum := sha256.Sum256(rawIdx)
	if string(sum[:]) != string(trailer[exeTrailerHashStart:exeTrailerHashEnd]) {
		return nil, fmt.Errorf("%w: index SHA-256 checksum mismatch", ErrInvalidContainer)
	}
	if len(rawIdx) < exeMagicLen {
		return nil, fmt.Errorf("%w: truncated binary index", ErrInvalidContainer)
	}

	switch string(rawIdx[:exeMagicLen]) {
	case exeIndexMagicV2:
		if int64(len(rawIdx)) > exeMaxIndexSize {
			return nil, fmt.Errorf("%w: format v2 index size %d exceeds %d", ErrInvalidContainer, len(rawIdx), exeMaxIndexSize)
		}
		return parseContainerIndexV2(rawIdx, idxOffset)
	case exeIndexMagicV3:
		return parseContainerIndexV3(rawIdx, idxOffset)
	default:
		return nil, fmt.Errorf("%w: invalid binary index magic", ErrInvalidContainer)
	}
}

func parseContainerIndexV2(data []byte, indexOffset int64) (*containerIndex, error) {
	if len(data) < exeBinaryHeaderSize {
		return nil, fmt.Errorf("%w: truncated binary index", ErrInvalidContainer)
	}
	if string(data[:exeMagicLen]) != exeIndexMagicV2 {
		return nil, fmt.Errorf("%w: invalid binary index magic", ErrInvalidContainer)
	}
	version := binary.LittleEndian.Uint16(data[exeVersionOffset : exeVersionOffset+exeUint16LenSize])
	if version != exeFormatVersion2 {
		return nil, fmt.Errorf("%w: unsupported format version %d", ErrInvalidContainer, version)
	}

	dictOff, err := decodeContainerInt64(data[exeDictOffsetStart:exeDictSizeStart])
	if err != nil {
		return nil, err
	}
	dictSize, err := decodeContainerInt64(data[exeDictSizeStart:exeDictIDStart])
	if err != nil {
		return nil, err
	}
	dictID := binary.LittleEndian.Uint32(data[exeDictIDStart:exeBinaryHeaderSize])
	pos := exeBinaryHeaderSize

	dictSHA, pos, err := decodeContainerUint8Str(data, pos)
	if err != nil {
		return nil, err
	}
	dictEnd, err := validateContainerDictBounds(indexOffset, dictOff, dictSize, dictID, dictSHA)
	if err != nil {
		return nil, err
	}

	if _, pos, err = decodeContainerUint8Str(data, pos); err != nil { // targetOS
		return nil, err
	}
	targetArch, pos, err := decodeContainerUint8Str(data, pos)
	if err != nil {
		return nil, err
	}
	appNameLen, pos, err := decodeContainerUint16(data, pos)
	if err != nil {
		return nil, err
	}
	if appNameLen > len(data)-pos {
		return nil, fmt.Errorf("%w: truncated app name", ErrInvalidContainer)
	}
	pos += appNameLen

	varCount, pos, err := decodeContainerUint16(data, pos)
	if err != nil {
		return nil, err
	}

	variants := make([]containerVariant, 0, varCount)
	lastEnd := dictEnd
	for range varCount {
		entry, nextEnd, nextPos, err := parseContainerVariant(data, pos, indexOffset, lastEnd)
		if err != nil {
			return nil, err
		}
		pos = nextPos
		lastEnd = nextEnd
		variants = append(variants, entry)
	}
	if pos != len(data) {
		return nil, fmt.Errorf("%w: trailing index bytes", ErrInvalidContainer)
	}
	return &containerIndex{targetArch: targetArch, variants: variants}, nil
}

func parseContainerIndexV3(data []byte, indexOffset int64) (*containerIndex, error) {
	targetArch, machine, dictEnd, pos, err := parseV3Header(data, indexOffset)
	if err != nil {
		return nil, err
	}
	blockRawSizes, pos, err := parseV3BlockPool(data, pos, indexOffset, dictEnd)
	if err != nil {
		return nil, err
	}
	variants, pos, err := parseV3Variants(data, pos, machine, blockRawSizes)
	if err != nil {
		return nil, err
	}
	if pos != len(data) {
		return nil, fmt.Errorf("%w: trailing index bytes", ErrInvalidContainer)
	}
	return &containerIndex{targetArch: targetArch, variants: variants}, nil
}

func parseV3Header(data []byte, indexOffset int64) (string, uint16, int64, int, error) {
	if len(data) < exeV3MinHeaderLen {
		return "", 0, 0, 0, fmt.Errorf("%w: truncated v3 binary index", ErrInvalidContainer)
	}
	if string(data[:exeMagicLen]) != exeIndexMagicV3 {
		return "", 0, 0, 0, fmt.Errorf("%w: invalid v3 binary index magic", ErrInvalidContainer)
	}
	version := binary.LittleEndian.Uint16(data[exeVersionOffset : exeVersionOffset+exeUint16LenSize])
	if version != exeFormatVersion3 {
		return "", 0, 0, 0, fmt.Errorf("%w: unsupported format version %d", ErrInvalidContainer, version)
	}
	pos := exeVersionOffset + exeUint16LenSize

	appNameLen, pos, err := decodeContainerUint16(data, pos)
	if err != nil {
		return "", 0, 0, 0, err
	}
	if appNameLen > len(data)-pos {
		return "", 0, 0, 0, fmt.Errorf("%w: truncated v3 app name", ErrInvalidContainer)
	}
	pos += appNameLen

	targetOS, pos, err := decodeContainerUint8Str(data, pos)
	if err != nil {
		return "", 0, 0, 0, err
	}
	if targetOS == "" {
		return "", 0, 0, 0, fmt.Errorf("%w: empty v3 target os", ErrInvalidContainer)
	}
	targetArch, pos, err := decodeContainerUint8Str(data, pos)
	if err != nil {
		return "", 0, 0, 0, err
	}
	if targetArch == "" {
		return "", 0, 0, 0, fmt.Errorf("%w: empty v3 target arch", ErrInvalidContainer)
	}
	if len(data)-pos < exeUint64FieldSize {
		return "", 0, 0, 0, fmt.Errorf("%w: truncated v3 created timestamp", ErrInvalidContainer)
	}
	pos += exeUint64FieldSize

	machineInt, pos, err := decodeContainerUint16(data, pos)
	if err != nil {
		return "", 0, 0, 0, err
	}
	if machineInt != exeV3MachineNone && machineInt != exeV3MachineX86_64 && machineInt != exeV3MachineAArch64 {
		return "", 0, 0, 0, fmt.Errorf("%w: unsupported v3 machine %d", ErrInvalidContainer, machineInt)
	}
	// #nosec G115 -- machineInt validated in {0, 62, 183}
	machine := uint16(machineInt)

	if pos >= len(data) {
		return "", 0, 0, 0, fmt.Errorf("%w: truncated v3 index flags", ErrInvalidContainer)
	}
	flags := data[pos]
	pos++
	if (flags &^ exeV3FlagHasDict) != 0 {
		return "", 0, 0, 0, fmt.Errorf("%w: nonzero reserved v3 index flags 0x%02x", ErrInvalidContainer, flags)
	}

	var dictEnd int64
	if (flags & exeV3FlagHasDict) != 0 {
		if len(data)-pos < exeV3DictHdrLen {
			return "", 0, 0, 0, fmt.Errorf("%w: truncated v3 dictionary metadata", ErrInvalidContainer)
		}
		dictOffU64 := binary.LittleEndian.Uint64(data[pos : pos+exeUint64FieldSize])
		dictSizeU32 := binary.LittleEndian.Uint32(data[pos+exeUint64FieldSize : pos+exeUint64FieldSize+exeUint32FieldSize])
		pos += exeV3DictHdrLen

		if dictOffU64 > math.MaxInt64 || dictSizeU32 == 0 || int64(dictSizeU32) > exeMaxDictionarySize {
			return "", 0, 0, 0, fmt.Errorf("%w: invalid v3 dictionary bounds", ErrInvalidContainer)
		}
		// #nosec G115 -- checked <= math.MaxInt64 above
		dictOff := int64(dictOffU64)
		dictSize := int64(dictSizeU32)
		if dictOff > indexOffset || dictSize > indexOffset-dictOff {
			return "", 0, 0, 0, fmt.Errorf("%w: v3 dictionary exceeds index offset", ErrInvalidContainer)
		}
		dictEnd = dictOff + dictSize
	}
	return targetArch, machine, dictEnd, pos, nil
}

func parseV3BlockPool(data []byte, pos int, indexOffset, dictEnd int64) ([]uint32, int, error) {
	blockCount, pos, err := decodeContainerUint32(data, pos)
	if err != nil {
		return nil, 0, err
	}
	if blockCount == 0 || int64(blockCount) > exeV3MaxBlocks {
		return nil, 0, fmt.Errorf("%w: v3 block count %d out of range", ErrInvalidContainer, blockCount)
	}
	if int64(blockCount)*exeV3BlockWireSize > int64(len(data)-pos) {
		return nil, 0, fmt.Errorf("%w: truncated v3 block pool", ErrInvalidContainer)
	}

	blockRawSizes := make([]uint32, blockCount)
	lastEnd := dictEnd
	for i := range blockCount {
		blkOffU64 := binary.LittleEndian.Uint64(data[pos : pos+exeUint64FieldSize])
		compSizeU32 := binary.LittleEndian.Uint32(data[pos+exeUint64FieldSize : pos+exeUint64FieldSize+exeUint32FieldSize])
		rawSizeOffset := exeUint64FieldSize + exeUint32FieldSize
		rawSizeU32 := binary.LittleEndian.Uint32(data[pos+rawSizeOffset : pos+rawSizeOffset+exeUint32FieldSize])
		codec := data[pos+rawSizeOffset+exeUint32FieldSize]
		pos += exeV3BlockWireSize

		if blkOffU64 > math.MaxInt64 || compSizeU32 == 0 || rawSizeU32 == 0 || int64(rawSizeU32) > exeV3MaxBlockRawSize {
			return nil, 0, fmt.Errorf("%w: invalid v3 block %d sizes or offset", ErrInvalidContainer, i)
		}
		if codec > exeV3CodecLZ4 || (codec == exeV3CodecNone && compSizeU32 != rawSizeU32) {
			return nil, 0, fmt.Errorf("%w: invalid v3 block %d codec %d", ErrInvalidContainer, i, codec)
		}
		// #nosec G115 -- checked <= math.MaxInt64 above
		blkOff := int64(blkOffU64)
		compSize := int64(compSizeU32)
		if blkOff < lastEnd || blkOff > indexOffset || compSize > indexOffset-blkOff {
			return nil, 0, fmt.Errorf("%w: overlapping or out-of-bounds v3 block %d", ErrInvalidContainer, i)
		}
		lastEnd = blkOff + compSize
		blockRawSizes[i] = rawSizeU32
	}
	return blockRawSizes, pos, nil
}

func parseV3Variants(data []byte, pos int, machine uint16, blockRawSizes []uint32) ([]containerVariant, int, error) {
	variantCount, pos, err := decodeContainerUint32(data, pos)
	if err != nil {
		return nil, 0, err
	}
	if variantCount == 0 || int64(variantCount) > exeV3MaxVariants {
		return nil, 0, fmt.Errorf("%w: v3 variant count %d out of range", ErrInvalidContainer, variantCount)
	}

	variants := make([]containerVariant, 0, variantCount)
	for range variantCount {
		level, nextPos, err := decodeContainerUint8Str(data, pos)
		if err != nil {
			return nil, 0, err
		}
		pos = nextPos
		if strings.TrimSpace(level) == "" {
			return nil, 0, fmt.Errorf("%w: empty v3 variant level", ErrInvalidContainer)
		}
		if pos >= len(data) {
			return nil, 0, fmt.Errorf("%w: truncated v3 variant flags", ErrInvalidContainer)
		}
		vFlags := data[pos]
		pos++
		if (vFlags &^ exeV3VariantFlagFiltered) != 0 {
			return nil, 0, fmt.Errorf("%w: nonzero reserved v3 variant flags 0x%02x", ErrInvalidContainer, vFlags)
		}
		if len(data)-pos < exeUint64FieldSize+digestBytes {
			return nil, 0, fmt.Errorf("%w: truncated v3 variant header", ErrInvalidContainer)
		}
		uncompSize := binary.LittleEndian.Uint64(data[pos : pos+exeUint64FieldSize])
		pos += exeUint64FieldSize
		if uncompSize == 0 || uncompSize > uint64(exeMaxPayloadSize) {
			return nil, 0, fmt.Errorf("%w: invalid v3 variant uncompressed size %d", ErrInvalidContainer, uncompSize)
		}
		origSHA := data[pos : pos+digestBytes]
		pos += digestBytes

		pos, err = parseV3VariantExecRanges(data, pos, uncompSize)
		if err != nil {
			return nil, 0, err
		}
		pos, err = parseV3VariantExtents(data, pos, machine, blockRawSizes, uncompSize)
		if err != nil {
			return nil, 0, err
		}

		// #nosec G115 -- bounded <= exeMaxPayloadSize
		variants = append(variants, containerVariant{
			level:            level,
			uncompressedSize: int64(uncompSize),
			sha256:           hex.EncodeToString(origSHA),
		})
	}
	return variants, pos, nil
}

func parseV3VariantExecRanges(data []byte, pos int, uncompSize uint64) (int, error) {
	rangeCount, pos, err := decodeContainerUint32(data, pos)
	if err != nil {
		return 0, err
	}
	if int64(rangeCount) > int64(len(data)-pos)/exeV3ExecRangeLen {
		return 0, fmt.Errorf("%w: truncated v3 exec ranges", ErrInvalidContainer)
	}
	for range rangeCount {
		start := binary.LittleEndian.Uint64(data[pos : pos+exeUint64FieldSize])
		end := binary.LittleEndian.Uint64(data[pos+exeUint64FieldSize : pos+exeV3ExecRangeLen])
		pos += exeV3ExecRangeLen
		if start >= end || end > uncompSize {
			return 0, fmt.Errorf("%w: invalid v3 exec range [%d, %d)", ErrInvalidContainer, start, end)
		}
	}
	return pos, nil
}

func parseV3VariantExtents(
	data []byte,
	pos int,
	machine uint16,
	blockRawSizes []uint32,
	uncompSize uint64,
) (int, error) {
	extentCount, pos, err := decodeContainerUint32(data, pos)
	if err != nil {
		return 0, err
	}
	if extentCount == 0 || int64(extentCount) > exeV3MaxExtents {
		return 0, fmt.Errorf("%w: v3 extent count %d out of range", ErrInvalidContainer, extentCount)
	}
	if int64(extentCount) > int64(len(data)-pos)/exeV3MinExtentLen {
		return 0, fmt.Errorf("%w: truncated v3 extents", ErrInvalidContainer)
	}

	// #nosec G115 -- len(blockRawSizes) bounded <= exeV3MaxBlocks
	blockCount := uint32(len(blockRawSizes))
	expectedOff := uint64(0)
	for range extentCount {
		if len(data)-pos < exeV3MinExtentLen {
			return 0, fmt.Errorf("%w: truncated v3 extent", ErrInvalidContainer)
		}
		blockIdx := binary.LittleEndian.Uint32(data[pos : pos+exeUint32FieldSize])
		vOff := binary.LittleEndian.Uint64(data[pos+exeUint32FieldSize : pos+exeUint32FieldSize+exeUint64FieldSize])
		lenOff := exeUint32FieldSize + exeUint64FieldSize
		length := binary.LittleEndian.Uint32(data[pos+lenOff : pos+lenOff+exeUint32FieldSize])
		extFlags := data[pos+lenOff+exeUint32FieldSize]
		pos += exeV3MinExtentLen

		if blockIdx >= blockCount || (extFlags&^exeV3ExtentFlagFiltered) != 0 {
			return 0, fmt.Errorf("%w: invalid v3 extent block %d or flags 0x%02x", ErrInvalidContainer, blockIdx, extFlags)
		}
		if (extFlags & exeV3ExtentFlagFiltered) != 0 {
			if machine == exeV3MachineNone || len(data)-pos < exeUint32FieldSize {
				return 0, fmt.Errorf("%w: invalid or truncated filtered v3 extent", ErrInvalidContainer)
			}
			pos += exeUint32FieldSize
		}
		if vOff != expectedOff || length != blockRawSizes[blockIdx] || uint64(length) > uncompSize-vOff {
			return 0, fmt.Errorf("%w: non-contiguous or mismatched v3 extent", ErrInvalidContainer)
		}
		expectedOff += uint64(length)
	}
	if expectedOff != uncompSize {
		return 0, fmt.Errorf("%w: v3 extents cover %d bytes, expected %d", ErrInvalidContainer, expectedOff, uncompSize)
	}
	return pos, nil
}

func validateContainerDictBounds(indexOffset, dictOff, dictSize int64, dictID uint32, dictSHA string) (int64, error) {
	if dictSize == 0 {
		if dictOff != 0 || dictID != 0 || dictSHA != "" {
			return 0, fmt.Errorf("%w: unexpected zero-size dictionary metadata", ErrInvalidContainer)
		}
		return 0, nil
	}
	if dictSize > exeMaxDictionarySize || !isHexSHA256(dictSHA) || dictOff > indexOffset || dictSize > indexOffset-dictOff {
		return 0, fmt.Errorf("%w: dictionary bounds or checksum invalid", ErrInvalidContainer)
	}
	return dictOff + dictSize, nil
}

func parseContainerVariant(data []byte, pos int, indexOffset, lastEnd int64) (containerVariant, int64, int, error) {
	level, pos, err := decodeContainerUint8Str(data, pos)
	if err != nil {
		return containerVariant{}, 0, 0, err
	}
	const numBytes = exeVariantNumericCnt * exeUint64FieldSize
	if pos+numBytes > len(data) {
		return containerVariant{}, 0, 0, fmt.Errorf("%w: truncated variant header", ErrInvalidContainer)
	}
	vOff, err := decodeContainerInt64(data[pos : pos+exeUint64FieldSize])
	if err != nil {
		return containerVariant{}, 0, 0, err
	}
	compSize, err := decodeContainerInt64(data[pos+exeUint64FieldSize : pos+2*exeUint64FieldSize])
	if err != nil {
		return containerVariant{}, 0, 0, err
	}
	uncompSize, err := decodeContainerInt64(data[pos+2*exeUint64FieldSize : pos+numBytes])
	if err != nil {
		return containerVariant{}, 0, 0, err
	}
	pos += numBytes

	shaStr, pos, err := decodeContainerUint8Str(data, pos)
	if err != nil {
		return containerVariant{}, 0, 0, err
	}
	if _, pos, err = decodeContainerUint8Str(data, pos); err != nil { // compression
		return containerVariant{}, 0, 0, err
	}

	if vOff <= 0 || compSize <= 0 || uncompSize <= 0 || uncompSize > exeMaxPayloadSize {
		return containerVariant{}, 0, 0, fmt.Errorf("%w: invalid variant offset or sizes", ErrInvalidContainer)
	}
	if vOff < lastEnd || vOff > indexOffset || compSize > indexOffset-vOff {
		return containerVariant{}, 0, 0, fmt.Errorf("%w: overlapping or out-of-bounds variant segment", ErrInvalidContainer)
	}
	if !isHexSHA256(shaStr) {
		return containerVariant{}, 0, 0, fmt.Errorf("%w: invalid variant SHA-256", ErrInvalidContainer)
	}

	return containerVariant{
		level:            level,
		uncompressedSize: uncompSize,
		sha256:           strings.ToLower(shaStr),
	}, vOff + compSize, pos, nil
}

func decodeContainerInt64(raw []byte) (int64, error) {
	v := binary.LittleEndian.Uint64(raw)
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("%w: integer field overflows int64", ErrInvalidContainer)
	}
	// #nosec G115 -- checked <= math.MaxInt64
	return int64(v), nil
}

func decodeContainerUint16(data []byte, pos int) (int, int, error) {
	if pos+exeUint16LenSize > len(data) {
		return 0, 0, fmt.Errorf("%w: truncated uint16 field", ErrInvalidContainer)
	}
	return int(binary.LittleEndian.Uint16(data[pos : pos+exeUint16LenSize])), pos + exeUint16LenSize, nil
}

func decodeContainerUint32(data []byte, pos int) (uint32, int, error) {
	if pos+exeUint32FieldSize > len(data) {
		return 0, 0, fmt.Errorf("%w: truncated uint32 field", ErrInvalidContainer)
	}
	return binary.LittleEndian.Uint32(data[pos : pos+exeUint32FieldSize]), pos + exeUint32FieldSize, nil
}

func decodeContainerUint8Str(data []byte, pos int) (string, int, error) {
	if pos >= len(data) {
		return "", 0, fmt.Errorf("%w: truncated string length", ErrInvalidContainer)
	}
	n := int(data[pos])
	pos++
	if n > len(data)-pos {
		return "", 0, fmt.Errorf("%w: truncated string bytes", ErrInvalidContainer)
	}
	return string(data[pos : pos+n]), pos + n, nil
}

func isHexSHA256(s string) bool {
	if len(s) != exeSHA256HexLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

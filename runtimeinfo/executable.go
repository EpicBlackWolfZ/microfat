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
	exeMaxIndexSize      int64 = 1024 * 1024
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
	exeUint64FieldSize         = 8
	exeVariantNumericCnt       = 3
	exeDeletedSuffix           = " (deleted)"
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
// Format v2 index before returning the outer fat binary path.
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

	idx, err := readContainerIndexV2(f, info.Size())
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

type containerVariantV2 struct {
	level            string
	uncompressedSize int64
	sha256           string
}

type containerIndexV2 struct {
	targetArch string
	variants   []containerVariantV2
}

func (idx *containerIndexV2) findVariant(level string) (containerVariantV2, bool) {
	want := normalizeVariantLevel(level)
	for _, v := range idx.variants {
		if normalizeVariantLevel(v.level) == want {
			return v, true
		}
	}
	return containerVariantV2{}, false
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

func readContainerIndexV2(r io.ReaderAt, totalSize int64) (*containerIndexV2, error) {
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
	if idxOffU64 > math.MaxInt64 || idxSizeU64 == 0 || idxSizeU64 > uint64(exeMaxIndexSize) {
		return nil, fmt.Errorf("%w: invalid index offset or size", ErrInvalidContainer)
	}
	// #nosec G115 -- bounds checked against math.MaxInt64 and exeMaxIndexSize above
	idxOffset := int64(idxOffU64)
	// #nosec G115 -- bounded <= exeMaxIndexSize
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

	return parseContainerIndexV2(rawIdx, idxOffset)
}

func parseContainerIndexV2(data []byte, indexOffset int64) (*containerIndexV2, error) {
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

	variants := make([]containerVariantV2, 0, varCount)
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
	return &containerIndexV2{targetArch: targetArch, variants: variants}, nil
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

func parseContainerVariant(data []byte, pos int, indexOffset, lastEnd int64) (containerVariantV2, int64, int, error) {
	level, pos, err := decodeContainerUint8Str(data, pos)
	if err != nil {
		return containerVariantV2{}, 0, 0, err
	}
	const numBytes = exeVariantNumericCnt * exeUint64FieldSize
	if pos+numBytes > len(data) {
		return containerVariantV2{}, 0, 0, fmt.Errorf("%w: truncated variant header", ErrInvalidContainer)
	}
	vOff, err := decodeContainerInt64(data[pos : pos+exeUint64FieldSize])
	if err != nil {
		return containerVariantV2{}, 0, 0, err
	}
	compSize, err := decodeContainerInt64(data[pos+exeUint64FieldSize : pos+2*exeUint64FieldSize])
	if err != nil {
		return containerVariantV2{}, 0, 0, err
	}
	uncompSize, err := decodeContainerInt64(data[pos+2*exeUint64FieldSize : pos+numBytes])
	if err != nil {
		return containerVariantV2{}, 0, 0, err
	}
	pos += numBytes

	shaStr, pos, err := decodeContainerUint8Str(data, pos)
	if err != nil {
		return containerVariantV2{}, 0, 0, err
	}
	if _, pos, err = decodeContainerUint8Str(data, pos); err != nil { // compression
		return containerVariantV2{}, 0, 0, err
	}

	if vOff <= 0 || compSize <= 0 || uncompSize <= 0 || uncompSize > exeMaxPayloadSize {
		return containerVariantV2{}, 0, 0, fmt.Errorf("%w: invalid variant offset or sizes", ErrInvalidContainer)
	}
	if vOff < lastEnd || vOff > indexOffset || compSize > indexOffset-vOff {
		return containerVariantV2{}, 0, 0, fmt.Errorf("%w: overlapping or out-of-bounds variant segment", ErrInvalidContainer)
	}
	if !isHexSHA256(shaStr) {
		return containerVariantV2{}, 0, 0, fmt.Errorf("%w: invalid variant SHA-256", ErrInvalidContainer)
	}

	return containerVariantV2{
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

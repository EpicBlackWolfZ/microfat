package pack

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/EpicBlackWolfZ/microfat/internal/codec"
	"github.com/EpicBlackWolfZ/microfat/internal/format"
)

const (
	v3MinChunkFloor            = 16 * 1024
	v3DefaultChunkSize         = 128 * 1024
	v3MaskShiftExtra           = 1
	v3CDCSizeDivisor           = 2
	v3CDCSizeMult              = 2
	v3PreallocHalfDiv          = 2
	v3GearSlots                = 256
	v3MinDictHistoryBytes      = 64
	v3MinDictBlocks            = 2
	v3MaxDictSampleBytes       = 128 * 1024
	v3DictHistoryFraction      = 4
	v3DictRetryAttempts        = 2
	v3MinRawDictHistBytes      = 8
	v3DefaultMaxZstdWindow     = 0
	v3ProfitabilityProbeOffset = int64(1)
	v3SnapMarginBytes          = 16

	v3MaxBlockWorkers                 = 8
	v3WorkerWorkspaceZstdFastestBytes = 8 * packMebiByte
	v3WorkerWorkspaceZstdDefaultBytes = 16 * packMebiByte
	v3WorkerWorkspaceZstdBetterBytes  = 32 * packMebiByte
	v3WorkerWorkspaceZstdBestBytes    = 64 * packMebiByte
	v3EncodeCapDivisor                = 2
	v3EncodeCapOverhead               = 64

	v3SplitMixGamma uint64 = 0x9E3779B97F4A7C15
	v3SplitMixMult1 uint64 = 0xBF58476D1CE4E5B9
	v3SplitMixMult2 uint64 = 0x94D049BB133111EB
	v3SplitMixS1           = 30
	v3SplitMixS2           = 27
	v3SplitMixS3           = 31
)

var v3GearTable = buildV3GearTable()

func buildV3GearTable() [v3GearSlots]uint64 {
	var table [v3GearSlots]uint64
	for i := range v3GearSlots {
		z := uint64(i+1) * v3SplitMixGamma
		z = (z ^ (z >> v3SplitMixS1)) * v3SplitMixMult1
		z = (z ^ (z >> v3SplitMixS2)) * v3SplitMixMult2
		table[i] = z ^ (z >> v3SplitMixS3)
	}
	return table
}

type v3BlockKey struct {
	sha256 [format.HashLen]byte
	codec  uint8
}

type v3PendingBlock struct {
	sha256    [format.HashLen]byte
	codecByte uint8
	codecImpl codec.Codec
	compLevel string
	raw       []byte
}

type v3BuildState struct {
	blocks       []*v3PendingBlock
	blockIdxByID map[v3BlockKey]uint32
	machine      uint16
}

func v3FastCDCMasks(avgSize int) (minSize, maxSize int, maskS, maskL uint64) {
	if avgSize < v3MinChunkFloor {
		avgSize = v3DefaultChunkSize
	}
	maxAvg := int(format.V3MaxBlockRawSize) / v3CDCSizeMult
	if avgSize > maxAvg {
		avgSize = maxAvg
	}
	pow2 := max(bits.Len(uint(avgSize))-1, 1) // #nosec G115 -- avgSize >= v3MinChunkFloor
	minSize = avgSize / v3CDCSizeDivisor
	maxSize = min(avgSize*v3CDCSizeMult, int(format.V3MaxBlockRawSize)-v3SnapMarginBytes)
	maskS = (uint64(1) << (pow2 + v3MaskShiftExtra)) - 1
	maskL = (uint64(1) << (pow2 - v3MaskShiftExtra)) - 1
	return minSize, maxSize, maskS, maskL
}

func v3ExecutableRangesELF(elfBytes []byte) ([]format.V3ExecRange, uint16, error) {
	ef, err := elf.NewFile(bytes.NewReader(elfBytes))
	if err != nil {
		return nil, format.V3MachineNone, nil
	}
	defer func() {
		_ = ef.Close()
	}()

	var machine uint16
	switch ef.Machine {
	case elf.EM_X86_64:
		machine = format.V3MachineX86_64
	case elf.EM_AARCH64:
		machine = format.V3MachineAArch64
	default:
		return nil, format.V3MachineNone, nil
	}

	totalLen := uint64(len(elfBytes))
	var ranges []format.V3ExecRange
	for _, s := range ef.Sections {
		if s.Type == elf.SHT_NOBITS || (s.Flags&elf.SHF_EXECINSTR) == 0 || s.Size == 0 {
			continue
		}
		if s.Offset > totalLen || s.Size > totalLen-s.Offset {
			return nil, machine, fmt.Errorf("%w: section %s [%d,+%d) outside %d",
				format.ErrInvalidELFRange, s.Name, s.Offset, s.Size, totalLen)
		}
		ranges = append(ranges, format.V3ExecRange{Start: s.Offset, End: s.Offset + s.Size})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].Start == ranges[j].Start {
			return ranges[i].End < ranges[j].End
		}
		return ranges[i].Start < ranges[j].Start
	})
	merged := make([]format.V3ExecRange, 0, len(ranges))
	for _, r := range ranges {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if r.Start < last.End {
			return nil, machine, fmt.Errorf("%w: overlapping executable ranges [%d,%d) and [%d,%d)",
				format.ErrInvalidELFRange, last.Start, last.End, r.Start, r.End)
		}
		if r.Start == last.End {
			last.End = r.End
			continue
		}
		merged = append(merged, r)
	}
	return merged, machine, nil
}

func v3SectionAlignedSpans(raw []byte) []format.V3ExecRange {
	total := uint64(len(raw))
	if total == 0 {
		return nil
	}
	ef, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return []format.V3ExecRange{{Start: 0, End: total}}
	}
	defer func() {
		_ = ef.Close()
	}()

	cuts := make([]uint64, 0, v3CDCSizeMult+len(ef.Sections)*v3CDCSizeMult)
	cuts = append(cuts, 0, total)
	for _, s := range ef.Sections {
		if s.Type == elf.SHT_NOBITS || s.Size == 0 || s.Offset >= total {
			continue
		}
		end := min(s.Offset+s.Size, total)
		cuts = append(cuts, s.Offset, end)
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i] < cuts[j] })
	var spans []format.V3ExecRange
	prev := cuts[0]
	for _, c := range cuts[1:] {
		if c > prev {
			spans = append(spans, format.V3ExecRange{Start: prev, End: c})
			prev = c
		}
	}
	return spans
}

func v3ChunkVariantData(raw, probeImg []byte, avgSize int) []format.V3ExecRange {
	minSize, maxSize, maskS, maskL := v3FastCDCMasks(avgSize)
	if avgSize < v3MinChunkFloor {
		avgSize = v3DefaultChunkSize
	}
	spans := v3SectionAlignedSpans(raw)
	var out []format.V3ExecRange
	for _, sp := range spans {
		off := int(sp.Start)   // #nosec G115 -- bounded by len(raw) <= V3MaxPayloadSize
		spanEnd := int(sp.End) // #nosec G115 -- bounded by len(raw) <= V3MaxPayloadSize
		for off < spanEnd {
			if spanEnd-off <= minSize {
				out = append(out, format.V3ExecRange{
					Start: uint64(off),     // #nosec G115 -- non-negative index
					End:   uint64(spanEnd), // #nosec G115 -- non-negative index
				})
				off = spanEnd
				continue
			}
			norm := min(off+avgSize, spanEnd)
			lim := min(off+maxSize, spanEnd)
			cut := v3FindCDCCut(probeImg, off, minSize, norm, lim, maskS, maskL)
			out = append(out, format.V3ExecRange{
				Start: uint64(off), // #nosec G115 -- non-negative index
				End:   uint64(cut), // #nosec G115 -- non-negative index
			})
			off = cut
		}
	}
	return out
}

func v3FindCDCCut(img []byte, off, minSize, norm, lim int, maskS, maskL uint64) int {
	cut := off + minSize
	var fp uint64
	for cut < norm {
		fp = (fp << 1) + v3GearTable[img[cut]]
		cut++
		if (fp & maskS) == 0 {
			return cut
		}
	}
	for cut < lim {
		fp = (fp << 1) + v3GearTable[img[cut]]
		cut++
		if (fp & maskL) == 0 {
			return cut
		}
	}
	return cut
}

func v3AlignChunksToExecRanges(
	rawChunks []format.V3ExecRange,
	raw []byte,
	execRanges []format.V3ExecRange,
	machine uint16,
) []format.V3ExecRange {
	if len(rawChunks) == 0 || len(execRanges) == 0 {
		return v3SplitOversizedChunks(rawChunks)
	}
	totalLen := uint64(len(raw))
	cuts := make([]uint64, 0, v3CDCSizeMult+len(rawChunks)*v3CDCSizeMult+len(execRanges)*v3CDCSizeMult)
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
		case format.V3MachineX86_64:
			relCuts = format.SnapX86FilterCuts(raw[er.Start:er.End], relCuts)
		case format.V3MachineAArch64:
			relCuts = format.SnapARM64FilterCuts(er.End-er.Start, relCuts)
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

	out := make([]format.V3ExecRange, 0, len(finalCuts)-1)
	for i := 0; i+1 < len(finalCuts); i++ {
		if finalCuts[i+1] > finalCuts[i] {
			out = append(out, format.V3ExecRange{Start: finalCuts[i], End: finalCuts[i+1]})
		}
	}
	return v3SplitOversizedChunks(out)
}

// v3SplitOversizedChunks guarantees no chunk exceeds V3MaxBlockRawSize even if snapping merged adjacent cuts.
func v3SplitOversizedChunks(chunks []format.V3ExecRange) []format.V3ExecRange {
	maxBlock := uint64(format.V3MaxBlockRawSize)
	needSplit := false
	for _, ch := range chunks {
		if ch.End-ch.Start > maxBlock {
			needSplit = true
			break
		}
	}
	if !needSplit {
		return chunks
	}
	out := make([]format.V3ExecRange, 0, len(chunks))
	for _, ch := range chunks {
		cur := ch.Start
		for ch.End-cur > maxBlock {
			next := cur + maxBlock
			out = append(out, format.V3ExecRange{Start: cur, End: next})
			cur = next
		}
		if cur < ch.End {
			out = append(out, format.V3ExecRange{Start: cur, End: ch.End})
		}
	}
	return out
}

func v3ExecRangeForChunk(ch format.V3ExecRange, execRanges []format.V3ExecRange, idx *int) (format.V3ExecRange, bool) {
	for *idx < len(execRanges) && execRanges[*idx].End <= ch.Start {
		*idx++
	}
	if *idx < len(execRanges) {
		er := execRanges[*idx]
		if ch.Start >= er.Start && ch.End <= er.End {
			return er, true
		}
	}
	return format.V3ExecRange{}, false
}

func v3PrepareVariantFilterProbe(raw []byte, disableFilter bool) ([]byte, []format.V3ExecRange, uint16, error) {
	if disableFilter {
		return raw, nil, format.V3MachineNone, nil
	}
	ranges, machine, err := v3ExecutableRangesELF(raw)
	if err != nil {
		return nil, nil, format.V3MachineNone, err
	}
	if len(ranges) == 0 || machine == format.V3MachineNone {
		return raw, nil, machine, nil
	}
	probe := make([]byte, len(raw))
	copy(probe, raw)
	if err := format.ApplyELFFilter(probe, ranges, machine, true); err != nil {
		return nil, nil, machine, err
	}
	return probe, ranges, machine, nil
}

func (s *v3BuildState) ingestVariant(
	normLevel string,
	raw []byte,
	opts *Options,
) (format.V3VariantMeta, error) {
	if len(raw) == 0 || int64(len(raw)) > format.V3MaxPayloadSize {
		return format.V3VariantMeta{}, fmt.Errorf("%w: variant %s length %d out of range", format.ErrPayloadTooLarge, normLevel, len(raw))
	}

	c, resolvedLevel, err := resolveVariantCompression(opts, normLevel, int64(len(raw)))
	if err != nil {
		return format.V3VariantMeta{}, err
	}
	codecByte, err := format.V3CodecFromName(c.Name())
	if err != nil {
		return format.V3VariantMeta{}, err
	}

	probeImg, execRanges, vMachine, err := v3PrepareVariantFilterProbe(raw, opts.V3DisableELFFilter)
	if err != nil {
		return format.V3VariantMeta{}, fmt.Errorf("prepare filter probe for %s: %w", normLevel, err)
	}
	if s.machine == format.V3MachineNone && vMachine != format.V3MachineNone {
		s.machine = vMachine
	} else if s.machine != format.V3MachineNone && vMachine != format.V3MachineNone && s.machine != vMachine {
		return format.V3VariantMeta{}, fmt.Errorf("%w: variant %s machine %d mismatches %d",
			format.ErrInvalidV3Index, normLevel, vMachine, s.machine)
	}

	origSum := sha256.Sum256(raw)
	chunks := v3AlignChunksToExecRanges(v3ChunkVariantData(raw, probeImg, opts.V3AvgChunkSize), raw, execRanges, vMachine)
	extents := make([]format.V3Extent, 0, len(chunks))
	erIdx := 0
	for _, ch := range chunks {
		if int64(len(extents)) >= format.V3MaxExtentsPerVariant {
			return format.V3VariantMeta{}, fmt.Errorf("%w: variant %s exceeds %d extents",
				format.ErrInvalidV3Extent, normLevel, format.V3MaxExtentsPerVariant)
		}
		chunkLen := ch.End - ch.Start
		chunkData := make([]byte, chunkLen)
		copy(chunkData, raw[ch.Start:ch.End])

		var (
			filtered      bool
			filterBasePos uint32
		)
		if er, inside := v3ExecRangeForChunk(ch, execRanges, &erIdx); inside && vMachine != format.V3MachineNone {
			filterBasePos = uint32(ch.Start - er.Start) // #nosec G115 -- deliberate mod-2^32 section offset
			if err := format.ApplyExtentFilterInPlace(chunkData, vMachine, filterBasePos, true); err != nil {
				return format.V3VariantMeta{}, fmt.Errorf("filter variant %s extent [%d,%d): %w", normLevel, ch.Start, ch.End, err)
			}
			filtered = true
		}

		blkSum := sha256.Sum256(chunkData)
		key := v3BlockKey{sha256: blkSum, codec: codecByte}
		blkIdx, exists := s.blockIdxByID[key]
		if !exists {
			if int64(len(s.blocks)) >= format.V3MaxBlocks {
				return format.V3VariantMeta{}, fmt.Errorf("%w: block count exceeds %d", format.ErrInvalidV3Index, format.V3MaxBlocks)
			}
			blkIdx = uint32(len(s.blocks)) // #nosec G115 -- checked < format.V3MaxBlocks
			s.blockIdxByID[key] = blkIdx
			s.blocks = append(s.blocks, &v3PendingBlock{
				sha256:    blkSum,
				codecByte: codecByte,
				codecImpl: c,
				compLevel: resolvedLevel,
				raw:       chunkData,
			})
		}
		extents = append(extents, format.V3Extent{
			BlockIdx:      blkIdx,
			VariantOffset: ch.Start,
			Length:        uint32(chunkLen), // #nosec G115 -- bounded by V3MaxBlockRawSize
			Filtered:      filtered,
			FilterBasePos: filterBasePos,
		})
	}

	return format.V3VariantMeta{
		Level:            normLevel,
		Filtered:         vMachine != format.V3MachineNone && len(execRanges) > 0,
		UncompressedSize: uint64(len(raw)),
		OrigSHA256:       origSum,
		ExecRanges:       execRanges,
		Extents:          extents,
	}, nil
}

func v3StratifiedDictSamples(blocks []*v3PendingBlock, targetDictSize int, includeAll bool) [][]byte {
	var sampleBlocks []*v3PendingBlock
	totalRaw := 0
	for _, b := range blocks {
		if includeAll || b.codecByte == format.V3CodecZstd {
			sampleBlocks = append(sampleBlocks, b)
			totalRaw += len(b.raw)
		}
	}
	if len(sampleBlocks) == 0 || totalRaw < v3MinRawDictHistBytes {
		return nil
	}
	if targetDictSize <= 0 {
		targetDictSize = codec.DefaultDictSize
	}
	if targetDictSize > codec.MaxDictSize {
		targetDictSize = codec.MaxDictSize
	}

	histCap := max(min(targetDictSize, totalRaw/v3DictHistoryFraction), v3MinRawDictHistBytes)
	var hist bytes.Buffer
	hist.Grow(histCap)
	perBlock := max(histCap/len(sampleBlocks), v3MinDictHistoryBytes)
	for _, b := range sampleBlocks {
		if hist.Len() >= histCap {
			break
		}
		want := min(perBlock, len(b.raw), histCap-hist.Len())
		if want > 0 {
			hist.Write(b.raw[:want])
		}
	}

	samples := make([][]byte, 0, len(sampleBlocks)+1)
	if hist.Len() >= v3MinRawDictHistBytes {
		samples = append(samples, hist.Bytes())
	}
	for _, b := range sampleBlocks {
		s := b.raw
		for len(s) > v3MaxDictSampleBytes {
			samples = append(samples, s[:v3MaxDictSampleBytes])
			s = s[v3MaxDictSampleBytes:]
		}
		if len(s) > 0 {
			samples = append(samples, s)
		}
	}
	return samples
}

func trainV3SharedDictionary(blocks []*v3PendingBlock, levels []string, opts *Options) ([]byte, error) {
	hasZstd := false
	for _, b := range blocks {
		if b.codecByte == format.V3CodecZstd {
			hasZstd = true
			break
		}
	}
	autoCandidate := opts.DictProfitable || isSizeProfile(opts.Profile)
	if !opts.EnableDict && (!autoCandidate || !hasZstd || len(blocks) < v3MinDictBlocks) {
		return nil, nil
	}
	if opts.EnableDict && len(levels) < minVariantsForDict {
		return nil, fmt.Errorf("training shared dictionary: requires at least two variants")
	}

	samples := v3StratifiedDictSamples(blocks, opts.DictSize, opts.EnableDict)
	if len(samples) < v3MinDictBlocks {
		if opts.EnableDict {
			return nil, fmt.Errorf("training shared dictionary: insufficient zstd block samples")
		}
		return nil, nil
	}

	dictSize := opts.DictSize
	if dictSize <= 0 {
		dictSize = codec.DefaultDictSize
	}
	if dictSize > codec.MaxDictSize {
		dictSize = codec.MaxDictSize
	}

	dict, err := codec.TrainDictionary(samples, dictSize, opts.CompressionLevel)
	if err != nil {
		if opts.EnableDict {
			return nil, fmt.Errorf("training shared dictionary: %w", err)
		}
		opts.warnf("shared dictionary training failed (%v); proceeding with independent block compression", err)
		return nil, nil
	}
	if len(dict) == 0 || int64(len(dict)) > format.V3MaxDictionarySize {
		if opts.EnableDict {
			return nil, fmt.Errorf("training shared dictionary: produced invalid dictionary size %d", len(dict))
		}
		return nil, nil
	}
	return dict, nil
}

func v3BlockEncoderWorkspaceBytes(codecName, resolvedLevel string) int64 {
	switch codecName {
	case codec.AlgorithmNone:
		return packWorkspaceNoneBytes
	case codec.AlgorithmLZ4:
		return encoderWorkspaceBytes(codecName, resolvedLevel)
	case codec.AlgorithmZstd:
		lvl, err := codec.NewZstdCodec().MapLevel(resolvedLevel)
		if err != nil {
			return v3WorkerWorkspaceZstdDefaultBytes
		}
		lower := strings.ToLower(lvl.String())
		switch {
		case strings.Contains(lower, "fastest"):
			return v3WorkerWorkspaceZstdFastestBytes
		case strings.Contains(lower, "better"):
			return v3WorkerWorkspaceZstdBetterBytes
		case strings.Contains(lower, "best"):
			return v3WorkerWorkspaceZstdBestBytes
		default:
			return v3WorkerWorkspaceZstdDefaultBytes
		}
	default:
		return v3WorkerWorkspaceZstdDefaultBytes
	}
}

func resolveV3BlockWorkers(blocks []*v3PendingBlock, workerLimit int) int {
	if len(blocks) <= 1 {
		return 1
	}
	cpuBudget := max(readPackGOMAXPROCSFunc(), 1)
	limits, limitsErr := readPackCgroupLimitsFunc()
	if limitsErr == nil && limits.CPUs > 0 && limits.CPUs < cpuBudget {
		cpuBudget = limits.CPUs
	}
	maxWorkers := min(cpuBudget, len(blocks), v3MaxBlockWorkers)
	if workerLimit > 0 && workerLimit < maxWorkers {
		maxWorkers = workerLimit
	}

	var worstWorkerBytes int64
	for _, b := range blocks {
		codecName := ""
		if b.codecImpl != nil {
			codecName = b.codecImpl.Name()
		}
		est := int64(len(b.raw))*packRawPayloadGCFactor + v3BlockEncoderWorkspaceBytes(codecName, b.compLevel)
		if est > worstWorkerBytes {
			worstWorkerBytes = est
		}
	}

	memCeiling, hasCeiling := effectivePackMemoryCeiling(limits, limitsErr == nil)
	if hasCeiling {
		usableBytes := (memCeiling / packUsableMemoryDenominator) * packUsableMemoryNumerator
		if usableBytes <= packBaseMemoryReserveBytes {
			return 1
		}
		workerBudget := usableBytes - packBaseMemoryReserveBytes
		memWorkers := max(int(workerBudget/max(worstWorkerBytes, int64(1))), 1)
		maxWorkers = min(maxWorkers, memWorkers)
	}
	return max(maxWorkers, 1)
}

func compressV3Blocks(blocks []*v3PendingBlock, dict []byte, workerLimit int) ([][]byte, int64, int, error) {
	compressed := make([][]byte, len(blocks))
	if len(blocks) == 0 {
		return compressed, 0, 1, nil
	}
	workers := resolveV3BlockWorkers(blocks, workerLimit)
	maxBlockBytes := 0
	for _, blk := range blocks {
		if len(blk.raw) > maxBlockBytes {
			maxBlockBytes = len(blk.raw)
		}
	}

	var (
		nextIdx uint32
		mu      sync.Mutex
		wg      sync.WaitGroup
		firstEr error
	)
	for range workers {
		wg.Go(func() {
			var scratch bytes.Buffer
			zstdEncs := make(map[string]*codec.ZstdBlockEncoder)
			defer func() {
				for _, enc := range zstdEncs {
					_ = enc.Close()
				}
			}()
			for {
				mu.Lock()
				idx := int(nextIdx)
				if firstEr == nil && idx < len(blocks) {
					nextIdx++
				} else {
					idx = -1
				}
				mu.Unlock()
				if idx < 0 {
					return
				}

				blk := blocks[idx]
				if blk.codecByte == format.V3CodecZstd {
					if _, isZstd := blk.codecImpl.(*codec.ZstdCodec); isZstd {
						enc, ok := zstdEncs[blk.compLevel]
						if !ok {
							var initErr error
							enc, initErr = codec.NewZstdBlockEncoder(blk.compLevel, dict, maxBlockBytes)
							if initErr != nil {
								mu.Lock()
								if firstEr == nil {
									firstEr = fmt.Errorf("compressing block %d: %w", idx, initErr)
								}
								mu.Unlock()
								return
							}
							zstdEncs[blk.compLevel] = enc
						}
						dst := make([]byte, 0, len(blk.raw)/v3EncodeCapDivisor+v3EncodeCapOverhead)
						compressed[idx] = enc.Encode(dst, blk.raw)
						continue
					}
				}

				scratch.Reset()
				var err error
				if blk.codecByte == format.V3CodecZstd && len(dict) > 0 {
					if dc, ok := blk.codecImpl.(codec.DictCodec); ok {
						err = dc.CompressWithDict(&scratch, blk.raw, blk.compLevel, dict)
					} else {
						err = blk.codecImpl.Compress(&scratch, blk.raw, blk.compLevel)
					}
				} else {
					err = blk.codecImpl.Compress(&scratch, blk.raw, blk.compLevel)
				}
				if err != nil {
					mu.Lock()
					if firstEr == nil {
						firstEr = fmt.Errorf("compressing block %d: %w", idx, err)
					}
					mu.Unlock()
					return
				}
				out := make([]byte, scratch.Len())
				copy(out, scratch.Bytes())
				compressed[idx] = out
			}
		})
	}
	wg.Wait()
	if firstEr != nil {
		return nil, 0, workers, firstEr
	}

	var totalBytes int64
	for _, c := range compressed {
		totalBytes += int64(len(c))
	}
	return compressed, totalBytes, workers, nil
}

func buildV3IndexFromCompressed(
	stubSize int64,
	createdUnix int64,
	machine uint16,
	opts *Options,
	dict []byte,
	blocks []*v3PendingBlock,
	compressed [][]byte,
	variants []format.V3VariantMeta,
) (*format.V3Index, int64, error) {
	v3Idx := &format.V3Index{
		Version:     format.FormatVersion3,
		AppName:     opts.AppName,
		TargetOS:    opts.TargetOS,
		TargetArch:  opts.TargetArch,
		CreatedUnix: createdUnix,
		Machine:     machine,
		HasDict:     len(dict) > 0,
		Blocks:      make([]format.V3BlockMeta, len(blocks)),
		Variants:    variants,
	}

	curOff := stubSize
	if len(dict) > 0 {
		dictNext, err := advanceLayoutOffset(curOff, int64(len(dict)))
		if err != nil {
			return nil, 0, err
		}
		v3Idx.DictOffset = uint64(curOff)  // #nosec G115 -- curOff > 0
		v3Idx.DictSize = uint32(len(dict)) // #nosec G115 -- bounded by V3MaxDictionarySize
		v3Idx.DictID = codec.DefaultDictionaryID
		v3Idx.DictSHA256 = sha256.Sum256(dict)
		curOff = dictNext
	}

	for i, blk := range blocks {
		compLen := int64(len(compressed[i]))
		nextOff, err := advanceLayoutOffset(curOff, compLen)
		if err != nil {
			return nil, 0, err
		}
		v3Idx.Blocks[i] = format.V3BlockMeta{
			Offset:         uint64(curOff),       // #nosec G115 -- curOff > 0
			CompressedSize: uint32(compLen),      // #nosec G115 -- bounded compressed block
			RawSize:        uint32(len(blk.raw)), // #nosec G115 -- bounded by V3MaxBlockRawSize
			Codec:          blk.codecByte,
			SHA256:         blk.sha256,
		}
		curOff = nextOff
	}
	return v3Idx, curOff, nil
}

func packV3(opts *Options, levels []string, createdUnix int64) (*format.Index, error) {
	state := &v3BuildState{
		blockIdxByID: make(map[v3BlockKey]uint32),
	}
	variants := make([]format.V3VariantMeta, 0, len(levels))
	for _, lvl := range levels {
		norm := format.NormalizeVariant(lvl)
		raw, err := readBoundedInput(filepath.Clean(opts.Variants[lvl]), format.V3MaxPayloadSize)
		if err != nil {
			return nil, fmt.Errorf("%w: %s (%w)", ErrVariantNotFound, opts.Variants[lvl], err)
		}
		meta, err := state.ingestVariant(norm, raw, opts)
		if err != nil {
			return nil, err
		}
		variants = append(variants, meta)
	}

	candidateDict, err := trainV3SharedDictionary(state.blocks, levels, opts)
	if err != nil {
		return nil, err
	}

	chosenDict, chosenCompressed, err := selectV3ProfitableBlocks(
		state, candidateDict, createdUnix, opts, variants,
	)
	if err != nil {
		return nil, err
	}

	return writeV3FatBinaryFile(opts, state.machine, createdUnix, chosenDict, state.blocks, chosenCompressed, variants)
}

func selectV3ProfitableBlocks(
	state *v3BuildState,
	candidateDict []byte,
	createdUnix int64,
	opts *Options,
	variants []format.V3VariantMeta,
) ([]byte, [][]byte, error) {
	chosenDict := candidateDict
	chosenCompressed, payloadBytes, workersUsed, err := compressV3Blocks(state.blocks, chosenDict, opts.VariantWorkerLimit)
	if err != nil {
		return nil, nil, err
	}
	if opts.VariantWorkers != nil {
		opts.VariantWorkers(workersUsed)
	}

	spoolLimit := opts.MaxSpoolBytes
	if spoolLimit <= 0 {
		spoolLimit = MaxDictProfitabilitySpoolBytes
	}
	spoolUsed := payloadBytes + int64(len(chosenDict))
	if spoolUsed > spoolLimit {
		return nil, nil, fmt.Errorf("%w: staged bytes %d exceed limit %d", ErrSpoolBudgetExceeded, spoolUsed, spoolLimit)
	}

	useProfitableGate := !opts.EnableDict && (opts.DictProfitable || isSizeProfile(opts.Profile))
	if useProfitableGate && len(candidateDict) > 0 {
		noDictCompressed, noDictBytes, _, noErr := compressV3Blocks(state.blocks, nil, opts.VariantWorkerLimit)
		if noErr != nil {
			return nil, nil, noErr
		}
		spoolUsed += noDictBytes
		if spoolUsed > spoolLimit {
			return nil, nil, fmt.Errorf("%w: staged bytes %d exceed limit %d", ErrSpoolBudgetExceeded, spoolUsed, spoolLimit)
		}
		withDictIdx, _, wErr := buildV3IndexFromCompressed(
			v3ProfitabilityProbeOffset, createdUnix, state.machine, opts, candidateDict, state.blocks, chosenCompressed, variants,
		)
		if wErr != nil {
			return nil, nil, wErr
		}
		withoutDictIdx, _, nErr := buildV3IndexFromCompressed(
			v3ProfitabilityProbeOffset, createdUnix, state.machine, opts, nil, state.blocks, noDictCompressed, variants,
		)
		if nErr != nil {
			return nil, nil, nErr
		}
		withDictWire, wMErr := format.MarshalV3Index(withDictIdx)
		if wMErr != nil {
			return nil, nil, wMErr
		}
		withoutDictWire, nMErr := format.MarshalV3Index(withoutDictIdx)
		if nMErr != nil {
			return nil, nil, nMErr
		}
		withDictTotal := int64(len(candidateDict)) + payloadBytes + int64(len(withDictWire))
		withoutDictTotal := noDictBytes + int64(len(withoutDictWire))
		if withDictTotal >= withoutDictTotal {
			chosenDict = nil
			chosenCompressed = noDictCompressed
		}
	}
	return chosenDict, chosenCompressed, nil
}

func writeV3FatBinaryFile(
	opts *Options,
	machine uint16,
	createdUnix int64,
	chosenDict []byte,
	blocks []*v3PendingBlock,
	chosenCompressed [][]byte,
	variants []format.V3VariantMeta,
) (*format.Index, error) {
	outDir := filepath.Dir(opts.OutputPath)
	tmpFile, err := os.CreateTemp(outDir, ".microfat-pack-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("creating temporary output file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	stubSize, err := writeStubBinaryFromPath(tmpFile, opts.StubPath)
	if err != nil {
		return nil, err
	}
	if len(chosenDict) > 0 {
		if _, err := tmpFile.Write(chosenDict); err != nil {
			return nil, fmt.Errorf("writing shared dictionary: %w", err)
		}
	}
	for i, cBytes := range chosenCompressed {
		if _, err := tmpFile.Write(cBytes); err != nil {
			return nil, fmt.Errorf("writing compressed block %d: %w", i, err)
		}
	}

	v3Idx, currentOffset, err := buildV3IndexFromCompressed(
		stubSize, createdUnix, machine, opts, chosenDict, blocks, chosenCompressed, variants,
	)
	if err != nil {
		return nil, err
	}
	if _, err := format.WriteV3IndexAndTrailer(tmpFile, v3Idx, currentOffset); err != nil {
		return nil, fmt.Errorf("writing format v3 index and trailer: %w", err)
	}
	if err := finalizeOutputFile(tmpFile, tmpPath, opts.OutputPath, opts.Permissions); err != nil {
		return nil, err
	}
	return v3Idx.ToIndex(), nil
}

func trimBinaryV3(
	r io.ReaderAt,
	totalSize int64,
	v3 *format.V3Index,
	targetLevel string,
	out io.Writer,
	opts TrimOptions,
) (*format.Index, error) {
	selected, found := v3.FindVariant(targetLevel)
	if !found {
		return nil, fmt.Errorf("variant level %q not found in binary manifest", targetLevel)
	}
	stubSize, err := v3.StubEndOffset()
	if err != nil || stubSize > totalSize {
		return nil, fmt.Errorf("%w: invalid stub offset in format v3 index", format.ErrInvalidV3Index)
	}
	if _, err := io.Copy(out, io.NewSectionReader(r, 0, stubSize)); err != nil {
		return nil, fmt.Errorf("copying stub binary: %w", err)
	}

	keptBlocks, reindexedExtents, origIndices, err := format.CompactV3BlockPool(v3.Blocks, *selected)
	if err != nil {
		return nil, err
	}

	keepDict := false
	if v3.HasDict && v3.DictSize > 0 {
		for _, blk := range keptBlocks {
			if blk.Codec == format.V3CodecZstd {
				keepDict = true
				break
			}
		}
	}

	currentOffset := stubSize
	var dictOffset int64
	if keepDict {
		var dictErr error
		// #nosec G115 -- validated by ReadTrailerAndIndex bounds check
		dictOffset, currentOffset, dictErr = copyTrimmedSegment(
			out, r, int64(v3.DictOffset), int64(v3.DictSize), currentOffset, "dictionary",
		)
		if dictErr != nil {
			return nil, dictErr
		}
	}

	newBlocks := make([]format.V3BlockMeta, len(keptBlocks))
	for i, origIdx := range origIndices {
		blk := keptBlocks[i]
		src := v3.Blocks[origIdx]
		// #nosec G115 -- validated by ReadTrailerAndIndex bounds check
		newOff, nextOff, copyErr := copyTrimmedSegment(
			out, r, int64(src.Offset), int64(src.CompressedSize), currentOffset, "block",
		)
		if copyErr != nil {
			return nil, copyErr
		}
		blk.Offset = uint64(newOff) // #nosec G115 -- non-negative offset
		newBlocks[i] = blk
		currentOffset = nextOff
	}

	createdUnix := v3.CreatedUnix
	if opts.CreatedUnix != nil {
		createdUnix = *opts.CreatedUnix
	}
	newVariant := *selected
	newVariant.Extents = reindexedExtents
	newV3 := &format.V3Index{
		Version:     format.FormatVersion3,
		AppName:     v3.AppName,
		TargetOS:    v3.TargetOS,
		TargetArch:  v3.TargetArch,
		CreatedUnix: createdUnix,
		Machine:     v3.Machine,
		HasDict:     keepDict,
		Blocks:      newBlocks,
		Variants:    []format.V3VariantMeta{newVariant},
	}
	if keepDict {
		newV3.DictOffset = uint64(dictOffset) // #nosec G115 -- non-negative offset
		newV3.DictSize = v3.DictSize
		newV3.DictID = v3.DictID
		newV3.DictSHA256 = v3.DictSHA256
	}

	if _, err := format.WriteV3IndexAndTrailer(out, newV3, currentOffset); err != nil {
		return nil, fmt.Errorf("writing trimmed format v3 index and trailer: %w", err)
	}
	return newV3.ToIndex(), nil
}

func verifyBinaryV3(r io.ReaderAt, idx *format.Index, v3 *format.V3Index) (*format.Index, []VerificationResult, error) {
	dictBytes, err := format.ReadVerifiedV3Dictionary(r, v3)
	if err != nil {
		return nil, nil, err
	}
	results := make([]VerificationResult, 0, len(v3.Variants))
	for i, v := range v3.Variants {
		entry := idx.Variants[i]
		res := VerificationResult{
			Level:            entry.Level,
			CompressedSize:   entry.CompressedSize,
			UncompressedSize: entry.UncompressedSize,
			ExpectedSHA256:   entry.SHA256,
		}
		hasher := sha256.New()
		if recErr := format.ReconstructV3Variant(r, v3, v.Level, hasher, dictBytes, 0); recErr != nil {
			res.Error = recErr
			res.ErrorString = recErr.Error()
			results = append(results, res)
			continue
		}
		res.ActualSHA256 = hex.EncodeToString(hasher.Sum(nil))
		res.Valid = true
		results = append(results, res)
	}
	return idx, results, nil
}

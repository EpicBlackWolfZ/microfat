package v050bench

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/nodewright/microfat/benchmarks/analysis"
	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/nodewright/microfat/internal/format"
)

type metricSpec struct {
	name      string
	unit      string
	direction string
}

const (
	unitBytes = "bytes"
	unitNS    = "ns"
)

var (
	comparisonMetrics = []metricSpec{
		{name: "bundle_bytes", unit: unitBytes, direction: directionLowerBetter},
		{name: ModeColdMemfd + "_ns", unit: unitNS, direction: directionLowerBetter},
		{name: ModeColdCache + "_ns", unit: unitNS, direction: directionLowerBetter},
		{name: ModeWarmAuto + "_ns", unit: unitNS, direction: directionLowerBetter},
		{name: ModeColdMemfd + "_rss_bytes", unit: unitBytes, direction: directionLowerBetter},
		{name: ModeColdCache + "_rss_bytes", unit: unitBytes, direction: directionLowerBetter},
		{name: "pack_wall_ns", unit: unitNS, direction: directionLowerBetter},
		{name: "pack_rss_bytes", unit: unitBytes, direction: directionLowerBetter},
	}

	nativeComparisonMetrics = []metricSpec{
		{name: ModeColdMemfd + "_ns", unit: unitNS, direction: directionLowerBetter},
		{name: ModeColdCache + "_ns", unit: unitNS, direction: directionLowerBetter},
		{name: ModeWarmAuto + "_ns", unit: unitNS, direction: directionLowerBetter},
		{name: ModeColdMemfd + "_rss_bytes", unit: unitBytes, direction: directionLowerBetter},
		{name: ModeColdCache + "_rss_bytes", unit: unitBytes, direction: directionLowerBetter},
	}
)

// SummarizeValues computes quantile statistics over finite positive or zero values.
func SummarizeValues(values []float64) QuantileSummary {
	finite := make([]float64, 0, len(values))
	var sum float64
	for _, v := range values {
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			finite = append(finite, v)
			sum += v
		}
	}
	if len(finite) == 0 {
		return QuantileSummary{}
	}
	slices.Sort(finite)
	return QuantileSummary{
		Count: len(finite),
		Min:   finite[0],
		Mean:  sum / float64(len(finite)),
		P50:   analysis.Quantile(finite, quantileP50),
		P95:   analysis.Quantile(finite, quantileP95),
		P99:   analysis.Quantile(finite, quantileP99),
		Max:   finite[len(finite)-1],
	}
}

// BuildArmSummaries aggregates size, startup, RSS, and Pack metrics per arm.
func BuildArmSummaries(
	arms []Arm,
	artifacts map[string]ArtifactMeta,
	nativeBytes int64,
	packs []PackObservation,
	startups []StartupObservation,
) []ArmSummary {
	summaries := make([]ArmSummary, 0, len(arms))
	for _, arm := range arms {
		meta := artifacts[arm.ID]
		ratio := 0.0
		if nativeBytes > 0 && meta.Bytes > 0 {
			ratio = float64(meta.Bytes) / float64(nativeBytes)
		}
		summary := ArmSummary{
			Arm:       arm,
			Artifact:  meta,
			SizeRatio: ratio,
			Startup:   make(map[string]QuantileSummary),
			PeakRSS:   make(map[string]QuantileSummary),
		}
		collectArmStartups(&summary, arm.ID, startups)
		collectArmPacks(&summary, arm, packs)
		summaries = append(summaries, summary)
	}
	return summaries
}

func collectArmStartups(summary *ArmSummary, armID string, startups []StartupObservation) {
	byModeNS := map[string][]float64{}
	byModeRSS := map[string][]float64{}
	for _, obs := range startups {
		if obs.ArmID != armID || obs.Error != "" || obs.ExitCode != 0 {
			continue
		}
		byModeNS[obs.Mode] = append(byModeNS[obs.Mode], float64(obs.WallNS))
		if obs.PeakRSSByte > 0 {
			byModeRSS[obs.Mode] = append(byModeRSS[obs.Mode], float64(obs.PeakRSSByte))
		}
	}
	for mode, vals := range byModeNS {
		summary.Startup[mode] = SummarizeValues(vals)
	}
	for mode, vals := range byModeRSS {
		summary.PeakRSS[mode] = SummarizeValues(vals)
	}
}

func collectArmPacks(summary *ArmSummary, arm Arm, packs []PackObservation) {
	if arm.NativeOnly {
		return
	}
	var wallVals, rssVals []float64
	for _, obs := range packs {
		if obs.ArmID != arm.ID || obs.Error != "" || obs.ExitCode != 0 {
			continue
		}
		wallVals = append(wallVals, float64(obs.WallNS))
		if obs.PeakRSSByte > 0 {
			rssVals = append(rssVals, float64(obs.PeakRSSByte))
		}
	}
	if len(wallVals) > 0 {
		wallSummary := SummarizeValues(wallVals)
		summary.PackTime = &wallSummary
	}
	if len(rssVals) > 0 {
		rssSummary := SummarizeValues(rssVals)
		summary.PackRSS = &rssSummary
	}
}

// ComputeComparisons computes paired statistical comparisons across v3-vs-v2, v0.5.0-vs-v0.4.1, and vs-native.
func ComputeComparisons(
	cfg Config,
	arms []Arm,
	artifacts map[string]ArtifactMeta,
	packs []PackObservation,
	startups []StartupObservation,
) ([]PairedComparison, error) {
	obs := indexObservations(artifacts, packs, startups)
	var comparisons []PairedComparison

	for _, arm := range arms {
		if arm.NativeOnly {
			continue
		}
		if err := appendV3VsV2Comparisons(cfg, arms, arm, obs, &comparisons); err != nil {
			return nil, err
		}
		if err := appendCrossVersionComparisons(cfg, arms, arm, obs, &comparisons); err != nil {
			return nil, err
		}
		if err := appendNativeComparisons(cfg, arm, obs, &comparisons); err != nil {
			return nil, err
		}
	}
	return comparisons, nil
}

func appendV3VsV2Comparisons(
	cfg Config,
	arms []Arm,
	candidate Arm,
	obs indexedObs,
	dst *[]PairedComparison,
) error {
	if candidate.Revision != cfg.Revision || candidate.Format != format.FormatVersion3 {
		return nil
	}
	baseline, ok := matchingArm(arms, cfg.Revision, format.FormatVersion2, candidate.Profile, candidate.Codec, candidate.Dictionary)
	if !ok {
		return nil
	}
	return appendMetricFamily(cfg.Seed, FamilyV3VsV2, baseline.ID, candidate.ID, comparisonMetrics, obs, false, dst)
}

func appendCrossVersionComparisons(
	cfg Config,
	arms []Arm,
	candidate Arm,
	obs indexedObs,
	dst *[]PairedComparison,
) error {
	if candidate.Revision != cfg.Revision || cfg.BaseRevision == "" {
		return nil
	}
	baseline, ok := matchingArm(arms, cfg.BaseRevision, format.FormatVersion2, candidate.Profile, candidate.Codec, candidate.Dictionary)
	if !ok {
		return nil
	}
	return appendMetricFamily(cfg.Seed, FamilyV050VsV041, baseline.ID, candidate.ID, comparisonMetrics, obs, false, dst)
}

func appendNativeComparisons(
	cfg Config,
	candidate Arm,
	obs indexedObs,
	dst *[]PairedComparison,
) error {
	return appendMetricFamily(cfg.Seed, FamilyVsNative, ArmIDNative, candidate.ID, nativeComparisonMetrics, obs, true, dst)
}

func appendMetricFamily(
	seed uint64,
	family string,
	baselineID string,
	candidateID string,
	metrics []metricSpec,
	obs indexedObs,
	baselineNative bool,
	dst *[]PairedComparison,
) error {
	for _, spec := range metrics {
		pairs := buildMetricPairs(spec.name, baselineID, candidateID, obs, baselineNative)
		if len(pairs) == 0 {
			continue
		}
		comp, err := analysis.Paired(pairs, seed, analysis.BootstrapResamples)
		if err != nil {
			return fmt.Errorf("paired comparison %s (%s vs %s, %s): %w", family, baselineID, candidateID, spec.name, err)
		}
		comp.Baseline = baselineID
		comp.Candidate = candidateID
		comp.Metric = spec.name
		comp.Unit = spec.unit
		comp.Direction = spec.direction
		*dst = append(*dst, PairedComparison{Family: family, Result: comp})
	}
	return nil
}

type indexedObs struct {
	artifacts map[string]ArtifactMeta
	packs     map[string]map[int]PackObservation
	startups  map[string]map[string]map[int]StartupObservation
}

func indexObservations(artifacts map[string]ArtifactMeta, packs []PackObservation, startups []StartupObservation) indexedObs {
	idx := indexedObs{
		artifacts: artifacts,
		packs:     make(map[string]map[int]PackObservation),
		startups:  make(map[string]map[string]map[int]StartupObservation),
	}
	for _, p := range packs {
		if p.Error != "" || p.ExitCode != 0 {
			continue
		}
		byBlock := idx.packs[p.ArmID]
		if byBlock == nil {
			byBlock = make(map[int]PackObservation)
			idx.packs[p.ArmID] = byBlock
		}
		byBlock[p.Block] = p
	}
	for _, s := range startups {
		if s.Error != "" || s.ExitCode != 0 {
			continue
		}
		byMode := idx.startups[s.ArmID]
		if byMode == nil {
			byMode = make(map[string]map[int]StartupObservation)
			idx.startups[s.ArmID] = byMode
		}
		byBlock := byMode[s.Mode]
		if byBlock == nil {
			byBlock = make(map[int]StartupObservation)
			byMode[s.Mode] = byBlock
		}
		byBlock[s.Block] = s
	}
	return idx
}

func buildMetricPairs(metric, baselineID, candidateID string, obs indexedObs, baselineNative bool) []schema.Pair {
	switch metric {
	case "bundle_bytes":
		return buildSizePair(baselineID, candidateID, obs)
	case "pack_wall_ns", "pack_rss_bytes":
		return buildPackPairs(metric, baselineID, candidateID, obs)
	default:
		return buildStartupPairs(metric, baselineID, candidateID, obs, baselineNative)
	}
}

func buildSizePair(baselineID, candidateID string, obs indexedObs) []schema.Pair {
	baseMeta, okBase := obs.artifacts[baselineID]
	candMeta, okCand := obs.artifacts[candidateID]
	if !okBase || !okCand || baseMeta.Bytes <= 0 || candMeta.Bytes <= 0 {
		return nil
	}
	return []schema.Pair{{
		Block:          0,
		BaselineTrial:  baselineID + "/size",
		CandidateTrial: candidateID + "/size",
		Baseline:       float64(baseMeta.Bytes),
		Candidate:      float64(candMeta.Bytes),
	}}
}

func buildPackPairs(metric, baselineID, candidateID string, obs indexedObs) []schema.Pair {
	baseBlocks := obs.packs[baselineID]
	candBlocks := obs.packs[candidateID]
	if len(baseBlocks) == 0 || len(candBlocks) == 0 {
		return nil
	}
	blocks := sortedIntersection(baseBlocks, candBlocks)
	pairs := make([]schema.Pair, 0, len(blocks))
	for _, block := range blocks {
		bObs, cObs := baseBlocks[block], candBlocks[block]
		bVal, cVal := float64(bObs.WallNS), float64(cObs.WallNS)
		if metric == "pack_rss_bytes" {
			if bObs.PeakRSSByte <= 0 || cObs.PeakRSSByte <= 0 {
				continue
			}
			bVal, cVal = float64(bObs.PeakRSSByte), float64(cObs.PeakRSSByte)
		}
		pairs = append(pairs, schema.Pair{
			Block:          block,
			BaselineTrial:  fmt.Sprintf("%s/pack/%d", baselineID, block),
			CandidateTrial: fmt.Sprintf("%s/pack/%d", candidateID, block),
			Baseline:       bVal,
			Candidate:      cVal,
		})
	}
	return pairs
}

func buildStartupPairs(metric, baselineID, candidateID string, obs indexedObs, baselineNative bool) []schema.Pair {
	mode, wantRSS := parseStartupMetric(metric)
	if mode == "" {
		return nil
	}
	baseMode := mode
	if baselineNative {
		baseMode = ModeNative
	}
	baseBlocks := obs.startups[baselineID][baseMode]
	candBlocks := obs.startups[candidateID][mode]
	if len(baseBlocks) == 0 || len(candBlocks) == 0 {
		return nil
	}
	blocks := sortedIntersection(baseBlocks, candBlocks)
	pairs := make([]schema.Pair, 0, len(blocks))
	for _, block := range blocks {
		bObs, cObs := baseBlocks[block], candBlocks[block]
		bVal, cVal := float64(bObs.WallNS), float64(cObs.WallNS)
		if wantRSS {
			if bObs.PeakRSSByte <= 0 || cObs.PeakRSSByte <= 0 {
				continue
			}
			bVal, cVal = float64(bObs.PeakRSSByte), float64(cObs.PeakRSSByte)
		}
		pairs = append(pairs, schema.Pair{
			Block:          block,
			BaselineTrial:  fmt.Sprintf("%s/%s/%d", baselineID, baseMode, block),
			CandidateTrial: fmt.Sprintf("%s/%s/%d", candidateID, mode, block),
			Baseline:       bVal,
			Candidate:      cVal,
		})
	}
	return pairs
}

func parseStartupMetric(metric string) (string, bool) {
	switch metric {
	case ModeColdMemfd + "_ns":
		return ModeColdMemfd, false
	case ModeColdCache + "_ns":
		return ModeColdCache, false
	case ModeWarmAuto + "_ns":
		return ModeWarmAuto, false
	case ModeColdMemfd + "_rss_bytes":
		return ModeColdMemfd, true
	case ModeColdCache + "_rss_bytes":
		return ModeColdCache, true
	default:
		return "", false
	}
}

func sortedIntersection[V any](left, right map[int]V) []int {
	var blocks []int
	for block := range left {
		if _, ok := right[block]; ok {
			blocks = append(blocks, block)
		}
	}
	slices.Sort(blocks)
	return blocks
}

// SummarizeADR0014 evaluates whether Format v3 wins cleanly over Format v2 per ADR-0014 Section 2.2.
func SummarizeADR0014(comparisons []PairedComparison, envelopes []EnvelopeObservation) ADR0014Decision {
	decision := ADR0014Decision{Basis: "ADR-0014 Section 2.2 paired size, latency, peak RSS, and pack cost gate"}
	for _, env := range envelopes {
		if env.OOMKills == 0 {
			continue
		}
		switch {
		case strings.Contains(env.ArmID, "-f3-"):
			decision.V3OOMKills += int(env.OOMKills)
		case strings.Contains(env.ArmID, "-f2-"):
			decision.V2OOMKills += int(env.OOMKills)
		}
	}

	var completedLatencyPairs int
	regressions := 0
	var sizeDeltaPct float64
	hasSizeDelta := false

	for _, spec := range comparisonMetrics {
		delta := aggregateMetricDelta(spec, comparisons)
		if delta.Pairs == 0 {
			continue
		}
		decision.Deltas = append(decision.Deltas, delta)
		if spec.name == "bundle_bytes" {
			hasSizeDelta = true
			sizeDeltaPct = delta.MedianPercentDelta
		} else {
			if delta.SignificantWin+delta.SignificantRegress > 0 || hasCompleteV3Pair(spec.name, comparisons) {
				completedLatencyPairs++
			}
			if delta.SignificantRegress > 0 {
				regressions++
			}
		}
	}

	if completedLatencyPairs == 0 {
		decision.Recommendation = DecisionInconclusive
		decision.Rationale = []string{"Fewer than five paired blocks completed for v3-vs-v2 statistical significance tests."}
		return decision
	}

	sizeWin := hasSizeDelta && sizeDeltaPct <= adrSizeWinThreshold
	oomClean := decision.V3OOMKills <= decision.V2OOMKills
	if sizeWin && regressions == 0 && oomClean {
		decision.Recommendation = DecisionDefaultCandidate
		decision.Rationale = []string{
			fmt.Sprintf("Format v3 reduced bundle size cleanly (median %.2f%% across v3-vs-v2 pairs) with zero significant "+
				"startup/RSS/pack regressions.", sizeDeltaPct),
			fmt.Sprintf("Tight-envelope OOM kills did not regress (v3=%d, v2=%d).", decision.V3OOMKills, decision.V2OOMKills),
		}
		return decision
	}

	decision.Recommendation = DecisionOptIn
	if !sizeWin {
		decision.Rationale = append(decision.Rationale, fmt.Sprintf("Format v3 median size change %.2f%% did not clear the %.1f%% "+
			"promotion threshold.", sizeDeltaPct, adrSizeWinThreshold))
	}
	if regressions > 0 {
		decision.Rationale = append(decision.Rationale, fmt.Sprintf("%d metric family(s) showed significant >%.1f%% v3 regressions.",
			regressions, adrRegressionMaxPct))
	}
	if !oomClean {
		decision.Rationale = append(decision.Rationale, fmt.Sprintf("Format v3 incurred more envelope OOM kills (v3=%d > v2=%d).",
			decision.V3OOMKills, decision.V2OOMKills))
	}
	return decision
}

func hasCompleteV3Pair(metric string, comparisons []PairedComparison) bool {
	for _, c := range comparisons {
		if c.Family == FamilyV3VsV2 && c.Result.Metric == metric && c.Result.Status == "complete" {
			return true
		}
	}
	return false
}

func aggregateMetricDelta(spec metricSpec, comparisons []PairedComparison) ADR0014MetricDelta {
	delta := ADR0014MetricDelta{Metric: spec.name, Unit: spec.unit}
	var pcts []float64
	for _, c := range comparisons {
		if c.Family != FamilyV3VsV2 || c.Result.Metric != spec.name {
			continue
		}
		delta.Pairs++
		if c.Result.RelativePercent != nil {
			pcts = append(pcts, *c.Result.RelativePercent)
		}
		if c.Result.Significant && c.Result.RelativePercent != nil {
			if *c.Result.RelativePercent > adrRegressionMaxPct {
				delta.SignificantRegress++
			} else if *c.Result.RelativePercent < -adrRegressionMaxPct {
				delta.SignificantWin++
			}
		}
	}
	if len(pcts) > 0 {
		delta.MedianPercentDelta = analysis.Quantile(pcts, quantileP50)
	}
	return delta
}

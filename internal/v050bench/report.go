package v050bench

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/nodewright/microfat/benchmarks/schema"
)

// WriteArtifacts persists deterministic JSON, TSV tables, markdown summary, and SHA256SUMS.
func WriteArtifacts(outputDir string, rep Report) error {
	if err := os.MkdirAll(outputDir, dirPerm); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	jsonBytes, err := schema.CanonicalV2(rep)
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}

	files := map[string][]byte{
		"results.json":    append(jsonBytes, '\n'),
		"sizes.tsv":       []byte(formatSizesTSV(rep)),
		"startup.tsv":     []byte(formatStartupTSV(rep)),
		"pack.tsv":        []byte(formatPackTSV(rep)),
		"envelopes.tsv":   []byte(formatEnvelopesTSV(rep)),
		"comparisons.tsv": []byte(formatComparisonsTSV(rep)),
		"summary.md":      []byte(FormatSummaryMarkdown(rep)),
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)

	var sums strings.Builder
	for _, name := range names {
		data := files[name]
		path := filepath.Join(outputDir, name)
		if err := os.WriteFile(path, data, filePerm); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
		digest := sha256.Sum256(data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(digest[:]), name)
	}
	return os.WriteFile(filepath.Join(outputDir, "SHA256SUMS"), []byte(sums.String()), filePerm)
}

func formatSizesTSV(rep Report) string {
	var b strings.Builder
	b.WriteString("arm\trevision\tformat\tprofile\tcodec\tdict\tbytes\tstub_bytes\tdict_bytes\tnative_bytes\tsize_ratio\n")
	for _, s := range rep.Arms {
		fmt.Fprintf(&b, "%s\t%s\t%d\t%s\t%s\t%t\t%d\t%d\t%d\t%d\t%.4f\n",
			s.Arm.ID, s.Arm.Revision, s.Arm.Format, s.Arm.Profile, s.Arm.Codec, s.Arm.Dictionary,
			s.Artifact.Bytes, s.Artifact.StubBytes, s.Artifact.DictionarySize, rep.NativeBytes, s.SizeRatio)
	}
	return b.String()
}

func formatStartupTSV(rep Report) string {
	var b strings.Builder
	b.WriteString("arm\trevision\tformat\tprofile\tcodec\tdict\tmode\tcount\t" +
		"min_ms\tp50_ms\tp95_ms\tp99_ms\tmax_ms\tp50_rss_mib\tmax_rss_mib\n")
	for _, s := range rep.Arms {
		for _, mode := range startupModesForArm(s.Arm) {
			st := s.Startup[mode]
			if st.Count == 0 {
				continue
			}
			rss := s.PeakRSS[mode]
			fmt.Fprintf(&b, "%s\t%s\t%d\t%s\t%s\t%t\t%s\t%d\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\n",
				s.Arm.ID, s.Arm.Revision, s.Arm.Format, s.Arm.Profile, s.Arm.Codec, s.Arm.Dictionary,
				mode, st.Count,
				st.Min/nanoPerMS, st.P50/nanoPerMS, st.P95/nanoPerMS, st.P99/nanoPerMS, st.Max/nanoPerMS,
				rss.P50/bytesPerMiB, rss.Max/bytesPerMiB)
		}
	}
	return b.String()
}

func formatPackTSV(rep Report) string {
	var b strings.Builder
	b.WriteString("arm\trevision\tformat\tprofile\tcodec\tdict\tcount\tmin_ms\tp50_ms\tp95_ms\tmax_ms\tp50_rss_mib\tmax_rss_mib\n")
	for _, s := range rep.Arms {
		if s.PackTime == nil {
			continue
		}
		var rssP50, rssMax float64
		if s.PackRSS != nil {
			rssP50 = s.PackRSS.P50 / bytesPerMiB
			rssMax = s.PackRSS.Max / bytesPerMiB
		}
		fmt.Fprintf(&b, "%s\t%s\t%d\t%s\t%s\t%t\t%d\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\n",
			s.Arm.ID, s.Arm.Revision, s.Arm.Format, s.Arm.Profile, s.Arm.Codec, s.Arm.Dictionary,
			s.PackTime.Count, s.PackTime.Min/nanoPerMS, s.PackTime.P50/nanoPerMS,
			s.PackTime.P95/nanoPerMS, s.PackTime.Max/nanoPerMS, rssP50, rssMax)
	}
	return b.String()
}

func formatEnvelopesTSV(rep Report) string {
	var b strings.Builder
	b.WriteString("arm\tbudget_mib\tmode\tenforced\twall_ms\tpeak_rss_mib\texit_code\toom_events\toom_kills\tsource\terror\n")
	for _, e := range rep.Envelopes {
		fmt.Fprintf(&b, "%s\t%d\t%s\t%t\t%.3f\t%.3f\t%d\t%d\t%d\t%s\t%s\n",
			e.ArmID, e.BudgetMiB, e.Mode, e.Enforced,
			float64(e.WallNS)/nanoPerMS, float64(e.PeakRSSByte)/bytesPerMiB,
			e.ExitCode, e.OOMEvents, e.OOMKills, e.PeakSource, strings.ReplaceAll(e.Error, "\t", " "))
	}
	return b.String()
}

func formatComparisonsTSV(rep Report) string {
	var b strings.Builder
	b.WriteString("family\tbaseline\tcandidate\tmetric\tunit\tpairs\tmedian_diff\trelative_percent\tci_low\tci_high\tsignificant\tstatus\n")
	for _, c := range rep.Comparisons {
		rel := "NA"
		if c.Result.RelativePercent != nil {
			rel = strconv.FormatFloat(*c.Result.RelativePercent, 'f', 3, 64)
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%d\t%.3f\t%s\t%.3f\t%.3f\t%t\t%s\n",
			c.Family, c.Result.Baseline, c.Result.Candidate, c.Result.Metric, c.Result.Unit,
			len(c.Result.Pairs), c.Result.MedianDifference, rel, c.Result.Low, c.Result.High,
			c.Result.Significant, c.Result.Status)
	}
	return b.String()
}

// FormatSummaryMarkdown renders a human-readable Markdown report for GitHub Actions summaries and ADR-0014 archival.
func FormatSummaryMarkdown(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# v0.5.0 Paired Qualification Benchmark Report (%s)\n\n", rep.Environment.GOARCH)
	fmt.Fprintf(&b, "- **Schema**: `%s`\n", rep.SchemaVersion)
	fmt.Fprintf(&b, "- **Head Commit**: `%s`\n", rep.HeadCommit)
	if rep.BaseCommit != "" {
		fmt.Fprintf(&b, "- **Base Commit**: `%s`\n", rep.BaseCommit)
	}
	fmt.Fprintf(&b, "- **Host Level / Selected Tier**: `%s` -> `%s` (variants: `%s`)\n",
		rep.Environment.HostLevel, rep.Environment.SelectedLevel, strings.Join(rep.Environment.VariantLevels, ","))
	fmt.Fprintf(&b, "- **Kernel / Go / Cgroup Active**: `%s` / `%s` / `%t`\n\n",
		rep.Environment.Kernel, rep.Environment.GoVersion, rep.Environment.CgroupActive)

	writeADR0014Section(&b, rep.ADR0014)
	writeSizeStartupSection(&b, rep.Arms, rep.NativeBytes)
	writeEnvelopeSection(&b, rep.Envelopes)
	return b.String()
}

func writeADR0014Section(b *strings.Builder, decision ADR0014Decision) {
	fmt.Fprintf(b, "## ADR-0014 Recommendation: `%s`\n\n", decision.Recommendation)
	fmt.Fprintf(b, "- **Basis**: %s\n", decision.Basis)
	fmt.Fprintf(b, "- **Envelope OOM Kills**: Format v3=`%d`, Format v2=`%d`\n", decision.V3OOMKills, decision.V2OOMKills)
	for _, r := range decision.Rationale {
		fmt.Fprintf(b, "- %s\n", r)
	}
	if len(decision.Deltas) > 0 {
		b.WriteString("\n| Metric | Pairs | Significant Wins | Significant Regressions | Median Delta (%) |\n")
		b.WriteString("| --- | ---: | ---: | ---: | ---: |\n")
		for _, d := range decision.Deltas {
			fmt.Fprintf(b, "| `%s` | %d | %d | %d | %.2f%% |\n",
				d.Metric, d.Pairs, d.SignificantWin, d.SignificantRegress, d.MedianPercentDelta)
		}
	}
	b.WriteByte('\n')
}

func writeSizeStartupSection(b *strings.Builder, arms []ArmSummary, nativeBytes int64) {
	b.WriteString("## Binary Size & Startup Latency Summary\n\n")
	fmt.Fprintf(b, "Selected native baseline size: **%.2f MiB** (`%d` bytes)\n\n", float64(nativeBytes)/bytesPerMiB, nativeBytes)
	b.WriteString("| Arm | MiB | Ratio | Cold Memfd p50/p99 (ms) | Cold Cache p50/p99 (ms) | Warm Auto p50/p99 (ms) | Pack p50 (ms) |\n")
	b.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, s := range arms {
		packCell := "-"
		if s.PackTime != nil {
			packCell = fmt.Sprintf("%.1f", s.PackTime.P50/nanoPerMS)
		}
		coldMemfd := formatMSPair(s.Startup[ModeColdMemfd])
		coldCache := formatMSPair(s.Startup[ModeColdCache])
		warmAuto := formatMSPair(s.Startup[ModeWarmAuto])
		if s.Arm.NativeOnly {
			nativeCell := formatMSPair(s.Startup[ModeNative])
			coldMemfd, coldCache, warmAuto = nativeCell, nativeCell, nativeCell
		}
		fmt.Fprintf(b, "| `%s` | %.2f | %.2fx | %s | %s | %s | %s |\n",
			s.Arm.ID,
			float64(s.Artifact.Bytes)/bytesPerMiB,
			s.SizeRatio,
			coldMemfd,
			coldCache,
			warmAuto,
			packCell,
		)
	}
	b.WriteByte('\n')
}

func formatMSPair(q QuantileSummary) string {
	if q.Count == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f / %.2f", q.P50/nanoPerMS, q.P99/nanoPerMS)
}

func writeEnvelopeSection(b *strings.Builder, envelopes []EnvelopeObservation) {
	if len(envelopes) == 0 {
		return
	}
	b.WriteString("## Memory Envelope Observations (128 / 256 / 512 MiB)\n\n")
	b.WriteString("| Arm | Budget (MiB) | Mode | Enforced | Peak RSS (MiB) | Exit | OOM Events | OOM Kills |\n")
	b.WriteString("| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |\n")
	for _, e := range envelopes {
		fmt.Fprintf(b, "| `%s` | %d | `%s` | %t | %.2f | %d | %d | %d |\n",
			e.ArmID, e.BudgetMiB, e.Mode, e.Enforced, float64(e.PeakRSSByte)/bytesPerMiB,
			e.ExitCode, e.OOMEvents, e.OOMKills)
	}
	b.WriteByte('\n')
}

// Command v050-bench runs paired v0.5.0 Format v2/v3 and v0.4.1 benchmarks and emits ADR-0014 reports.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/nodewright/microfat/benchmarks/system"
	"github.com/nodewright/microfat/internal/v050bench"
)

const childArgCount = 3

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr, v050bench.Run))
}

func execute(
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	collect func(context.Context, v050bench.Config) (*v050bench.Report, error),
) int {
	if err := runMain(args, stdout, stderr, collect); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runMain(
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	collect func(context.Context, v050bench.Config) (*v050bench.Report, error),
) error {
	if len(args) >= 2 && args[0] == "benchmark" && args[1] == "child" {
		if len(args) != childArgCount {
			return errors.New("benchmark child expects one JSON payload argument")
		}
		childCfg, err := system.ParseChild([]byte(args[2]))
		if err != nil {
			return err
		}
		return system.ExecChild(childCfg)
	}

	def := v050bench.DefaultConfig()
	fs := flag.NewFlagSet("v050-bench", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		repo       string
		baseRepo   string
		output     string
		cgroupRoot string
		workload   string
		revision   string
		baseRev    string
		formatsRaw string
		profRaw    string
		codecsRaw  string
		budgetsRaw string
		startBlks  int
		packBlks   int
		seed       uint64
	)

	fs.StringVar(&repo, "repo", ".", "Repository root for v0.5.0 build")
	fs.StringVar(&baseRepo, "base-repo", "", "Optional repository checkout for v0.4.1 comparison")
	fs.StringVar(&output, "output", ".work/v050-paired", "Output directory for results and SHA256SUMS")
	fs.StringVar(&cgroupRoot, "cgroup-root", os.Getenv("MICROFAT_BENCH_CGROUP_ROOT"), "Delegated cgroup v2 root")
	fs.StringVar(&workload, "workload", def.WorkloadPkg, "Go package path built as benchmark variants")
	fs.StringVar(&revision, "revision", def.Revision, "Candidate revision label")
	fs.StringVar(&baseRev, "base-revision", v050bench.RevisionBaseline, "Baseline revision label")
	fs.IntVar(&startBlks, "startup-blocks", def.StartupBlocks, "Paired startup block count")
	fs.IntVar(&packBlks, "pack-blocks", def.PackBlocks, "Paired pack block count")
	fs.Uint64Var(&seed, "seed", def.Seed, "PRNG seed for schedule permutation and bootstrap")
	fs.StringVar(&formatsRaw, "formats", "2,3", "Comma-separated format versions")
	fs.StringVar(&profRaw, "profiles", "full,minimal", "Comma-separated stub profiles")
	fs.StringVar(&codecsRaw, "codecs", "none,lz4,zstd", "Comma-separated compression codecs")
	fs.StringVar(&budgetsRaw, "budgets", "128,256,512,0", "Comma-separated cgroup memory budgets in MiB")

	if err := fs.Parse(args); err != nil {
		return err
	}

	formats, err := parseIntCSV(formatsRaw)
	if err != nil {
		return fmt.Errorf("invalid -formats: %w", err)
	}
	budgets, err := parseIntCSV(budgetsRaw)
	if err != nil {
		return fmt.Errorf("invalid -budgets: %w", err)
	}

	cfg := v050bench.Config{
		RepoRoot:         repo,
		BaseRepo:         baseRepo,
		OutputDir:        output,
		CgroupRoot:       cgroupRoot,
		WorkloadPkg:      workload,
		Revision:         revision,
		StartupBlocks:    startBlks,
		PackBlocks:       packBlks,
		Seed:             seed,
		Formats:          formats,
		Profiles:         parseStringCSV(profRaw),
		Codecs:           parseStringCSV(codecsRaw),
		MemoryBudgetsMiB: budgets,
		LogWriter:        stderr,
	}
	if baseRepo != "" {
		cfg.BaseRevision = baseRev
	}

	rep, err := collect(context.Background(), cfg)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "ADR-0014 recommendation: %s (arms=%d comparisons=%d output=%s)\n",
		rep.ADR0014.Recommendation, len(rep.Arms), len(rep.Comparisons), cfg.OutputDir)
	return err
}

func parseIntCSV(raw string) ([]int, error) {
	parts := parseStringCSV(raw)
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseStringCSV(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

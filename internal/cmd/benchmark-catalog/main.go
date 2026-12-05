// Command benchmark-catalog generates and offline-verifies the multi-run benchmark
// catalog under site/static/data/benchmarks/.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/nodewright/microfat/internal/benchcatalog"
)

const usageText = "usage: benchmark-catalog <verify|refresh> [--root DIR] [--archive-dir DIR] [--rendered-dir DIR]"

type refreshFunc func(context.Context, benchcatalog.Options) (*benchcatalog.Catalog, error)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWith(ctx, args, stdout, stderr, benchcatalog.GenerateAndWrite)
}

func runWith(ctx context.Context, args []string, stdout, stderr io.Writer, refresh refreshFunc) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usageText)
		return 1
	}
	subcmd := args[0]
	fs := flag.NewFlagSet("benchmark-catalog "+subcmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	rootDir := fs.String("root", ".", "Repository root directory")
	archiveDir := fs.String("archive-dir", "", "Optional local verified archive directory for refresh")
	renderedDir := fs.String("rendered-dir", "", "Optional rendered site data/benchmarks directory for verify")

	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, usageText)
		return 1
	}

	opts := benchcatalog.Options{
		RepoRoot:              *rootDir,
		ArchiveDir:            *archiveDir,
		RenderedBenchmarksDir: *renderedDir,
	}

	switch subcmd {
	case "verify":
		if err := benchcatalog.Verify(opts); err != nil {
			_, _ = fmt.Fprintf(stderr, "benchmark-catalog verify failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "benchmark-catalog: OK")
		return 0
	case "refresh":
		cat, err := refresh(ctx, opts)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "benchmark-catalog refresh failed: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "benchmark-catalog: refreshed %d runs\n", len(cat.Runs))
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n%s\n", subcmd, usageText)
		return 1
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}

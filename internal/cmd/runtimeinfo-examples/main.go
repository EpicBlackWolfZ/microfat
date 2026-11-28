// Command runtimeinfo-examples verifies the isolated runtimeinfo observability example modules.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/EpicBlackWolfZ/microfat/internal/runtimeinfocheck"
)

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("runtimeinfo-examples", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoRoot := fs.String("repo", ".", "Repository root directory")
	goBin := fs.String("go", "go", "Go toolchain binary")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: runtimeinfo-examples [--repo DIR] [--go GO_BIN]")
		return 1
	}

	if err := runtimeinfocheck.Run(context.Background(), *repoRoot, *goBin, runtimeinfocheck.DefaultModules); err != nil {
		_, _ = fmt.Fprintf(stderr, "runtimeinfo-examples error: %v\n", err)
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

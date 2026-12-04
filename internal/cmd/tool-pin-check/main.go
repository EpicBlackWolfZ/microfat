// Command tool-pin-check validates .config/tool-versions.env, installer pins,
// and Renovate invariants, and optionally verifies or refreshes upstream digests.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nodewright/microfat/internal/toolpins"
)

const defaultCommandTimeout = 5 * time.Minute

func run(args []string, stdout, stderr io.Writer) int {
	return runWithOptions(args, stdout, stderr, toolpins.ClientOptions{})
}

func runWithOptions(args []string, stdout, stderr io.Writer, opts toolpins.ClientOptions) int {
	fs := flag.NewFlagSet("tool-pin-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rootDir := fs.String("root", ".", "Repository root directory")
	verifyUpstream := fs.Bool("verify-upstream", false, "Verify pinned release digests against upstream GitHub releases")
	refreshTool := fs.String("refresh", "", "Fetch upstream release assets and print copy-ready pin lines for TOOL")
	refreshVer := fs.String("version", "", "Optional release tag/version override when using --refresh")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: tool-pin-check [--root DIR] [--verify-upstream | --refresh TOOL [--version TAG]]")
		return 1
	}
	if *verifyUpstream && strings.TrimSpace(*refreshTool) != "" {
		_, _ = fmt.Fprintln(stderr, "tool-pin-check error: --verify-upstream and --refresh cannot be combined")
		return 1
	}

	if strings.TrimSpace(*refreshTool) != "" {
		ctx, cancel := commandContext()
		out, err := toolpins.RefreshTool(ctx, *rootDir, *refreshTool, *refreshVer, opts)
		cancel()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "tool-pin-check refresh error: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprint(stdout, out)
		return 0
	}

	if err := toolpins.CheckStatic(*rootDir); err != nil {
		_, _ = fmt.Fprintf(stderr, "tool-pin-check failed:\n%v\n", err)
		return 1
	}

	if !*verifyUpstream {
		_, _ = fmt.Fprintln(stdout, "tool-pin-check: OK (static pins, installers, and Renovate contracts verified)")
		return 0
	}

	ctx, cancel := commandContext()
	results, err := toolpins.VerifyUpstream(ctx, *rootDir, opts)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tool-pin-check upstream verification failed:\n%v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "tool-pin-check: OK (%d upstream release pins verified)\n", len(results))
	return 0
}

func commandContext() (context.Context, context.CancelFunc) {
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(sigCtx, defaultCommandTimeout)
	return ctx, func() {
		cancel()
		stop()
	}
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

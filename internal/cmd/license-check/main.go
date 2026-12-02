// Command license-check validates Go module and Rust cargo-deny license policies.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/EpicBlackWolfZ/microfat/internal/licensecheck"
)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rootDir := fs.String("root", ".", "Repository root directory")
	goBin := fs.String("go", "go", "Go binary path")
	jsonOutput := fs.Bool("json", false, "Emit JSON license verification report")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: license-check [--root DIR] [--go PATH] [--json]")
		return 1
	}

	report, err := licensecheck.CheckRepository(ctx, *rootDir, *goBin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "license-check error: %v\n", err)
		return 1
	}

	if *jsonOutput {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if encErr := enc.Encode(report); encErr != nil {
			_, _ = fmt.Fprintf(stderr, "license-check encode error: %v\n", encErr)
			return 1
		}
	} else {
		_, _ = fmt.Fprintf(stdout, "license-check OK: verified %d Go modules and Rust allowlist [%s]\n",
			len(report.Modules), strings.Join(report.RustAllowed, ", "))
	}

	if len(report.Findings) > 0 {
		for _, f := range report.Findings {
			_, _ = fmt.Fprintf(stderr, "[%s] %s: %s\n", f.Scope, f.Subject, f.Message)
		}
		return 1
	}
	return 0
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}

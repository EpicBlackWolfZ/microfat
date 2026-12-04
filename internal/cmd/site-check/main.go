// Command site-check validates rendered Hugo HTML output, internal links, fragments, and required portal assets.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/nodewright/microfat/internal/sitecheck"
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("site-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	siteDir := fs.String("dir", sitecheck.DefaultSiteDir, "Rendered Hugo site output directory")
	basePath := fs.String("base-path", sitecheck.DefaultBasePath, "Base URL path prefix to strip before resolving links")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: site-check [--dir DIR] [--base-path PATH]")
		return 1
	}

	report, err := sitecheck.Check(sitecheck.Options{
		Dir:      *siteDir,
		BasePath: *basePath,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "site-check error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprint(stdout, report.Format())
	if !report.OK() {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

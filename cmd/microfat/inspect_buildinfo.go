package main

import (
	"fmt"
	"io"

	"github.com/EpicBlackWolfZ/microfat/internal/pack"
)

func printInspectBuildInfo(out io.Writer, bi *pack.BinaryBuildInfo) {
	if bi == nil {
		return
	}
	_, _ = fmt.Fprintf(out, "\nProvenance & Embedded Go BuildInfo:\n")
	_, _ = fmt.Fprintf(out, "  Binary SHA-256:  %s\n", bi.BinarySHA256)
	_, _ = fmt.Fprintf(out, "  Stub SHA-256:    %s\n", bi.Stub.SHA256)
	_, _ = fmt.Fprintf(out, "  Stub Engine:     %s\n", bi.Stub.Engine)
	if bi.Stub.Toolchain != "" {
		_, _ = fmt.Fprintf(out, "  Stub Toolchain:  %s\n", bi.Stub.Toolchain)
	}
	if bi.Stub.TargetTriple != "" {
		_, _ = fmt.Fprintf(out, "  Stub Target:     %s (baseline: %s)\n", bi.Stub.TargetTriple, bi.Stub.BaselineTier)
	}
	stubVersion := bi.Stub.CrateVersion
	if stubVersion == "" {
		stubVersion = bi.Stub.MainVersion
	}
	if stubVersion != "" {
		_, _ = fmt.Fprintf(out, "  Stub Version:    %s\n", stubVersion)
	}
	if bi.Stub.Commit != "" {
		_, _ = fmt.Fprintf(out, "  Stub Commit:     %s\n", bi.Stub.Commit)
	}
	if bi.Stub.MainModule != "" {
		_, _ = fmt.Fprintf(out, "  Stub Main:       %s (path: %s)\n", bi.Stub.MainModule, bi.Stub.MainPath)
	}
	if len(bi.Stub.RustDeps) > 0 {
		_, _ = fmt.Fprintf(out, "  Stub Cargo Crates (%d):\n", len(bi.Stub.RustDeps))
		for _, dep := range bi.Stub.RustDeps {
			_, _ = fmt.Fprintf(out, "    - %s@%s\n", dep.Name, dep.Version)
		}
	}
	if len(bi.Stub.GoDeps) > 0 {
		_, _ = fmt.Fprintf(out, "  Stub Go Modules (%d):\n", len(bi.Stub.GoDeps))
		for _, dep := range bi.Stub.GoDeps {
			printGoModuleDep(out, "    ", dep)
		}
	}

	_, _ = fmt.Fprintf(out, "\n  Embedded Variant BuildInfo (%d):\n", len(bi.Variants))
	for _, v := range bi.Variants {
		if !v.HasBuildInfo {
			_, _ = fmt.Fprintf(out, "    • %-6s Go buildinfo: unavailable (%s)\n", v.Level, v.BuildInfoError)
			continue
		}
		_, _ = fmt.Fprintf(out, "    • %-6s %s | %s@%s (path: %s)", v.Level, v.GoVersion, v.MainModule, v.MainVersion, v.MainPath)
		if v.GOOS != "" || v.GOARCH != "" {
			_, _ = fmt.Fprintf(out, " | %s/%s", v.GOOS, v.GOARCH)
			if v.GOAMD64 != "" {
				_, _ = fmt.Fprintf(out, " (GOAMD64=%s)", v.GOAMD64)
			}
			if v.GOARM64 != "" {
				_, _ = fmt.Fprintf(out, " (GOARM64=%s)", v.GOARM64)
			}
		}
		_, _ = fmt.Fprintln(out)
		for _, dep := range v.Deps {
			printGoModuleDep(out, "        ", dep)
		}
	}

	_, _ = fmt.Fprintf(out, "\n  Dependency Drift:\n")
	if !bi.HasDrift {
		_, _ = fmt.Fprintln(out, "    none")
		return
	}
	for _, d := range bi.DependencyDrift {
		_, _ = fmt.Fprintf(out, "    ! %s\n", d.Path)
		for _, v := range bi.Variants {
			if coord, ok := d.Variants[v.Level]; ok {
				_, _ = fmt.Fprintf(out, "        %s: %s\n", v.Level, coord)
			}
		}
	}
}

func printGoModuleDep(out io.Writer, indent string, dep pack.ModuleDep) {
	if dep.ReplacePath != "" {
		_, _ = fmt.Fprintf(out, "%s- %s@%s => %s@%s\n", indent, dep.Path, dep.Version, dep.ReplacePath, dep.ReplaceVer)
		return
	}
	_, _ = fmt.Fprintf(out, "%s- %s@%s\n", indent, dep.Path, dep.Version)
}

// Package runtimeinfocheck validates isolated runtimeinfo example modules without
// failing when root go.mod updates leak transitive test-only checksums via replace.
package runtimeinfocheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	goModFileName    = "go.mod"
	goSumFileName    = "go.sum"
	goSumFieldCount  = 3
	goModRequireMin  = 2
	examplePromName  = "prometheus"
	exampleOtelName  = "opentelemetry"
	diffModHeaderCur = "current/go.mod"
	diffModHeaderNew = "tidy/go.mod"
	diffSumHeaderCur = "--- current/go.sum"
	diffSumHeaderNew = "+++ tidy/go.sum"
)

// DefaultModules lists the isolated runtimeinfo example module paths relative to repo root.
var DefaultModules = []string{
	"examples/runtimeinfo/prometheus",
	"examples/runtimeinfo/opentelemetry",
}

// Run verifies go.mod/go.sum tidiness, module checksums, unit tests, and smoke runs
// for every runtimeinfo example module under repoRoot.
func Run(ctx context.Context, repoRoot, goBin string, modules []string) error {
	if strings.TrimSpace(repoRoot) == "" {
		return errors.New("repository root must not be empty")
	}
	if strings.TrimSpace(goBin) == "" {
		goBin = "go"
	}
	if len(modules) == 0 {
		modules = DefaultModules
	}

	absRoot, err := filepath.Abs(filepath.Clean(repoRoot))
	if err != nil {
		return fmt.Errorf("resolving repository root: %w", err)
	}
	rootReqs, rootSums, err := loadRootManifests(absRoot)
	if err != nil {
		return err
	}

	for _, modRel := range modules {
		if err := verifyModule(ctx, absRoot, goBin, modRel, rootReqs, rootSums); err != nil {
			return fmt.Errorf("%s: %w", modRel, err)
		}
	}
	return nil
}

func loadRootManifests(absRoot string) (map[string]string, map[string]struct{}, error) {
	// #nosec G304 -- reading fixed go.mod filename under resolved repository root.
	goModData, err := os.ReadFile(filepath.Join(absRoot, goModFileName))
	if err != nil {
		return nil, nil, fmt.Errorf("reading root %s: %w", goModFileName, err)
	}
	// #nosec G304 -- reading fixed go.sum filename under resolved repository root.
	goSumData, err := os.ReadFile(filepath.Join(absRoot, goSumFileName))
	if err != nil {
		return nil, nil, fmt.Errorf("reading root %s: %w", goSumFileName, err)
	}
	return parseGoModRequires(string(goModData)), parseGoSumLines(string(goSumData)), nil
}

func verifyModule(
	ctx context.Context,
	absRoot, goBin, modRel string,
	rootReqs map[string]string,
	rootSums map[string]struct{},
) error {
	modDir := filepath.Join(absRoot, filepath.Clean(modRel))
	if err := checkModuleTidy(ctx, modDir, goBin, rootReqs, rootSums); err != nil {
		return err
	}
	if _, err := runGo(ctx, modDir, goBin, "mod", "verify"); err != nil {
		return fmt.Errorf("go mod verify failed: %w", err)
	}
	if _, err := runGo(ctx, modDir, goBin, "test", "-race", "./..."); err != nil {
		return fmt.Errorf("go test -race failed: %w", err)
	}
	return runModuleSmoke(ctx, modDir, goBin, filepath.Base(modDir))
}

func checkModuleTidy(
	ctx context.Context,
	modDir, goBin string,
	rootReqs map[string]string,
	rootSums map[string]struct{},
) error {
	stdout, err := runGo(ctx, modDir, goBin, "mod", "tidy", "-diff")
	if err == nil {
		return nil
	}
	// #nosec G304 -- reading fixed go.mod filename inside checked example module directory.
	goModData, readErr := os.ReadFile(filepath.Join(modDir, goModFileName))
	if readErr != nil {
		return fmt.Errorf("go mod tidy -diff failed (%w) and reading %s: %w", err, goModFileName, readErr)
	}
	modReqs := parseGoModRequires(string(goModData))
	importedMods, listErr := collectImportedModules(ctx, modDir, goBin)
	if listErr != nil {
		return fmt.Errorf("go mod tidy -diff failed (%w) and listing module dependencies: %w", err, listErr)
	}
	if valErr := validateTidyDiff(stdout, modReqs, importedMods, rootReqs, rootSums); valErr != nil {
		return fmt.Errorf("go mod tidy -diff detected real module drift (%w): %s", valErr, err)
	}
	return nil
}

func collectImportedModules(ctx context.Context, modDir, goBin string) (map[string]struct{}, error) {
	mods := make(map[string]struct{})
	for _, args := range [][]string{
		{"list", "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}", "./..."},
		{"list", "-test", "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}", "./..."},
	} {
		out, err := runGo(ctx, modDir, goBin, args...)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(out, "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				mods[trimmed] = struct{}{}
			}
		}
	}
	return mods, nil
}

func runModuleSmoke(ctx context.Context, modDir, goBin, name string) error {
	switch name {
	case examplePromName:
		if _, err := runGo(ctx, modDir, goBin, "run", ".", "-once"); err != nil {
			return fmt.Errorf("smoke run failed: %w", err)
		}
	case exampleOtelName:
		if _, err := runGo(ctx, modDir, goBin, "run", "."); err != nil {
			return fmt.Errorf("smoke run failed: %w", err)
		}
	}
	return nil
}

func runGo(ctx context.Context, dir, goBin string, args ...string) (string, error) {
	// #nosec G204 -- goBin is supplied by Taskfile / test harness and invokes standard go subcommands.
	cmd := exec.CommandContext(ctx, goBin, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.String(), fmt.Errorf("%w: %s", err, msg)
		}
		return stdout.String(), err
	}
	return stdout.String(), nil
}

func parseGoModRequires(content string) map[string]string {
	reqs := make(map[string]string)
	inBlock := false
	for _, rawLine := range strings.Split(content, "\n") {
		line, _, _ := strings.Cut(rawLine, "//")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inBlock {
			if line == ")" {
				inBlock = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= goModRequireMin {
				reqs[fields[0]] = fields[1]
			}
			continue
		}
		if strings.HasPrefix(line, "require (") || line == "require(" {
			inBlock = true
			continue
		}
		if after, ok := strings.CutPrefix(line, "require "); ok {
			fields := strings.Fields(strings.TrimSpace(after))
			if len(fields) >= goModRequireMin {
				reqs[fields[0]] = fields[1]
			}
		}
	}
	return reqs
}

func parseGoSumLines(content string) map[string]struct{} {
	entries := make(map[string]struct{})
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == goSumFieldCount {
			entries[strings.Join(fields, " ")] = struct{}{}
		}
	}
	return entries
}

// validateTidyDiff permits go mod tidy -diff discrepancies ONLY when every diff line
// sits inside go.sum for a transitive test-closure module that:
//  1. is neither listed in the example go.mod nor imported by its packages/tests,
//  2. is declared in the root go.mod with replacement entries verified in root go.sum, and
//  3. replaces every removed entry for that module with an authenticated root entry.
func validateTidyDiff(
	diffOutput string,
	modReqs map[string]string,
	importedMods map[string]struct{},
	rootReqs map[string]string,
	rootSums map[string]struct{},
) error {
	if strings.Contains(diffOutput, diffModHeaderCur) || strings.Contains(diffOutput, diffModHeaderNew) {
		return errors.New("go.mod requires tidying")
	}

	inGoSum := false
	sawGoSumHeader := false
	addedMods := make(map[string]struct{})
	removedMods := make(map[string]struct{})

	for _, line := range strings.Split(diffOutput, "\n") {
		switch {
		case strings.HasPrefix(line, "diff "):
			inGoSum = line == "diff current/go.sum tidy/go.sum"
			if !inGoSum {
				return fmt.Errorf("unexpected diff target %q", line)
			}
		case line == diffSumHeaderCur || line == diffSumHeaderNew:
			inGoSum = true
			sawGoSumHeader = true
		case !inGoSum || line == "" || strings.HasPrefix(line, "@@ ") || strings.HasPrefix(line, " "):
			continue
		case line[0] == '+' || line[0] == '-':
			modPath, err := validateGoSumDiffLine(line[0], line[1:], modReqs, importedMods, rootReqs, rootSums)
			if err != nil {
				return err
			}
			if line[0] == '+' {
				addedMods[modPath] = struct{}{}
			} else {
				removedMods[modPath] = struct{}{}
			}
		default:
			return fmt.Errorf("unrecognized diff line %q", line)
		}
	}

	if !sawGoSumHeader || (len(addedMods) == 0 && len(removedMods) == 0) {
		return errors.New("diff did not produce a valid go.sum hunk")
	}
	for modPath := range removedMods {
		if _, paired := addedMods[modPath]; !paired {
			return fmt.Errorf("go.sum entry removed for %s without replacement", modPath)
		}
	}
	return nil
}

func validateGoSumDiffLine(
	op byte,
	payload string,
	modReqs map[string]string,
	importedMods map[string]struct{},
	rootReqs map[string]string,
	rootSums map[string]struct{},
) (string, error) {
	fields := strings.Fields(payload)
	if len(fields) != goSumFieldCount {
		return "", fmt.Errorf("malformed go.sum diff line %q", payload)
	}
	modPath, verField, hash := fields[0], fields[1], fields[2]
	if _, inExampleMod := modReqs[modPath]; inExampleMod {
		return "", fmt.Errorf("changed go.sum for example module requirement %s", modPath)
	}
	if _, imported := importedMods[modPath]; imported {
		return "", fmt.Errorf("changed go.sum for imported module %s", modPath)
	}
	rootVer, inRootMod := rootReqs[modPath]
	if !inRootMod {
		return "", fmt.Errorf("changed go.sum for module %s not declared in root go.mod", modPath)
	}
	if op == '+' {
		bareVer := strings.TrimSuffix(verField, "/go.mod")
		if bareVer != rootVer {
			return "", fmt.Errorf("added go.sum version %s for %s != root version %s", bareVer, modPath, rootVer)
		}
		canonical := modPath + " " + verField + " " + hash
		if _, ok := rootSums[canonical]; !ok {
			return "", fmt.Errorf("added go.sum checksum for %s %s missing from root go.sum", modPath, verField)
		}
	}
	return modPath, nil
}

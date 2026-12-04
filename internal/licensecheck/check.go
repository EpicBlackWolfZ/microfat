package licensecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// RepositoryModuleRoots lists active Go module directories containing Go packages.
var RepositoryModuleRoots = []string{
	".",
	"examples/runtimeinfo/prometheus",
	"examples/runtimeinfo/opentelemetry",
}

// IsolatedModuleRoots lists Go module boundary directories that must hold zero external dependencies.
var IsolatedModuleRoots = []string{
	"benchmarks/testdata",
	"docs/benchmarks",
	"site",
}

var sectionHeaderPattern = regexp.MustCompile(`^\[([^\[\]]+)\]$`)
var quotedLiteralPattern = regexp.MustCompile(`"([^"]+)"`)

// ModuleRef describes a Go module returned by `go list`.
type ModuleRef struct {
	Path    string     `json:"Path"`
	Version string     `json:"Version"`
	Main    bool       `json:"Main"`
	Dir     string     `json:"Dir"`
	Replace *ModuleRef `json:"Replace"`
}

// ModuleLicense records the resolved license classification for a single dependency.
type ModuleLicense struct {
	Module      string   `json:"module"`
	Version     string   `json:"version"`
	Dir         string   `json:"dir"`
	LicenseFile string   `json:"license_file"`
	Licenses    []string `json:"licenses"`
}

// Finding represents a single policy failure during repository or artifact auditing.
type Finding struct {
	Scope   string `json:"scope"`
	Subject string `json:"subject"`
	Message string `json:"message"`
}

// Report summarizes all verified Go modules, Rust cargo-deny policy licenses, and findings.
type Report struct {
	Modules     []ModuleLicense `json:"modules"`
	RustAllowed []string        `json:"rust_allowed"`
	Findings    []Finding       `json:"findings,omitempty"`
}

// CheckRepository validates root licensing, Rust cargo-deny allowlists, and every imported
// Go module license across all tracked repository Go modules.
func CheckRepository(ctx context.Context, repoRoot, goBinary string) (*Report, error) {
	if repoRoot == "" {
		repoRoot = "."
	}
	if goBinary == "" {
		goBinary = "go"
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	report := &Report{}

	// 1. Verify root project license.
	rootFile, rootLicenses, err := FindAndClassifyModuleDir(absRoot)
	if err != nil || !slices.Contains(rootLicenses, "Apache-2.0") {
		msg := "root repository LICENSE must be Apache-2.0"
		if err != nil {
			msg = err.Error()
		}
		report.Findings = append(report.Findings, Finding{Scope: "repository", Subject: "LICENSE", Message: msg})
	} else {
		report.Modules = append(report.Modules, ModuleLicense{
			Module:      "root",
			Version:     "HEAD",
			Dir:         absRoot,
			LicenseFile: rootFile,
			Licenses:    rootLicenses,
		})
	}

	// 2. Verify Rust cargo-deny allowlist parity with repository policy.
	rustAllowed, rustFindings, err := CheckRustDenyPolicy(filepath.Join(absRoot, "rust", "deny.toml"))
	if err != nil {
		return report, err
	}
	report.RustAllowed = rustAllowed
	report.Findings = append(report.Findings, rustFindings...)

	// 3. Collect imported Go modules across package-bearing modules and verify isolated boundaries.
	seen := make(map[string]ModuleRef)
	for _, relDir := range RepositoryModuleRoots {
		modDir := filepath.Join(absRoot, filepath.FromSlash(relDir))
		mods, depErr := DiscoverGoModules(ctx, goBinary, modDir)
		if depErr != nil {
			report.Findings = append(report.Findings, Finding{Scope: "go-deps", Subject: relDir, Message: depErr.Error()})
			continue
		}
		for _, m := range mods {
			key := m.Path + "@" + m.Version
			if prev, exists := seen[key]; !exists || prev.Dir == "" {
				seen[key] = m
			}
		}
	}

	for _, relDir := range IsolatedModuleRoots {
		modDir := filepath.Join(absRoot, filepath.FromSlash(relDir))
		mods, modErr := listAllModules(ctx, goBinary, modDir)
		if modErr != nil {
			report.Findings = append(report.Findings, Finding{Scope: "go-isolated", Subject: relDir, Message: modErr.Error()})
			continue
		}
		for _, m := range mods {
			if !m.Main {
				report.Findings = append(report.Findings, Finding{
					Scope:   "go-isolated",
					Subject: relDir,
					Message: fmt.Sprintf("isolated module unexpectedly depends on %s@%s", m.Path, m.Version),
				})
			}
		}
	}

	// 4. Classify every unique imported third-party module.
	for _, key := range slices.Sorted(maps.Keys(seen)) {
		m := seen[key]
		resolvedDir := effectiveModuleDir(m)
		if resolvedDir == "" {
			resolvedDir, err = resolveSingleModuleDir(ctx, goBinary, absRoot, m.Path, m.Version)
			if err != nil {
				report.Findings = append(report.Findings, Finding{Scope: "go-license", Subject: key, Message: err.Error()})
				continue
			}
		}
		licFile, licenses, err := FindAndClassifyModuleDir(resolvedDir)
		if err != nil {
			report.Findings = append(report.Findings, Finding{Scope: "go-license", Subject: key, Message: err.Error()})
			continue
		}
		report.Modules = append(report.Modules, ModuleLicense{
			Module:      m.Path,
			Version:     m.Version,
			Dir:         resolvedDir,
			LicenseFile: licFile,
			Licenses:    licenses,
		})
	}

	return report, nil
}

// CheckModuleVersions verifies that every named Go module@version from a binary buildinfo
// inventory has a local module directory containing an allowlisted license.
func CheckModuleVersions(ctx context.Context, repoRoot, goBinary string, modules map[string]string) error {
	if len(modules) == 0 {
		return nil
	}
	if repoRoot == "" {
		repoRoot = "."
	}
	if goBinary == "" {
		goBinary = "go"
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return err
	}
	allMods, err := listAllModules(ctx, goBinary, absRoot)
	if err != nil {
		return err
	}
	byKey := make(map[string]string, len(allMods))
	for _, m := range allMods {
		if m.Main {
			continue
		}
		if dir := effectiveModuleDir(m); dir != "" {
			byKey[m.Path+"@"+m.Version] = dir
			byKey[m.Path] = dir
		}
	}
	for _, modPath := range slices.Sorted(maps.Keys(modules)) {
		modVer := modules[modPath]
		if modVer == "" || modVer == "(devel)" {
			continue
		}
		dir := byKey[modPath+"@"+modVer]
		if dir == "" {
			dir = byKey[modPath]
		}
		if dir == "" {
			dir, err = resolveSingleModuleDir(ctx, goBinary, absRoot, modPath, modVer)
			if err != nil {
				return fmt.Errorf("resolving license dir for %s@%s: %w", modPath, modVer, err)
			}
		}
		if _, _, err := FindAndClassifyModuleDir(dir); err != nil {
			return fmt.Errorf("license policy check failed for %s@%s: %w", modPath, modVer, err)
		}
	}
	return nil
}

// CheckRustDenyPolicy validates that rust/deny.toml defines a non-empty `[licenses]` allowlist
// strictly within AllowedLicenses.
func CheckRustDenyPolicy(denyTomlPath string) ([]string, []Finding, error) {
	data, err := readBoundedRegularFile(denyTomlPath, MaxLicenseFileBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", denyTomlPath, err)
	}
	allowed, err := parseDenyAllowedLicenses(string(data))
	if err != nil {
		return nil, []Finding{{Scope: "rust-deny", Subject: "rust/deny.toml", Message: err.Error()}}, nil
	}
	var findings []Finding
	for _, lic := range allowed {
		if !AllowedLicenses[lic] {
			findings = append(findings, Finding{
				Scope:   "rust-deny",
				Subject: lic,
				Message: fmt.Sprintf("rust/deny.toml allows non-allowlisted license %q", lic),
			})
		}
	}
	return allowed, findings, nil
}

func parseDenyAllowedLicenses(raw string) ([]string, error) {
	var inLicenses bool
	var collecting bool
	var allowExpr strings.Builder

	for line := range strings.SplitSeq(raw, "\n") {
		cleaned := stripTOMLComment(line)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" {
			continue
		}
		const sectionSubmatches = 2
		if hdr := sectionHeaderPattern.FindStringSubmatch(trimmed); len(hdr) == sectionSubmatches {
			inLicenses = strings.TrimSpace(hdr[1]) == "licenses"
			continue
		}
		if !inLicenses {
			continue
		}
		if !collecting {
			key, val, ok := strings.Cut(trimmed, "=")
			if ok && strings.TrimSpace(key) == "allow" {
				collecting = true
				allowExpr.WriteString(val)
				if strings.Contains(val, "]") {
					break
				}
			}
			continue
		}
		allowExpr.WriteByte(' ')
		allowExpr.WriteString(trimmed)
		if strings.Contains(trimmed, "]") {
			break
		}
	}

	if !collecting {
		return nil, errors.New("missing [licenses].allow list in rust/deny.toml")
	}
	matches := quotedLiteralPattern.FindAllStringSubmatch(allowExpr.String(), -1)
	if len(matches) == 0 {
		return nil, errors.New("empty [licenses].allow list in rust/deny.toml")
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, m[1])
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

func stripTOMLComment(line string) string {
	inQuotes := false
	escaped := false
	for i := range len(line) {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inQuotes {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if ch == '#' && !inQuotes {
			return line[:i]
		}
	}
	return line
}

// DiscoverGoModules runs `go list -deps -test -json ./...` in moduleDir and returns unique non-main modules.
func DiscoverGoModules(ctx context.Context, goBinary, moduleDir string) ([]ModuleRef, error) {
	out, err := runGoList(ctx, goBinary, moduleDir, "list", "-deps", "-test", "-json", "./...")
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	seen := make(map[string]ModuleRef)
	for {
		var pkg struct {
			Module *ModuleRef `json:"Module"`
		}
		if decErr := dec.Decode(&pkg); decErr != nil {
			if errors.Is(decErr, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decoding go list -deps output: %w", decErr)
		}
		if pkg.Module == nil || pkg.Module.Main {
			continue
		}
		m := *pkg.Module
		key := m.Path + "@" + m.Version
		if prev, ok := seen[key]; !ok || effectiveModuleDir(prev) == "" {
			seen[key] = m
		}
	}
	result := make([]ModuleRef, 0, len(seen))
	for _, key := range slices.Sorted(maps.Keys(seen)) {
		result = append(result, seen[key])
	}
	return result, nil
}

func listAllModules(ctx context.Context, goBinary, moduleDir string) ([]ModuleRef, error) {
	out, err := runGoList(ctx, goBinary, moduleDir, "list", "-m", "-json", "all")
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var mods []ModuleRef
	for {
		var mod ModuleRef
		if decErr := dec.Decode(&mod); decErr != nil {
			if errors.Is(decErr, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decoding go list -m output: %w", decErr)
		}
		mods = append(mods, mod)
	}
	return mods, nil
}

func resolveSingleModuleDir(ctx context.Context, goBinary, moduleDir, modPath, modVer string) (string, error) {
	spec := modPath
	if modVer != "" {
		spec += "@" + modVer
	}
	out, err := runGoList(ctx, goBinary, moduleDir, "list", "-m", "-json", spec)
	if err != nil {
		return "", err
	}
	var mod ModuleRef
	if decErr := json.Unmarshal(out, &mod); decErr != nil {
		return "", decErr
	}
	dir := effectiveModuleDir(mod)
	if dir == "" {
		return "", fmt.Errorf("module %s has no local directory in module cache", spec)
	}
	return dir, nil
}

func effectiveModuleDir(m ModuleRef) string {
	if m.Dir != "" {
		return m.Dir
	}
	if m.Replace != nil {
		return m.Replace.Dir
	}
	return ""
}

func runGoList(ctx context.Context, goBinary, moduleDir string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, goBinary, args...) // #nosec G204 -- pinned go toolchain binary path with fixed subcommands.
	cmd.Dir = moduleDir
	cmd.Env = cleanGoListEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s in %s: %w: %s", goBinary, strings.Join(args, " "), moduleDir, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func cleanGoListEnv(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if key == "GOFLAGS" {
			continue
		}
		out = append(out, entry)
	}
	// Strip inherited GOFLAGS (such as -p=1 or coverage flags) before invoking go list.
	return append(out, "GOTOOLCHAIN=local")
}

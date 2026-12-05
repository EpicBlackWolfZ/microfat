// Package toolpins validates pinned toolchain versions, checksums, installer scripts,
// and Renovate configuration invariants, and verifies/refreshes upstream release digests.
package toolpins

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	toolVersionsRelPath = ".config/tool-versions.env"
	renovateRelPath     = "renovate.json5"
	installZ3RelPath    = "scripts/install-z3.sh"
	installBootRelPath  = "scripts/install.sh"

	maxConfigFileBytes = 2 << 20
	sha256HexLen       = 64
	gitSHALen          = 40
	submatchPair       = 3
	twoByteTokenLen    = 2
)

type pinKind int

const (
	kindArchive64 pinKind = iota + 1
	kindGitCommit40
	kindRawSHA256
	kindOCIDigest
	kindPlainVersion
	kindMiriNightly
	kindGlibcSuffix
)

type pinSpec struct {
	key         string
	kind        pinKind
	pattern     *regexp.Regexp
	pairedGroup string
}

var (
	zeroSHA256 = strings.Repeat("0", sha256HexLen)
	zeroGitSHA = strings.Repeat("0", gitSHALen)

	rePlainVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)
	reMiriNightly  = regexp.MustCompile(`^nightly-\d{4}-\d{2}-\d{2}$`)
	reGlibcSuffix  = regexp.MustCompile(`^\d+\.\d+$`)
	reTagV64       = regexp.MustCompile(`^v\d+\.\d+\.\d+@[0-9a-f]{64}$`)
	reBare64       = regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`)
	reZ3Pin        = regexp.MustCompile(`^z3-\d+\.\d+\.\d+@[0-9a-f]{64}$`)
	reKaniPin      = regexp.MustCompile(`^kani-\d+\.\d+\.\d+@[0-9a-f]{64}$`)
	reVerusPin     = regexp.MustCompile(`^v0\.\d{4}\.\d{2}\.\d{2}\.[0-9a-f]+@[0-9a-f]{64}$`)
	reGit40Pin     = regexp.MustCompile(`^v\d+\.\d+\.\d+@[0-9a-f]{40}$`)
	reRaw64        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reOCIDigest    = regexp.MustCompile(`^v\d+\.\d+@sha256:[0-9a-f]{64}$`)

	reRenovateComment = regexp.MustCompile(`^#\s*renovate:\s*(.+)$`)
	reRenovateField   = regexp.MustCompile(`^([A-Za-z0-9_]+)=([^\s]+)$`)
	reBootCosignLine  = regexp.MustCompile(`^\s*readonly\s+(cosign_(?:amd64|arm64))='([^']+)'\s*$`)
	reJSNamedGroup    = regexp.MustCompile(`\(\?<([A-Za-z_][A-Za-z0-9_]*)>`)
)

var expectedPinSpecs = []pinSpec{
	{key: "TASK_VERSION", kind: kindPlainVersion, pattern: rePlainVersion},
	{key: "GORELEASER_VERSION", kind: kindPlainVersion, pattern: rePlainVersion},
	{key: "GOLANGCI_LINT_VERSION", kind: kindPlainVersion, pattern: rePlainVersion},
	{key: "GOVULNCHECK_VERSION", kind: kindPlainVersion, pattern: rePlainVersion},
	{key: "ACTIONLINT_VERSION", kind: kindPlainVersion, pattern: rePlainVersion},
	{key: "GOTESTSUM_VERSION", kind: kindPlainVersion, pattern: rePlainVersion},
	{key: "CODECOV_VERSION", kind: kindPlainVersion, pattern: rePlainVersion},
	{key: "SHELLCHECK_LINUX_AMD64", kind: kindArchive64, pattern: reTagV64},
	{key: "GITLEAKS_LINUX_AMD64", kind: kindArchive64, pattern: reTagV64},
	{key: "CDXGEN_LINUX_AMD64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "cdxgen"},
	{key: "CDXGEN_LINUX_ARM64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "cdxgen"},
	{key: "COSIGN_LINUX_AMD64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "cosign"},
	{key: "COSIGN_LINUX_ARM64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "cosign"},
	{key: "HOMEBREW_SOURCE", kind: kindGitCommit40, pattern: reGit40Pin},
	{key: "GOBRA_LINUX_AMD64", kind: kindOCIDigest, pattern: reOCIDigest},
	{key: "Z3_LINUX_AMD64", kind: kindArchive64, pattern: reZ3Pin},
	{key: "Z3_LINUX_AMD64_GLIBC", kind: kindGlibcSuffix, pattern: reGlibcSuffix},
	{key: "KANI_LINUX_AMD64", kind: kindArchive64, pattern: reKaniPin},
	{key: "ELAN_LINUX_AMD64", kind: kindArchive64, pattern: reTagV64},
	{key: "VERUS_LINUX_AMD64", kind: kindArchive64, pattern: reVerusPin, pairedGroup: "verus"},
	{key: "VERUS_LINUX_ARM64", kind: kindArchive64, pattern: reVerusPin, pairedGroup: "verus"},
	{key: "CARGO_LLVM_COV_LINUX_AMD64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "cargo-llvm-cov"},
	{key: "CARGO_LLVM_COV_LINUX_ARM64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "cargo-llvm-cov"},
	{key: "CARGO_AUDIT_LINUX_AMD64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "cargo-audit"},
	{key: "CARGO_AUDIT_LINUX_ARM64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "cargo-audit"},
	{key: "CARGO_DENY_LINUX_AMD64", kind: kindArchive64, pattern: reBare64, pairedGroup: "cargo-deny"},
	{key: "CARGO_DENY_LINUX_ARM64", kind: kindArchive64, pattern: reBare64, pairedGroup: "cargo-deny"},
	{key: "RUST_VERSION", kind: kindPlainVersion, pattern: rePlainVersion},
	{key: "RUST_MIRI_TOOLCHAIN", kind: kindMiriNightly, pattern: reMiriNightly},
	{key: "HUGO_LINUX_AMD64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "hugo"},
	{key: "HUGO_LINUX_ARM64", kind: kindArchive64, pattern: reTagV64, pairedGroup: "hugo"},
	{key: "HEXTRA_SOURCE", kind: kindGitCommit40, pattern: reGit40Pin},
	{key: "HEXTRA_TARBALL_SHA256", kind: kindRawSHA256, pattern: reRaw64},
	{key: "MERMAID_JS", kind: kindArchive64, pattern: reBare64},
	{key: "CHARTJS_JS", kind: kindArchive64, pattern: reBare64},
}

// AllowedReleaseAttachmentRepos lists repositories verified free of single-column .sha256 sidecar bugs
// in Renovate's github-release-attachments datasource.
var AllowedReleaseAttachmentRepos = map[string]bool{
	"koalaman/shellcheck":    true,
	"gitleaks/gitleaks":      true,
	"cdxgen/cdxgen":          true,
	"sigstore/cosign":        true,
	"model-checking/kani":    true,
	"leanprover/elan":        true,
	"taiki-e/cargo-llvm-cov": true,
	"gohugoio/hugo":          true,
}

// DashboardApprovalBinaryRepos lists binary-hash pins managed via github-releases / github-tags
// that require dependencyDashboardApproval: true in renovate.json5.
var DashboardApprovalBinaryRepos = []string{
	"Z3Prover/z3",
	"verus-lang/verus",
	"rustsec/rustsec",
	"EmbarkStudios/cargo-deny",
	"imfing/hextra",
}

type envEntry struct {
	Key        string
	Value      string
	Line       int
	Renovate   string
	Datasource string
	DepName    string
}

type renovateConfig struct {
	DependencyDashboard struct {
		Enabled bool `json:"enabled"`
	} `json:"dependencyDashboard"`
	CustomManagers []renovateCustomManager `json:"customManagers"`
	PackageRules   []renovatePackageRule   `json:"packageRules"`
}

type renovateCustomManager struct {
	CustomType         string   `json:"customType"`
	Description        string   `json:"description"`
	ManagerFilePattern []string `json:"managerFilePatterns"`
	MatchStrings       []string `json:"matchStrings"`
	DepNameTemplate    string   `json:"depNameTemplate"`
	DatasourceTemplate string   `json:"datasourceTemplate"`
}

type renovatePackageRule struct {
	MatchDatasources            []string `json:"matchDatasources"`
	MatchPackageNames           []string `json:"matchPackageNames"`
	PinDigests                  bool     `json:"pinDigests"`
	DependencyDashboardApproval bool     `json:"dependencyDashboardApproval"`
}

// CheckStatic validates .config/tool-versions.env, scripts/install-z3.sh, scripts/install.sh,
// and renovate.json5 offline without performing network requests.
func CheckStatic(repoRoot string) error {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return fmt.Errorf("resolving repository root: %w", err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return fmt.Errorf("stating repository root: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("repository root %q is not a directory", absRoot)
	}

	envRaw, err := readRepoFile(absRoot, toolVersionsRelPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", toolVersionsRelPath, err)
	}
	renovateRaw, err := readRepoFile(absRoot, renovateRelPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", renovateRelPath, err)
	}
	z3ScriptRaw, err := readRepoFile(absRoot, installZ3RelPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", installZ3RelPath, err)
	}
	bootRaw, err := readRepoFile(absRoot, installBootRelPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", installBootRelPath, err)
	}

	entries, entryMap, err := parseEnvEntries(string(envRaw))
	if err != nil {
		return err
	}

	var errs []error
	errs = append(errs, validatePinSpecs(entries, entryMap)...)
	errs = append(errs, validateZ3InstallScript(entryMap, string(z3ScriptRaw))...)
	errs = append(errs, validateBootstrapCosign(entryMap, string(bootRaw))...)
	errs = append(errs, validateRenovateContract(entries, string(envRaw), string(renovateRaw))...)
	return errors.Join(errs...)
}

func parseEnvEntries(content string) ([]envEntry, map[string]envEntry, error) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	entries := make([]envEntry, 0, len(expectedPinSpecs))
	entryMap := make(map[string]envEntry, len(expectedPinSpecs))

	var pendingRenovate string
	var pendingDS string
	var pendingDep string

	for idx, rawLine := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			if pendingRenovate != "" {
				return nil, nil, fmt.Errorf("%s:%d: blank line after # renovate annotation", toolVersionsRelPath, lineNum)
			}
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			if m := reRenovateComment.FindStringSubmatch(trimmed); m != nil {
				if pendingRenovate != "" {
					return nil, nil, fmt.Errorf("%s:%d: consecutive # renovate annotations without assignment", toolVersionsRelPath, lineNum)
				}
				ds, dep, parseErr := parseRenovateFields(m[1])
				if parseErr != nil {
					return nil, nil, fmt.Errorf("%s:%d: %w", toolVersionsRelPath, lineNum, parseErr)
				}
				pendingRenovate = trimmed
				pendingDS = ds
				pendingDep = dep
			} else if pendingRenovate != "" {
				return nil, nil, fmt.Errorf("%s:%d: comment between # renovate annotation and assignment", toolVersionsRelPath, lineNum)
			}
			continue
		}

		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			return nil, nil, fmt.Errorf("%s:%d: invalid assignment line %q", toolVersionsRelPath, lineNum, trimmed)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" || val == "" {
			return nil, nil, fmt.Errorf("%s:%d: empty key or value in %q", toolVersionsRelPath, lineNum, trimmed)
		}
		if prev, dup := entryMap[key]; dup {
			return nil, nil, fmt.Errorf("%s:%d: duplicate pin key %s (first defined on line %d)", toolVersionsRelPath, lineNum, key, prev.Line)
		}
		entry := envEntry{
			Key:        key,
			Value:      val,
			Line:       lineNum,
			Renovate:   pendingRenovate,
			Datasource: pendingDS,
			DepName:    pendingDep,
		}
		entries = append(entries, entry)
		entryMap[key] = entry
		pendingRenovate = ""
		pendingDS = ""
		pendingDep = ""
	}
	if pendingRenovate != "" {
		return nil, nil, fmt.Errorf("%s: trailing # renovate annotation without assignment", toolVersionsRelPath)
	}
	return entries, entryMap, nil
}

func parseRenovateFields(body string) (string, string, error) {
	fields := strings.Fields(body)
	var ds, dep string
	for _, field := range fields {
		m := reRenovateField.FindStringSubmatch(field)
		if len(m) != submatchPair {
			return "", "", fmt.Errorf("invalid renovate annotation field %q", field)
		}
		switch m[1] {
		case "datasource":
			ds = m[2]
		case "depName":
			dep = m[2]
		}
	}
	if ds == "" || dep == "" {
		return "", "", fmt.Errorf("renovate annotation must specify datasource and depName: %q", body)
	}
	return ds, dep, nil
}

func validatePinSpecs(entries []envEntry, entryMap map[string]envEntry) []error {
	var errs []error
	specByKey := make(map[string]pinSpec, len(expectedPinSpecs))
	pairedVersions := make(map[string]map[string]string)

	for _, spec := range expectedPinSpecs {
		specByKey[spec.key] = spec
		entry, ok := entryMap[spec.key]
		if !ok {
			errs = append(errs, fmt.Errorf("%s: missing required pin %s", toolVersionsRelPath, spec.key))
			continue
		}
		if !spec.pattern.MatchString(entry.Value) {
			errs = append(errs, fmt.Errorf("%s:%d: pin %s=%q failed format validation",
				toolVersionsRelPath, entry.Line, spec.key, entry.Value))
			continue
		}
		switch spec.kind {
		case kindArchive64:
			ver, digest, _ := strings.Cut(entry.Value, "@")
			if digest == zeroSHA256 {
				errs = append(errs, fmt.Errorf("%s:%d: pin %s has all-zero SHA-256 digest",
					toolVersionsRelPath, entry.Line, spec.key))
			}
			if spec.pairedGroup != "" {
				if pairedVersions[spec.pairedGroup] == nil {
					pairedVersions[spec.pairedGroup] = make(map[string]string)
				}
				pairedVersions[spec.pairedGroup][spec.key] = ver
			}
		case kindGitCommit40:
			_, commit, _ := strings.Cut(entry.Value, "@")
			if commit == zeroGitSHA {
				errs = append(errs, fmt.Errorf("%s:%d: pin %s has all-zero commit SHA",
					toolVersionsRelPath, entry.Line, spec.key))
			}
		case kindRawSHA256:
			if entry.Value == zeroSHA256 {
				errs = append(errs, fmt.Errorf("%s:%d: pin %s has all-zero SHA-256 digest",
					toolVersionsRelPath, entry.Line, spec.key))
			}
		case kindOCIDigest:
			_, digest, _ := strings.Cut(entry.Value, "@sha256:")
			if digest == zeroSHA256 {
				errs = append(errs, fmt.Errorf("%s:%d: pin %s has all-zero OCI digest",
					toolVersionsRelPath, entry.Line, spec.key))
			}
		case kindGlibcSuffix:
			if entry.Renovate != "" {
				errs = append(errs, fmt.Errorf("%s:%d: %s must not carry a # renovate annotation",
					toolVersionsRelPath, entry.Line, spec.key))
			}
		}

		if entry.Datasource == "github-release-attachments" && !AllowedReleaseAttachmentRepos[entry.DepName] {
			errs = append(errs, fmt.Errorf(
				"%s:%d: repo %q uses datasource=github-release-attachments outside verified allowlist (use github-releases + dashboard approval)",
				toolVersionsRelPath, entry.Line, entry.DepName,
			))
		}
	}

	for _, entry := range entries {
		if _, known := specByKey[entry.Key]; !known {
			errs = append(errs, fmt.Errorf("%s:%d: unclassified pin key %s", toolVersionsRelPath, entry.Line, entry.Key))
		}
	}

	groupNames := make([]string, 0, len(pairedVersions))
	for group := range pairedVersions {
		groupNames = append(groupNames, group)
	}
	sort.Strings(groupNames)
	for _, group := range groupNames {
		versions := pairedVersions[group]
		var firstKey, firstVer string
		for k, v := range versions {
			if firstKey == "" {
				firstKey = k
				firstVer = v
				continue
			}
			if v != firstVer {
				errs = append(errs, fmt.Errorf("%s: paired %s pins mismatch (%s=%s vs %s=%s)",
					toolVersionsRelPath, group, firstKey, firstVer, k, v))
			}
		}
	}
	return errs
}

func validateZ3InstallScript(entryMap map[string]envEntry, script string) []error {
	var errs []error
	if _, ok := entryMap["Z3_LINUX_AMD64_GLIBC"]; !ok {
		errs = append(errs, fmt.Errorf("%s: missing Z3_LINUX_AMD64_GLIBC", toolVersionsRelPath))
	}
	if !strings.Contains(script, "${Z3_LINUX_AMD64_GLIBC}") {
		errs = append(errs, fmt.Errorf("%s: must reference ${Z3_LINUX_AMD64_GLIBC}", installZ3RelPath))
	}
	if strings.Contains(script, "glibc-2.39") {
		errs = append(errs, fmt.Errorf("%s: must not hardcode glibc-2.39", installZ3RelPath))
	}
	return errs
}

func validateBootstrapCosign(entryMap map[string]envEntry, script string) []error {
	var errs []error
	lines := strings.Split(strings.ReplaceAll(script, "\r\n", "\n"), "\n")
	found := make(map[string]string)

	for idx, rawLine := range lines {
		m := reBootCosignLine.FindStringSubmatch(rawLine)
		if len(m) != submatchPair {
			continue
		}
		varName, val := m[1], m[2]
		found[varName] = val

		if idx == 0 {
			errs = append(errs, fmt.Errorf("%s:%d: missing # renovate annotation before %s", installBootRelPath, idx+1, varName))
			continue
		}
		prev := strings.TrimSpace(lines[idx-1])
		rm := reRenovateComment.FindStringSubmatch(prev)
		if rm == nil {
			errs = append(errs, fmt.Errorf("%s:%d: missing # renovate annotation before %s", installBootRelPath, idx+1, varName))
			continue
		}
		ds, dep, err := parseRenovateFields(rm[1])
		if err != nil {
			errs = append(errs, fmt.Errorf("%s:%d: %w", installBootRelPath, idx, err))
			continue
		}
		if ds != "github-release-attachments" || dep != "sigstore/cosign" {
			errs = append(errs, fmt.Errorf("%s:%d: unexpected renovate annotation for %s (%s %s)",
				installBootRelPath, idx, varName, ds, dep))
		}
	}

	pairs := []struct {
		scriptVar string
		envVar    string
	}{
		{scriptVar: "cosign_amd64", envVar: "COSIGN_LINUX_AMD64"},
		{scriptVar: "cosign_arm64", envVar: "COSIGN_LINUX_ARM64"},
	}
	for _, p := range pairs {
		bootVal, ok := found[p.scriptVar]
		if !ok {
			errs = append(errs, fmt.Errorf("%s: missing readonly %s pin", installBootRelPath, p.scriptVar))
			continue
		}
		envEntry, envOK := entryMap[p.envVar]
		if envOK && bootVal != envEntry.Value {
			errs = append(errs, fmt.Errorf("%s: %s (%q) disagrees with %s %s (%q)",
				installBootRelPath, p.scriptVar, bootVal, toolVersionsRelPath, p.envVar, envEntry.Value))
		}
	}
	return errs
}

func validateRenovateContract(entries []envEntry, envRaw, renovateRaw string) []error {
	cfg, err := parseRenovateJSON5(renovateRaw)
	if err != nil {
		return []error{fmt.Errorf("parsing %s: %w", renovateRelPath, err)}
	}
	var errs []error
	if !cfg.DependencyDashboard.Enabled {
		errs = append(errs, fmt.Errorf("%s: dependencyDashboard.enabled must be true", renovateRelPath))
	}

	var envMatchers []*regexp.Regexp
	for idx, mgr := range cfg.CustomManagers {
		if mgr.DatasourceTemplate == "github-release-attachments" && mgr.DepNameTemplate != "" {
			if !AllowedReleaseAttachmentRepos[mgr.DepNameTemplate] {
				errs = append(errs, fmt.Errorf(
					"%s: customManagers[%d] uses github-release-attachments for unverified repo %q",
					renovateRelPath, idx, mgr.DepNameTemplate,
				))
			}
		}

		isAttachmentMgr := mgr.DatasourceTemplate == "github-release-attachments"
		for _, ms := range mgr.MatchStrings {
			if strings.Contains(ms, "github-release-attachments") {
				isAttachmentMgr = true
			}
			if isAttachmentMgr {
				if !strings.Contains(ms, "(?<currentValue>") || !strings.Contains(ms, "(?<currentDigest>") {
					errs = append(errs, fmt.Errorf(
						"%s: customManagers[%d] github-release-attachments regex must capture both currentValue and currentDigest",
						renovateRelPath, idx,
					))
				}
			}
			if containsToolVersionsPattern(mgr.ManagerFilePattern) {
				goPattern := reJSNamedGroup.ReplaceAllString(ms, "(?P<$1>")
				re, compileErr := regexp.Compile(goPattern)
				if compileErr != nil {
					errs = append(errs, fmt.Errorf("%s: customManagers[%d] invalid matchString regex: %w",
						renovateRelPath, idx, compileErr))
					continue
				}
				envMatchers = append(envMatchers, re)
			}
		}
	}

	approved := make(map[string]bool)
	for _, rule := range cfg.PackageRules {
		if !rule.DependencyDashboardApproval {
			continue
		}
		for _, pkg := range rule.MatchPackageNames {
			approved[pkg] = true
		}
	}
	for _, repo := range DashboardApprovalBinaryRepos {
		if !approved[repo] {
			errs = append(errs, fmt.Errorf("%s: missing dependencyDashboardApproval: true for %s", renovateRelPath, repo))
		}
	}

	normEnv := strings.ReplaceAll(envRaw, "\r\n", "\n")
	for _, entry := range entries {
		if entry.Renovate == "" {
			continue
		}
		snippet := entry.Renovate + "\n" + entry.Key + "=" + entry.Value + "\n"
		matched := false
		for _, re := range envMatchers {
			if re.MatchString(snippet) {
				matched = true
				break
			}
		}
		if !matched {
			errs = append(errs, fmt.Errorf(
				"%s:%d: pin %s (%s %s) is not matched by any customManager in %s",
				toolVersionsRelPath, entry.Line, entry.Key, entry.Datasource, entry.DepName, renovateRelPath,
			))
		}
	}
	if len(normEnv) == 0 {
		errs = append(errs, fmt.Errorf("%s: file is empty", toolVersionsRelPath))
	}

	return errs
}

func containsToolVersionsPattern(patterns []string) bool {
	for _, p := range patterns {
		if strings.Contains(p, "tool-versions") {
			return true
		}
	}
	return false
}

// parseRenovateJSON5 normalizes JSON5 comments, single-quoted strings, unquoted keys,
// and trailing commas into strict JSON before decoding with encoding/json.
func parseRenovateJSON5(src string) (*renovateConfig, error) {
	normalized := json5ToJSON(src)
	var cfg renovateConfig
	if err := json.Unmarshal([]byte(normalized), &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func json5ToJSON(src string) string {
	var out strings.Builder
	out.Grow(len(src))
	n := len(src)
	var lastNonSpace byte
	for i := 0; i < n; {
		ch := src[i]
		if ch == '/' && i+1 < n && src[i+1] == '/' {
			i += twoByteTokenLen
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '\'' {
			i = copySingleQuotedAsJSON(&out, src, i)
			lastNonSpace = '"'
			continue
		}
		if ch == '"' {
			i = copyDoubleQuotedJSON(&out, src, i)
			lastNonSpace = '"'
			continue
		}
		if ch == ',' {
			j := skipWhitespaceAndLineComments(src, i+1)
			if j < n && (src[j] == '}' || src[j] == ']') {
				i++
				continue
			}
			out.WriteByte(ch)
			lastNonSpace = ch
			i++
			continue
		}
		if isJSON5IdentStart(ch) && (lastNonSpace == '{' || lastNonSpace == ',') {
			start := i
			for i < n && isJSON5IdentPart(src[i]) {
				i++
			}
			j := skipWhitespaceAndLineComments(src, i)
			if j < n && src[j] == ':' {
				out.WriteByte('"')
				out.WriteString(src[start:i])
				out.WriteByte('"')
				lastNonSpace = '"'
			} else {
				out.WriteString(src[start:i])
				lastNonSpace = src[i-1]
			}
			continue
		}
		out.WriteByte(ch)
		if ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' {
			lastNonSpace = ch
		}
		i++
	}
	return out.String()
}

func copySingleQuotedAsJSON(out *strings.Builder, src string, start int) int {
	out.WriteByte('"')
	i := start + 1
	for i < len(src) {
		ch := src[i]
		if ch == '\'' {
			out.WriteByte('"')
			return i + 1
		}
		if ch == '"' {
			out.WriteString(`\"`)
			i++
			continue
		}
		if ch == '\\' && i+1 < len(src) {
			next := src[i+1]
			if next == '\'' {
				out.WriteByte('\'')
				i += twoByteTokenLen
				continue
			}
			out.WriteByte('\\')
			out.WriteByte(next)
			i += twoByteTokenLen
			continue
		}
		out.WriteByte(ch)
		i++
	}
	out.WriteByte('"')
	return i
}

func copyDoubleQuotedJSON(out *strings.Builder, src string, start int) int {
	out.WriteByte('"')
	i := start + 1
	for i < len(src) {
		ch := src[i]
		out.WriteByte(ch)
		if ch == '"' {
			return i + 1
		}
		if ch == '\\' && i+1 < len(src) {
			out.WriteByte(src[i+1])
			i += twoByteTokenLen
			continue
		}
		i++
	}
	return i
}

func skipWhitespaceAndLineComments(src string, i int) int {
	n := len(src)
	for i < n {
		if src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n' {
			i++
			continue
		}
		if src[i] == '/' && i+1 < n && src[i+1] == '/' {
			i += twoByteTokenLen
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		break
	}
	return i
}

func isJSON5IdentStart(ch byte) bool {
	return ch == '$' || ch == '_' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
}

func isJSON5IdentPart(ch byte) bool {
	return isJSON5IdentStart(ch) || (ch >= '0' && ch <= '9')
}

func resolveWithinRoot(absRoot, relPath string) (string, error) {
	cleanRel := filepath.Clean(filepath.FromSlash(relPath))
	if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes repository root", relPath)
	}
	joined := filepath.Join(absRoot, cleanRel)
	relCheck, err := filepath.Rel(absRoot, joined)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes repository root", relPath)
	}
	return joined, nil
}

func readRepoFile(absRoot, relPath string) ([]byte, error) {
	joined, err := resolveWithinRoot(absRoot, relPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(joined)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxConfigFileBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", relPath, maxConfigFileBytes)
	}
	// #nosec G304 -- joined is bounded inside absRoot via resolveWithinRoot.
	return os.ReadFile(joined)
}

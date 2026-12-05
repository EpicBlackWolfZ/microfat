package cigate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/toolpins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestDependabotConfiguration(t *testing.T) {
	t.Parallel()
	const minUpdates = 4

	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "dependabot.yml"))
	require.NoError(t, err)

	var cfg struct {
		Version int `yaml:"version"`
		Updates []struct {
			Ecosystem   string   `yaml:"package-ecosystem"`
			Directory   string   `yaml:"directory"`
			Directories []string `yaml:"directories"`
			Allow       []struct {
				DependencyType string `yaml:"dependency-type"`
			} `yaml:"allow"`
		} `yaml:"updates"`
	}
	require.NoError(t, yaml.Unmarshal(data, &cfg))
	require.Equal(t, 2, cfg.Version)
	require.GreaterOrEqual(t, len(cfg.Updates), minUpdates)

	byEco := make(map[string]struct {
		dirs  []string
		allow []string
	})
	for _, u := range cfg.Updates {
		var dirs []string
		if u.Directory != "" {
			dirs = append(dirs, u.Directory)
		}
		dirs = append(dirs, u.Directories...)
		var allow []string
		for _, a := range u.Allow {
			allow = append(allow, a.DependencyType)
		}
		assert.NotContains(t, byEco, u.Ecosystem, "duplicate ecosystem entry %s", u.Ecosystem)
		byEco[u.Ecosystem] = struct {
			dirs  []string
			allow []string
		}{dirs: dirs, allow: allow}
	}

	const allDeps = "all"
	gomod := byEco["gomod"]
	assert.ElementsMatch(t, []string{"/", "/examples/runtimeinfo/*"}, gomod.dirs)
	assert.Contains(t, gomod.allow, allDeps)

	actions := byEco["github-actions"]
	assert.ElementsMatch(t, []string{"/", "/.github/actions/*"}, actions.dirs)

	dockerCfg := byEco["docker"]
	assert.Equal(t, []string{"/scripts/fixtures"}, dockerCfg.dirs)

	cargo := byEco["cargo"]
	assert.Equal(t, []string{"/rust"}, cargo.dirs)
	assert.NotContains(t, cargo.dirs, "/rust/fuzz", "rust/fuzz uses ../ parent path dependency and belongs in Renovate")
	assert.Contains(t, cargo.allow, allDeps)
}

func TestRenovateAndToolchainPinsContract(t *testing.T) {
	t.Parallel()

	renovateRaw, err := os.ReadFile(filepath.Join("..", "..", "renovate.json5"))
	require.NoError(t, err)
	renovate := string(renovateRaw)

	assert.Regexp(t, regexp.MustCompile(`dependencyDashboard:\s*\{\s*enabled:\s*true`), renovate)
	assert.NotRegexp(t, regexp.MustCompile(`dependencyDashboard:\s*true`), renovate)

	for _, requiredFragment := range []string{
		`'/^go\\.mod$/'`,
		`'/^examples\\/runtimeinfo\\/(prometheus|opentelemetry)\\/go\\.mod$/'`,
		`'/^benchmarks\\/testdata\\/go\\.mod$/'`,
		`'/^docs\\/benchmarks\\/go\\.mod$/'`,
		`'/^site\\/go\\.mod$/'`,
		`minimumGroupSize: 5`,
		`depNameTemplate: 'Z3Prover/z3'`,
		`depNameTemplate: 'model-checking/kani'`,
		`depNameTemplate: 'ghcr.io/viperproject/gobra'`,
		`depNameTemplate: 'verus-lang/verus'`,
		`depNameTemplate: 'rustsec/rustsec'`,
		`depNameTemplate: 'EmbarkStudios/cargo-deny'`,
		`depNameTemplate: 'leanprover/lean4'`,
		`depNameTemplate: 'libfuzzer-sys'`,
		`depNameTemplate: 'imfing/hextra'`,
		`dependencyDashboardApproval: true`,
	} {
		assert.Contains(t, renovate, requiredFragment)
	}
	assert.Regexp(t,
		regexp.MustCompile(`(?s)matchPackageNames:\s*\[[^\]]*'EmbarkStudios/cargo-deny'[^\]]*\][^}]*dependencyDashboardApproval:\s*true`),
		renovate,
	)
	assert.Regexp(t,
		regexp.MustCompile(`(?s)matchPackageNames:\s*\[[^\]]*'imfing/hextra'[^\]]*\][^}]*dependencyDashboardApproval:\s*true`),
		renovate,
	)

	pinsRaw, err := os.ReadFile(filepath.Join("..", "..", ".config", "tool-versions.env"))
	require.NoError(t, err)
	pins := parseEnvLines(string(pinsRaw))

	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+@sha256:[0-9a-f]{64}$`), pins["GOBRA_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^z3-\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["Z3_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+$`), pins["Z3_LINUX_AMD64_GLIBC"])
	assert.Regexp(t, regexp.MustCompile(`^kani-\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["KANI_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["CARGO_DENY_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["CARGO_DENY_LINUX_ARM64"])
	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["HUGO_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["HUGO_LINUX_ARM64"])
	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+\.\d+@[0-9a-f]{40}$`), pins["HEXTRA_SOURCE"])
	assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), pins["HEXTRA_TARBALL_SHA256"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["MERMAID_JS"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["CHARTJS_JS"])
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=docker depName=ghcr.io/viperproject/gobra")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=github-releases depName=verus-lang/verus release=verus")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=github-releases depName=rustsec/rustsec release=cargo-audit")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=github-releases depName=EmbarkStudios/cargo-deny")
	assert.NotContains(t, string(pinsRaw), "# renovate: datasource=github-release-attachments depName=EmbarkStudios/cargo-deny")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=github-release-attachments depName=gohugoio/hugo")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=github-tags depName=imfing/hextra")
}

func parseEnvLines(content string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if ok {
			out[strings.TrimSpace(key)] = strings.TrimSpace(val)
		}
	}
	return out
}

func TestRenovateZ3DashboardApprovalContract(t *testing.T) {
	t.Parallel()

	pinsRaw, err := os.ReadFile(filepath.Join("..", "..", ".config", "tool-versions.env"))
	require.NoError(t, err)
	pinsContent := string(pinsRaw)

	assert.Contains(t, pinsContent, "# renovate: datasource=github-releases depName=Z3Prover/z3")
	assert.NotContains(t, pinsContent, "# renovate: datasource=github-release-attachments depName=Z3Prover/z3")

	renovateRaw, err := os.ReadFile(filepath.Join("..", "..", "renovate.json5"))
	require.NoError(t, err)
	renovate := string(renovateRaw)

	const z3Pattern = `# renovate: datasource=github-releases depName=Z3Prover/z3\\r?\\n` +
		`Z3_LINUX_AMD64=(?<currentValue>z3-\\d+\\.\\d+\\.\\d+)@[a-f0-9]{64}(?:\\r?\\n|$)`
	assert.Contains(t, renovate, z3Pattern)
	assert.NotContains(t, renovate, `# renovate: datasource=github-release-attachments depName=Z3Prover/z3`)
	assert.Regexp(
		t,
		regexp.MustCompile(`(?s)depNameTemplate:\s*'Z3Prover/z3',\s*datasourceTemplate:\s*'github-releases'`),
		renovate,
	)
	assert.Regexp(
		t,
		regexp.MustCompile(`(?s)matchPackageNames:\s*\[\s*'Z3Prover/z3'\s*\],\s*dependencyDashboardApproval:\s*true`),
		renovate,
	)

	goPattern := strings.ReplaceAll(z3Pattern, `\\`, `\`)
	goPattern = strings.ReplaceAll(goPattern, `(?<currentValue>`, `(?P<currentValue>`)
	z3Regex := regexp.MustCompile(goPattern)
	const expectedCaptureLen = 2
	matches := z3Regex.FindStringSubmatch(pinsContent)
	require.Len(t, matches, expectedCaptureLen)
	assert.Regexp(t, regexp.MustCompile(`^z3-\d+\.\d+\.\d+$`), matches[1])

	genericPattern := `# renovate: datasource=(?P<datasource>go|github-releases|github-tags) ` +
		`depName=(?P<depName>[^\s]+)(?: versioning=(?P<versioning>[^\s]+))?\r?\n` +
		`[A-Z][A-Z0-9_]*=v?(?P<currentValue>\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)(?:\r?\n|$)`
	genericRegex := regexp.MustCompile(genericPattern)
	for _, m := range genericRegex.FindAllString(pinsContent, -1) {
		assert.NotContains(t, m, "Z3Prover/z3")
	}
}

func TestToolPinGateWiringAndStaticContract(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")
	require.NoError(t, toolpins.CheckStatic(repoRoot))

	taskfileRaw, err := os.ReadFile(filepath.Join(repoRoot, "Taskfile.yml"))
	require.NoError(t, err)
	taskfile := string(taskfileRaw)
	assert.Contains(t, taskfile, "lint-pins:")
	assert.Contains(t, taskfile, "- task: lint-pins")
	assert.Contains(t, taskfile, "./internal/cmd/tool-pin-check")

	ci := readWorkflow(t, "ci.yml")
	var foundLintPins bool
	for _, step := range ci.Jobs[handoffLintJob].Steps {
		if strings.Contains(step.Run, "task lint-pins") {
			foundLintPins = true
		}
	}
	assert.True(t, foundLintPins, "ci.yml lint job must run task lint-pins")
}

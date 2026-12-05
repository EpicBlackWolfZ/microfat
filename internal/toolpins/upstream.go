package toolpins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultGitHubAPIBase = "https://api.github.com"
	defaultGitHubBase    = "https://github.com"
	defaultHTTPTimeout   = 120 * time.Second
	maxAPIBodyBytes      = 4 << 20
	maxAssetBytes        = 512 << 20
	maxSidecarBytes      = 64 << 10
	releasesPageSize     = 30
	z3MatchGroups        = 3
	glibcPartsCount      = 2
	decimalBase          = 10
)

var sidecarExtensions = []string{
	".sha256",
	".sha512",
	".sigstore.json",
	".txt",
	".asc",
	".sig",
}

var reZ3Asset = regexp.MustCompile(`^z3-(\d+\.\d+\.\d+)-x64-glibc-(\d+\.\d+)\.zip$`)

// ClientOptions configures upstream GitHub verification and refresh behavior.
type ClientOptions struct {
	HTTPClient    *http.Client
	GitHubAPIBase string
	GitHubBase    string
	Token         string
}

// VerifyResult records one verified upstream tool asset or commit tuple.
type VerifyResult struct {
	Tool    string
	Key     string
	Version string
	Digest  string
}

type githubRelease struct {
	TagName    string        `json:"tag_name"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

type githubGitRef struct {
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

type githubGitTag struct {
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

type assetSpec struct {
	key       string
	assetName string
	pinnedVal string
}

type toolDefinition struct {
	name            string
	repo            string
	renovateComment string
	releaseTag      func(pinVer string) string
	latestTagPrefix string
	assetsForPin    func(entryMap map[string]envEntry) ([]assetSpec, error)
	assetsForRel    func(rel *githubRelease, preferredGlibc string) ([]assetRefreshSpec, error)
}

type assetRefreshSpec struct {
	key         string
	valuePrefix string
	asset       githubAsset
	extraLines  []string
}

var supportedTools = []toolDefinition{
	{
		name:            "z3",
		repo:            "Z3Prover/z3",
		renovateComment: "# renovate: datasource=github-releases depName=Z3Prover/z3",
		releaseTag: func(pinVer string) string {
			return "z3-" + strings.TrimPrefix(pinVer, "z3-")
		},
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			pin, ok := entryMap["Z3_LINUX_AMD64"]
			if !ok {
				return nil, errors.New("missing Z3_LINUX_AMD64")
			}
			glibc, ok := entryMap["Z3_LINUX_AMD64_GLIBC"]
			if !ok {
				return nil, errors.New("missing Z3_LINUX_AMD64_GLIBC")
			}
			tag, digest, _ := strings.Cut(pin.Value, "@")
			ver := strings.TrimPrefix(tag, "z3-")
			return []assetSpec{
				{
					key:       "Z3_LINUX_AMD64",
					assetName: fmt.Sprintf("z3-%s-x64-glibc-%s.zip", ver, glibc.Value),
					pinnedVal: digest,
				},
			}, nil
		},
		assetsForRel: selectZ3RefreshAssets,
	},
	{
		name:            "verus",
		repo:            "verus-lang/verus",
		renovateComment: "# renovate: datasource=github-releases depName=verus-lang/verus release=verus",
		latestTagPrefix: "release/",
		releaseTag: func(pinVer string) string {
			return "release/" + strings.TrimPrefix(pinVer, "v")
		},
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return pairedArchiveSpecs(entryMap, "VERUS_LINUX_AMD64", "VERUS_LINUX_ARM64", func(ver string) (string, string) {
				raw := strings.TrimPrefix(ver, "v")
				return fmt.Sprintf("verus-%s-x86-linux.zip", raw), fmt.Sprintf("verus-%s-arm64-linux.zip", raw)
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			rawVer := strings.TrimPrefix(rel.TagName, "release/")
			if rawVer == rel.TagName || rawVer == "" {
				return nil, fmt.Errorf("unexpected Verus release tag %q", rel.TagName)
			}
			return findPairedAssets(
				rel,
				"VERUS_LINUX_AMD64", "v"+rawVer, fmt.Sprintf("verus-%s-x86-linux.zip", rawVer),
				"VERUS_LINUX_ARM64", "v"+rawVer, fmt.Sprintf("verus-%s-arm64-linux.zip", rawVer),
			)
		},
	},
	{
		name:            "cargo-audit",
		repo:            "rustsec/rustsec",
		renovateComment: "# renovate: datasource=github-releases depName=rustsec/rustsec release=cargo-audit",
		latestTagPrefix: "cargo-audit/v",
		releaseTag: func(pinVer string) string {
			return "cargo-audit/" + pinVer
		},
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return pairedArchiveSpecs(entryMap, "CARGO_AUDIT_LINUX_AMD64", "CARGO_AUDIT_LINUX_ARM64", func(ver string) (string, string) {
				return fmt.Sprintf("cargo-audit-x86_64-unknown-linux-musl-%s.tgz", ver),
					fmt.Sprintf("cargo-audit-aarch64-unknown-linux-gnu-%s.tgz", ver)
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			ver := strings.TrimPrefix(rel.TagName, "cargo-audit/")
			if ver == rel.TagName || ver == "" {
				return nil, fmt.Errorf("unexpected cargo-audit release tag %q", rel.TagName)
			}
			return findPairedAssets(
				rel,
				"CARGO_AUDIT_LINUX_AMD64", ver, fmt.Sprintf("cargo-audit-x86_64-unknown-linux-musl-%s.tgz", ver),
				"CARGO_AUDIT_LINUX_ARM64", ver, fmt.Sprintf("cargo-audit-aarch64-unknown-linux-gnu-%s.tgz", ver),
			)
		},
	},
	{
		name:            "cargo-deny",
		repo:            "EmbarkStudios/cargo-deny",
		renovateComment: "# renovate: datasource=github-releases depName=EmbarkStudios/cargo-deny",
		releaseTag: func(pinVer string) string {
			return strings.TrimPrefix(pinVer, "v")
		},
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return pairedArchiveSpecs(entryMap, "CARGO_DENY_LINUX_AMD64", "CARGO_DENY_LINUX_ARM64", func(ver string) (string, string) {
				raw := strings.TrimPrefix(ver, "v")
				return fmt.Sprintf("cargo-deny-%s-x86_64-unknown-linux-musl.tar.gz", raw),
					fmt.Sprintf("cargo-deny-%s-aarch64-unknown-linux-musl.tar.gz", raw)
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			raw := strings.TrimPrefix(rel.TagName, "v")
			return findPairedAssets(
				rel,
				"CARGO_DENY_LINUX_AMD64", raw, fmt.Sprintf("cargo-deny-%s-x86_64-unknown-linux-musl.tar.gz", raw),
				"CARGO_DENY_LINUX_ARM64", raw, fmt.Sprintf("cargo-deny-%s-aarch64-unknown-linux-musl.tar.gz", raw),
			)
		},
	},
	{
		name:            "shellcheck",
		repo:            "koalaman/shellcheck",
		renovateComment: "# renovate: datasource=github-release-attachments depName=koalaman/shellcheck",
		releaseTag:      identityTag,
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return singleArchiveSpec(entryMap, "SHELLCHECK_LINUX_AMD64", func(ver string) string {
				return fmt.Sprintf("shellcheck-%s.linux.x86_64.tar.xz", ver)
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			return findSingleAsset(rel, "SHELLCHECK_LINUX_AMD64", rel.TagName,
				fmt.Sprintf("shellcheck-%s.linux.x86_64.tar.xz", rel.TagName))
		},
	},
	{
		name:            "kani",
		repo:            "model-checking/kani",
		renovateComment: "# renovate: datasource=github-release-attachments depName=model-checking/kani",
		releaseTag:      identityTag,
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return singleArchiveSpec(entryMap, "KANI_LINUX_AMD64", func(ver string) string {
				raw := strings.TrimPrefix(ver, "kani-")
				return fmt.Sprintf("kani-%s-x86_64-unknown-linux-gnu.tar.gz", raw)
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			raw := strings.TrimPrefix(rel.TagName, "kani-")
			return findSingleAsset(rel, "KANI_LINUX_AMD64", "kani-"+raw,
				fmt.Sprintf("kani-%s-x86_64-unknown-linux-gnu.tar.gz", raw))
		},
	},
	{
		name:            "elan",
		repo:            "leanprover/elan",
		renovateComment: "# renovate: datasource=github-release-attachments depName=leanprover/elan",
		releaseTag:      identityTag,
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return singleArchiveSpec(entryMap, "ELAN_LINUX_AMD64", func(_ string) string {
				return "elan-x86_64-unknown-linux-gnu.tar.gz"
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			return findSingleAsset(rel, "ELAN_LINUX_AMD64", rel.TagName, "elan-x86_64-unknown-linux-gnu.tar.gz")
		},
	},
	{
		name:            "cargo-llvm-cov",
		repo:            "taiki-e/cargo-llvm-cov",
		renovateComment: "# renovate: datasource=github-release-attachments depName=taiki-e/cargo-llvm-cov",
		releaseTag:      identityTag,
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return pairedArchiveSpecs(entryMap, "CARGO_LLVM_COV_LINUX_AMD64", "CARGO_LLVM_COV_LINUX_ARM64", func(_ string) (string, string) {
				return "cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz",
					"cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz"
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			return findPairedAssets(
				rel,
				"CARGO_LLVM_COV_LINUX_AMD64", rel.TagName, "cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz",
				"CARGO_LLVM_COV_LINUX_ARM64", rel.TagName, "cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz",
			)
		},
	},
	{
		name:            "hugo",
		repo:            "gohugoio/hugo",
		renovateComment: "# renovate: datasource=github-release-attachments depName=gohugoio/hugo",
		releaseTag:      identityTag,
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return pairedArchiveSpecs(entryMap, "HUGO_LINUX_AMD64", "HUGO_LINUX_ARM64", func(ver string) (string, string) {
				raw := strings.TrimPrefix(ver, "v")
				return fmt.Sprintf("hugo_extended_%s_linux-amd64.tar.gz", raw),
					fmt.Sprintf("hugo_extended_%s_linux-arm64.tar.gz", raw)
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			raw := strings.TrimPrefix(rel.TagName, "v")
			return findPairedAssets(
				rel,
				"HUGO_LINUX_AMD64", rel.TagName, fmt.Sprintf("hugo_extended_%s_linux-amd64.tar.gz", raw),
				"HUGO_LINUX_ARM64", rel.TagName, fmt.Sprintf("hugo_extended_%s_linux-arm64.tar.gz", raw),
			)
		},
	},
	{
		name:            "gitleaks",
		repo:            "gitleaks/gitleaks",
		renovateComment: "# renovate: datasource=github-release-attachments depName=gitleaks/gitleaks",
		releaseTag:      identityTag,
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return singleArchiveSpec(entryMap, "GITLEAKS_LINUX_AMD64", func(ver string) string {
				return fmt.Sprintf("gitleaks_%s_linux_x64.tar.gz", strings.TrimPrefix(ver, "v"))
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			raw := strings.TrimPrefix(rel.TagName, "v")
			return findSingleAsset(rel, "GITLEAKS_LINUX_AMD64", rel.TagName,
				fmt.Sprintf("gitleaks_%s_linux_x64.tar.gz", raw))
		},
	},
	{
		name:            "cdxgen",
		repo:            "cdxgen/cdxgen",
		renovateComment: "# renovate: datasource=github-release-attachments depName=cdxgen/cdxgen",
		releaseTag:      identityTag,
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return pairedArchiveSpecs(entryMap, "CDXGEN_LINUX_AMD64", "CDXGEN_LINUX_ARM64", func(_ string) (string, string) {
				return "cdx-convert-linux-amd64", "cdx-convert-linux-arm64"
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			return findPairedAssets(
				rel,
				"CDXGEN_LINUX_AMD64", rel.TagName, "cdx-convert-linux-amd64",
				"CDXGEN_LINUX_ARM64", rel.TagName, "cdx-convert-linux-arm64",
			)
		},
	},
	{
		name:            "cosign",
		repo:            "sigstore/cosign",
		renovateComment: "# renovate: datasource=github-release-attachments depName=sigstore/cosign",
		releaseTag:      identityTag,
		assetsForPin: func(entryMap map[string]envEntry) ([]assetSpec, error) {
			return pairedArchiveSpecs(entryMap, "COSIGN_LINUX_AMD64", "COSIGN_LINUX_ARM64", func(_ string) (string, string) {
				return "cosign-linux-amd64", "cosign-linux-arm64"
			})
		},
		assetsForRel: func(rel *githubRelease, _ string) ([]assetRefreshSpec, error) {
			return findPairedAssets(
				rel,
				"COSIGN_LINUX_AMD64", rel.TagName, "cosign-linux-amd64",
				"COSIGN_LINUX_ARM64", rel.TagName, "cosign-linux-arm64",
			)
		},
	},
}

func identityTag(pinVer string) string { return pinVer }

// SupportedToolNames returns the sorted list of tools supported by VerifyUpstream and RefreshTool.
func SupportedToolNames() []string {
	names := make([]string, 0, len(supportedTools)+1)
	for _, t := range supportedTools {
		names = append(names, t.name)
	}
	names = append(names, "hextra")
	slices.Sort(names)
	return names
}

// IsSidecarAsset reports whether an asset name or URL points to a checksum/signature sidecar
// rather than an executable archive.
func IsSidecarAsset(nameOrURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(nameOrURL))
	if idx := strings.IndexByte(lower, '?'); idx >= 0 {
		lower = lower[:idx]
	}
	for _, ext := range sidecarExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// VerifyUpstream verifies every pinned binary/archive SHA-256 and Hextra tag/tarball against upstream releases.
func VerifyUpstream(ctx context.Context, repoRoot string, opts ClientOptions) ([]VerifyResult, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("resolving repository root: %w", err)
	}
	envRaw, err := readRepoFile(absRoot, toolVersionsRelPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", toolVersionsRelPath, err)
	}
	_, entryMap, err := parseEnvEntries(string(envRaw))
	if err != nil {
		return nil, err
	}

	client := normalizeClientOptions(opts)
	var results []VerifyResult
	var errs []error

	for _, tool := range supportedTools {
		toolResults, toolErr := verifyReleaseTool(ctx, client, tool, entryMap)
		if toolErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", tool.name, toolErr))
			continue
		}
		results = append(results, toolResults...)
	}

	hextraResults, hextraErr := verifyHextra(ctx, client, entryMap)
	if hextraErr != nil {
		errs = append(errs, fmt.Errorf("hextra: %w", hextraErr))
	} else {
		results = append(results, hextraResults...)
	}

	return results, errors.Join(errs...)
}

// RefreshTool fetches upstream release metadata and streams archive bytes to print copy-ready
// .config/tool-versions.env entries with verified SHA-256 digests.
func RefreshTool(ctx context.Context, repoRoot, toolName, version string, opts ClientOptions) (string, error) {
	client := normalizeClientOptions(opts)
	canonical := strings.ToLower(strings.TrimSpace(toolName))
	if canonical == "" {
		return "", errors.New("tool name is required")
	}

	if canonical == "hextra" {
		return refreshHextra(ctx, client, version)
	}

	var matched *toolDefinition
	for i := range supportedTools {
		if supportedTools[i].name == canonical {
			matched = &supportedTools[i]
			break
		}
	}
	if matched == nil {
		return "", fmt.Errorf("unsupported tool %q (supported: %s)", toolName, strings.Join(SupportedToolNames(), ", "))
	}

	preferredGlibc := readPreferredZ3Glibc(repoRoot)
	rel, err := fetchTargetRelease(ctx, client, *matched, version)
	if err != nil {
		return "", err
	}
	specs, err := matched.assetsForRel(rel, preferredGlibc)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	for _, spec := range specs {
		if IsSidecarAsset(spec.asset.Name) || IsSidecarAsset(spec.asset.BrowserDownloadURL) {
			return "", fmt.Errorf("refusing sidecar asset %q for %s", spec.asset.Name, spec.key)
		}
		digest, dlErr := downloadAndDigestAsset(ctx, client, spec.asset)
		if dlErr != nil {
			return "", fmt.Errorf("%s (%s): %w", spec.key, spec.asset.Name, dlErr)
		}
		fmt.Fprintf(&b, "%s\n%s=%s@%s\n", matched.renovateComment, spec.key, spec.valuePrefix, digest)
		for _, extra := range spec.extraLines {
			fmt.Fprintf(&b, "%s\n", extra)
		}
	}
	return b.String(), nil
}

func verifyReleaseTool(
	ctx context.Context,
	client resolvedClient,
	tool toolDefinition,
	entryMap map[string]envEntry,
) ([]VerifyResult, error) {
	specs, err := tool.assetsForPin(entryMap)
	if err != nil {
		return nil, err
	}
	firstEntry := entryMap[specs[0].key]
	pinVer, _, _ := strings.Cut(firstEntry.Value, "@")
	tag := tool.releaseTag(pinVer)

	rel, err := fetchReleaseByTag(ctx, client, tool.repo, tag)
	if err != nil {
		return nil, err
	}

	results := make([]VerifyResult, 0, len(specs))
	for _, spec := range specs {
		if IsSidecarAsset(spec.assetName) {
			return nil, fmt.Errorf("%s: sidecar asset %q is forbidden", spec.key, spec.assetName)
		}
		asset, found := findAsset(rel.Assets, spec.assetName)
		if !found {
			return nil, fmt.Errorf("%s: asset %q not found in release %s", spec.key, spec.assetName, rel.TagName)
		}
		if IsSidecarAsset(asset.Name) || IsSidecarAsset(asset.BrowserDownloadURL) {
			return nil, fmt.Errorf("%s: resolved URL %q points to a sidecar asset", spec.key, asset.BrowserDownloadURL)
		}

		actualSHA, dlErr := downloadAndDigestAsset(ctx, client, asset)
		if dlErr != nil {
			return nil, fmt.Errorf("%s: %w", spec.key, dlErr)
		}
		if actualSHA != spec.pinnedVal {
			if sidecarName := findMatchingSidecar(ctx, client, rel.Assets, spec.pinnedVal); sidecarName != "" {
				return nil, fmt.Errorf("%s: pinned digest %s matches sidecar asset %q instead of archive %q (actual %s)",
					spec.key, spec.pinnedVal, sidecarName, asset.Name, actualSHA)
			}
			return nil, fmt.Errorf("%s: digest mismatch for %q: pinned %s, upstream %s",
				spec.key, asset.Name, spec.pinnedVal, actualSHA)
		}
		results = append(results, VerifyResult{
			Tool:    tool.name,
			Key:     spec.key,
			Version: pinVer,
			Digest:  actualSHA,
		})
	}
	return results, nil
}

func verifyHextra(ctx context.Context, client resolvedClient, entryMap map[string]envEntry) ([]VerifyResult, error) {
	srcEntry, ok := entryMap["HEXTRA_SOURCE"]
	if !ok {
		return nil, errors.New("missing HEXTRA_SOURCE")
	}
	shaEntry, ok := entryMap["HEXTRA_TARBALL_SHA256"]
	if !ok {
		return nil, errors.New("missing HEXTRA_TARBALL_SHA256")
	}
	tag, pinnedCommit, _ := strings.Cut(srcEntry.Value, "@")

	resolvedCommit, err := resolveGitTagCommit(ctx, client, "imfing/hextra", tag)
	if err != nil {
		return nil, err
	}
	if resolvedCommit != pinnedCommit {
		return nil, fmt.Errorf("HEXTRA_SOURCE commit mismatch for %s: pinned %s, upstream %s", tag, pinnedCommit, resolvedCommit)
	}

	tarballURL := fmt.Sprintf("%s/imfing/hextra/archive/%s.tar.gz", client.githubBase, resolvedCommit)
	actualTarballSHA, err := streamSHA256(ctx, client, tarballURL, maxAssetBytes, false)
	if err != nil {
		return nil, fmt.Errorf("HEXTRA_TARBALL_SHA256: %w", err)
	}
	if actualTarballSHA != shaEntry.Value {
		return nil, fmt.Errorf("HEXTRA_TARBALL_SHA256 mismatch: pinned %s, upstream %s", shaEntry.Value, actualTarballSHA)
	}
	return []VerifyResult{
		{Tool: "hextra", Key: "HEXTRA_SOURCE", Version: tag, Digest: resolvedCommit},
		{Tool: "hextra", Key: "HEXTRA_TARBALL_SHA256", Version: tag, Digest: actualTarballSHA},
	}, nil
}

func refreshHextra(ctx context.Context, client resolvedClient, version string) (string, error) {
	tag := strings.TrimSpace(version)
	if tag == "" {
		rel, err := fetchLatestRelease(ctx, client, "imfing/hextra")
		if err != nil {
			return "", err
		}
		tag = rel.TagName
	} else if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}

	commit, err := resolveGitTagCommit(ctx, client, "imfing/hextra", tag)
	if err != nil {
		return "", err
	}
	tarballURL := fmt.Sprintf("%s/imfing/hextra/archive/%s.tar.gz", client.githubBase, commit)
	tarballSHA, err := streamSHA256(ctx, client, tarballURL, maxAssetBytes, false)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"# renovate: datasource=github-tags depName=imfing/hextra\nHEXTRA_SOURCE=%s@%s\nHEXTRA_TARBALL_SHA256=%s\n",
		tag, commit, tarballSHA,
	), nil
}

func pairedArchiveSpecs(
	entryMap map[string]envEntry,
	amd64Key, arm64Key string,
	names func(ver string) (amd64Name, arm64Name string),
) ([]assetSpec, error) {
	amdEntry, ok := entryMap[amd64Key]
	if !ok {
		return nil, fmt.Errorf("missing %s", amd64Key)
	}
	armEntry, ok := entryMap[arm64Key]
	if !ok {
		return nil, fmt.Errorf("missing %s", arm64Key)
	}
	amdVer, amdSHA, _ := strings.Cut(amdEntry.Value, "@")
	armVer, armSHA, _ := strings.Cut(armEntry.Value, "@")
	if amdVer != armVer {
		return nil, fmt.Errorf("version mismatch between %s (%s) and %s (%s)", amd64Key, amdVer, arm64Key, armVer)
	}
	amdAsset, armAsset := names(amdVer)
	return []assetSpec{
		{key: amd64Key, assetName: amdAsset, pinnedVal: amdSHA},
		{key: arm64Key, assetName: armAsset, pinnedVal: armSHA},
	}, nil
}

func singleArchiveSpec(entryMap map[string]envEntry, key string, name func(ver string) string) ([]assetSpec, error) {
	entry, ok := entryMap[key]
	if !ok {
		return nil, fmt.Errorf("missing %s", key)
	}
	ver, sha, _ := strings.Cut(entry.Value, "@")
	return []assetSpec{{key: key, assetName: name(ver), pinnedVal: sha}}, nil
}

func findSingleAsset(rel *githubRelease, key, valPrefix, assetName string) ([]assetRefreshSpec, error) {
	asset, ok := findAsset(rel.Assets, assetName)
	if !ok {
		return nil, fmt.Errorf("%s: asset %q not found in release %s", key, assetName, rel.TagName)
	}
	return []assetRefreshSpec{{key: key, valuePrefix: valPrefix, asset: asset}}, nil
}

func findPairedAssets(
	rel *githubRelease,
	amdKey, amdPrefix, amdName string,
	armKey, armPrefix, armName string,
) ([]assetRefreshSpec, error) {
	amdAsset, ok := findAsset(rel.Assets, amdName)
	if !ok {
		return nil, fmt.Errorf("%s: asset %q not found in release %s", amdKey, amdName, rel.TagName)
	}
	armAsset, ok := findAsset(rel.Assets, armName)
	if !ok {
		return nil, fmt.Errorf("%s: asset %q not found in release %s", armKey, armName, rel.TagName)
	}
	return []assetRefreshSpec{
		{key: amdKey, valuePrefix: amdPrefix, asset: amdAsset},
		{key: armKey, valuePrefix: armPrefix, asset: armAsset},
	}, nil
}

func selectZ3RefreshAssets(rel *githubRelease, preferredGlibc string) ([]assetRefreshSpec, error) {
	type z3Candidate struct {
		ver   string
		glibc string
		asset githubAsset
	}
	var candidates []z3Candidate
	for _, asset := range rel.Assets {
		m := reZ3Asset.FindStringSubmatch(asset.Name)
		if len(m) != z3MatchGroups {
			continue
		}
		candidates = append(candidates, z3Candidate{
			ver:   m[1],
			glibc: m[2],
			asset: asset,
		})
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no z3-*-x64-glibc-*.zip asset found in release %s", rel.TagName)
	}
	best := candidates[0]
	foundPreferred := false
	if preferredGlibc != "" {
		for _, cand := range candidates {
			if cand.glibc == preferredGlibc {
				best = cand
				foundPreferred = true
				break
			}
		}
	}
	if !foundPreferred {
		for _, cand := range candidates[1:] {
			if compareGlibc(cand.glibc, best.glibc) > 0 {
				best = cand
			}
		}
	}
	return []assetRefreshSpec{
		{
			key:         "Z3_LINUX_AMD64",
			valuePrefix: "z3-" + best.ver,
			asset:       best.asset,
			extraLines:  []string{"Z3_LINUX_AMD64_GLIBC=" + best.glibc},
		},
	}, nil
}

func compareGlibc(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	if len(aParts) != glibcPartsCount || len(bParts) != glibcPartsCount {
		return strings.Compare(a, b)
	}
	for i := range glibcPartsCount {
		av, aErr := strconv.ParseInt(aParts[i], decimalBase, 64)
		bv, bErr := strconv.ParseInt(bParts[i], decimalBase, 64)
		if aErr != nil || bErr != nil {
			return strings.Compare(a, b)
		}
		if av != bv {
			if av > bv {
				return 1
			}
			return -1
		}
	}
	return 0
}

func readPreferredZ3Glibc(repoRoot string) string {
	if strings.TrimSpace(repoRoot) == "" {
		return ""
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return ""
	}
	raw, err := readRepoFile(absRoot, toolVersionsRelPath)
	if err != nil {
		return ""
	}
	_, entryMap, err := parseEnvEntries(string(raw))
	if err != nil {
		return ""
	}
	return entryMap["Z3_LINUX_AMD64_GLIBC"].Value
}

func findAsset(assets []githubAsset, name string) (githubAsset, bool) {
	for _, a := range assets {
		if a.Name == name {
			return a, true
		}
	}
	return githubAsset{}, false
}

func findMatchingSidecar(ctx context.Context, client resolvedClient, assets []githubAsset, pinnedSHA string) string {
	for _, a := range assets {
		if !IsSidecarAsset(a.Name) {
			continue
		}
		if sha, ok := strings.CutPrefix(a.Digest, "sha256:"); ok && sha == pinnedSHA {
			return a.Name
		}
		if a.BrowserDownloadURL == "" {
			continue
		}
		if sha, err := streamSHA256(ctx, client, a.BrowserDownloadURL, maxSidecarBytes, false); err == nil && sha == pinnedSHA {
			return a.Name
		}
	}
	return ""
}

type resolvedClient struct {
	httpClient    *http.Client
	githubAPIBase string
	githubBase    string
	token         string
}

func normalizeClientOptions(opts ClientOptions) resolvedClient {
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	apiBase := strings.TrimRight(strings.TrimSpace(opts.GitHubAPIBase), "/")
	if apiBase == "" {
		apiBase = defaultGitHubAPIBase
	}
	ghBase := strings.TrimRight(strings.TrimSpace(opts.GitHubBase), "/")
	if ghBase == "" {
		ghBase = defaultGitHubBase
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	return resolvedClient{
		httpClient:    client,
		githubAPIBase: apiBase,
		githubBase:    ghBase,
		token:         token,
	}
}

func fetchTargetRelease(ctx context.Context, client resolvedClient, tool toolDefinition, version string) (*githubRelease, error) {
	trimmed := strings.TrimSpace(version)
	if trimmed != "" {
		tag := tool.releaseTag(trimmed)
		return fetchReleaseByTag(ctx, client, tool.repo, tag)
	}
	if tool.latestTagPrefix != "" {
		return fetchLatestPrefixedRelease(ctx, client, tool.repo, tool.latestTagPrefix)
	}
	return fetchLatestRelease(ctx, client, tool.repo)
}

func fetchReleaseByTag(ctx context.Context, client resolvedClient, repo, tag string) (*githubRelease, error) {
	escapedTag := escapeTagPath(tag)
	endpoint := fmt.Sprintf("%s/repos/%s/releases/tags/%s", client.githubAPIBase, repo, escapedTag)
	var rel githubRelease
	if err := fetchJSON(ctx, client, endpoint, &rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func fetchLatestRelease(ctx context.Context, client resolvedClient, repo string) (*githubRelease, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", client.githubAPIBase, repo)
	var rel githubRelease
	if err := fetchJSON(ctx, client, endpoint, &rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func fetchLatestPrefixedRelease(ctx context.Context, client resolvedClient, repo, prefix string) (*githubRelease, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases?per_page=%d", client.githubAPIBase, repo, releasesPageSize)
	var releases []githubRelease
	if err := fetchJSON(ctx, client, endpoint, &releases); err != nil {
		return nil, err
	}
	for i := range releases {
		if releases[i].Draft {
			continue
		}
		if strings.HasPrefix(releases[i].TagName, prefix) {
			return &releases[i], nil
		}
	}
	return nil, fmt.Errorf("no published release found in %s with tag prefix %q", repo, prefix)
}

func resolveGitTagCommit(ctx context.Context, client resolvedClient, repo, tag string) (string, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/git/ref/tags/%s", client.githubAPIBase, repo, escapeTagPath(tag))
	var ref githubGitRef
	if err := fetchJSON(ctx, client, endpoint, &ref); err != nil {
		return "", err
	}
	if ref.Object.Type == "commit" {
		return ref.Object.SHA, nil
	}
	if ref.Object.Type == "tag" {
		tagEndpoint := fmt.Sprintf("%s/repos/%s/git/tags/%s", client.githubAPIBase, repo, url.PathEscape(ref.Object.SHA))
		var gitTag githubGitTag
		if err := fetchJSON(ctx, client, tagEndpoint, &gitTag); err != nil {
			return "", err
		}
		if gitTag.Object.Type == "commit" {
			return gitTag.Object.SHA, nil
		}
		return "", fmt.Errorf("annotated tag %s resolved to unexpected object type %q", tag, gitTag.Object.Type)
	}
	return "", fmt.Errorf("tag %s resolved to unexpected object type %q", tag, ref.Object.Type)
}

func escapeTagPath(tag string) string {
	parts := strings.Split(tag, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func fetchJSON(ctx context.Context, client resolvedClient, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "microfat-tool-pin-check")
	if client.token != "" {
		req.Header.Set("Authorization", "Bearer "+client.token)
	}

	// #nosec G704 -- endpoint is constructed from configured GitHub API base URL and validated repo/tag identifiers.
	resp, err := client.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxSidecarBytes))
		return fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, endpoint, strings.TrimSpace(string(snippet)))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBodyBytes+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > maxAPIBodyBytes {
		return fmt.Errorf("API response from %s exceeded %d byte limit", endpoint, maxAPIBodyBytes)
	}
	return json.Unmarshal(body, out)
}

func downloadAndDigestAsset(ctx context.Context, client resolvedClient, asset githubAsset) (string, error) {
	if asset.BrowserDownloadURL == "" {
		return "", fmt.Errorf("asset %q has empty browser_download_url", asset.Name)
	}
	if IsSidecarAsset(asset.Name) || IsSidecarAsset(asset.BrowserDownloadURL) {
		return "", fmt.Errorf("refusing sidecar asset %q", asset.Name)
	}
	digest, err := streamSHA256(ctx, client, asset.BrowserDownloadURL, maxAssetBytes, false)
	if err != nil {
		return "", err
	}
	if apiDigest, ok := strings.CutPrefix(asset.Digest, "sha256:"); ok && apiDigest != "" && apiDigest != digest {
		return "", fmt.Errorf("asset %q streamed SHA-256 %s disagrees with API digest %s", asset.Name, digest, apiDigest)
	}
	return digest, nil
}

func streamSHA256(ctx context.Context, client resolvedClient, downloadURL string, limitBytes int64, sendAuth bool) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "microfat-tool-pin-check")
	if sendAuth && client.token != "" {
		req.Header.Set("Authorization", "Bearer "+client.token)
	}

	// #nosec G704 -- downloadURL is obtained from GitHub release metadata or configured GitHub base.
	resp, err := client.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, downloadURL)
	}

	hasher := sha256.New()
	written, err := io.Copy(hasher, io.LimitReader(resp.Body, limitBytes+1))
	if err != nil {
		return "", err
	}
	if written > limitBytes {
		return "", fmt.Errorf("asset %s exceeded %d byte limit", downloadURL, limitBytes)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

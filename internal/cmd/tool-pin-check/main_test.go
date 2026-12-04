package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/toolpins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunStaticSuccessAndFailures(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	code := run([]string{"--root", filepath.Join("..", "..", "..")}, &stdout, &stderr)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "tool-pin-check: OK")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--root", filepath.Join(t.TempDir(), "missing")}, &stdout, &stderr)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "tool-pin-check failed")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"extra-arg"}, &stdout, &stderr)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "usage: tool-pin-check")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--verify-upstream", "--refresh", "z3"}, &stdout, &stderr)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "cannot be combined")

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--unknown-flag"}, &stdout, &stderr)
	assert.Equal(t, 1, code)
}

func TestRunWithOptionsRefreshAndVerifyUpstreamError(t *testing.T) {
	t.Parallel()

	archive := []byte("cargo-deny-test-archive")
	sum := sha256.Sum256(archive)
	digest := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/EmbarkStudios/cargo-deny/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "0.22.3",
				"assets": []map[string]any{
					{
						"name":                 "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
						"browser_download_url": "http://" + r.Host + "/amd64.tar.gz",
						"digest":               "sha256:" + digest,
					},
					{
						"name":                 "cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz",
						"browser_download_url": "http://" + r.Host + "/arm64.tar.gz",
						"digest":               "sha256:" + digest,
					},
				},
			})
		case "/amd64.tar.gz", "/arm64.tar.gz":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	opts := toolpins.ClientOptions{
		HTTPClient:    srv.Client(),
		GitHubAPIBase: srv.URL,
		GitHubBase:    srv.URL,
	}

	var stdout, stderr bytes.Buffer
	code := runWithOptions([]string{"--refresh", "cargo-deny"}, &stdout, &stderr, opts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "CARGO_DENY_LINUX_AMD64=0.22.3@"+digest)
	assert.Contains(t, stdout.String(), "CARGO_DENY_LINUX_ARM64=0.22.3@"+digest)

	stdout.Reset()
	stderr.Reset()
	code = runWithOptions([]string{"--refresh", "bad-tool"}, &stdout, &stderr, opts)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "tool-pin-check refresh error")

	stdout.Reset()
	stderr.Reset()
	root := filepath.Join("..", "..", "..")
	code = runWithOptions([]string{"--root", root, "--verify-upstream"}, &stdout, &stderr, opts)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "tool-pin-check upstream verification failed")
}

func TestRunVerifyUpstreamSuccess(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..", "..")
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".config"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "scripts"), 0o755))

	for _, rel := range []string{"renovate.json5", "scripts/install-z3.sh", "scripts/install.sh"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), data, 0o644))
	}

	payload := []byte("universal-payload")
	sum := sha256.Sum256(payload)
	hexDigest := hex.EncodeToString(sum[:])

	envData, err := os.ReadFile(filepath.Join(repoRoot, ".config", "tool-versions.env"))
	require.NoError(t, err)
	lines := strings.Split(string(envData), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if k == "HEXTRA_TARBALL_SHA256" {
			lines[i] = k + "=" + hexDigest
			continue
		}
		if k == "GOBRA_LINUX_AMD64" || k == "HOMEBREW_SOURCE" || k == "HEXTRA_SOURCE" {
			continue
		}
		if prefix, oldDigest, hasAt := strings.Cut(v, "@"); hasAt && len(oldDigest) == 64 {
			lines[i] = k + "=" + prefix + "@" + hexDigest
		}
	}
	// Sync scripts/install.sh cosign pins with updated COSIGN_LINUX_*.
	bootPath := filepath.Join(dir, "scripts", "install.sh")
	bootData, err := os.ReadFile(bootPath)
	require.NoError(t, err)
	bootStr := string(bootData)
	bootStr = strings.ReplaceAll(bootStr, "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6", hexDigest)
	bootStr = strings.ReplaceAll(bootStr, "bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334", hexDigest)
	require.NoError(t, os.WriteFile(bootPath, []byte(bootStr), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".config", "tool-versions.env"), []byte(strings.Join(lines, "\n")), 0o644))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.Contains(p, "/git/ref/tags/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": map[string]string{"type": "commit", "sha": "adf732f8d97cb8e149d4aba232a449d41cd9e38c"},
			})
		case strings.HasSuffix(p, ".tar.gz") && strings.Contains(p, "/archive/"):
			_, _ = w.Write(payload)
		case strings.HasPrefix(p, "/asset/"):
			_, _ = w.Write(payload)
		case strings.Contains(p, "/releases/tags/"):
			assetNames := []string{
				"z3-5.4.2-x64-glibc-2.43.zip",
				"verus-0.2026.11.29.f823b28-x86-linux.zip",
				"verus-0.2026.11.29.f823b28-arm64-linux.zip",
				"cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz",
				"cargo-audit-aarch64-unknown-linux-gnu-v0.23.0.tgz",
				"cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
				"cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz",
				"shellcheck-v0.12.0.linux.x86_64.tar.xz",
				"kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz",
				"elan-x86_64-unknown-linux-gnu.tar.gz",
				"cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz",
				"cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz",
				"hugo_extended_0.171.0_linux-amd64.tar.gz",
				"hugo_extended_0.171.0_linux-arm64.tar.gz",
				"gitleaks_8.30.1_linux_x64.tar.gz",
				"cdx-convert-linux-amd64",
				"cdx-convert-linux-arm64",
				"cosign-linux-amd64",
				"cosign-linux-arm64",
			}
			assets := make([]map[string]any, 0, len(assetNames))
			for _, name := range assetNames {
				assets = append(assets, map[string]any{
					"name":                 name,
					"browser_download_url": "http://" + r.Host + "/asset/" + name,
					"digest":               "sha256:" + hexDigest,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "ok",
				"assets":   assets,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	opts := toolpins.ClientOptions{
		HTTPClient:    srv.Client(),
		GitHubAPIBase: srv.URL,
		GitHubBase:    srv.URL,
	}
	var stdout, stderr bytes.Buffer
	code := runWithOptions([]string{"--root", dir, "--verify-upstream"}, &stdout, &stderr, opts)
	assert.Equal(t, 0, code, "stderr: %s", stderr.String())
	assert.Contains(t, stdout.String(), "21 upstream release pins verified")
}

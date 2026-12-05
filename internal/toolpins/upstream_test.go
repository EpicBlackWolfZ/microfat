package toolpins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testJSONObjectKey   = "object"
	testJSONTypeKey     = "type"
	testJSONSHAKey      = "sha"
	testCargoDenyAMD64  = "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz"
	testShellcheckVer   = "v0.12.0"
	testShellcheckAsset = "shellcheck-v0.12.0.linux.x86_64.tar.xz"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type fakeAsset struct {
	name      string
	body      []byte
	apiDigest string
}

type fakeRelease struct {
	tag        string
	draft      bool
	prerelease bool
	assets     []fakeAsset
}

type fakeUpstreamServer struct {
	server        *httptest.Server
	mu            sync.RWMutex
	releasesByTag map[string]fakeRelease
	latestByRepo  map[string]fakeRelease
	listByRepo    map[string][]fakeRelease
	tagCommit     map[string]string
	annotatedTag  map[string]string
	tarballs      map[string][]byte
	seenAuth      []string
}

func newFakeUpstreamServer(t *testing.T) *fakeUpstreamServer {
	t.Helper()
	f := &fakeUpstreamServer{
		releasesByTag: make(map[string]fakeRelease),
		latestByRepo:  make(map[string]fakeRelease),
		listByRepo:    make(map[string][]fakeRelease),
		tagCommit:     make(map[string]string),
		annotatedTag:  make(map[string]string),
		tarballs:      make(map[string][]byte),
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeUpstreamServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	if auth := r.Header.Get("Authorization"); auth != "" {
		f.seenAuth = append(f.seenAuth, auth)
	}
	f.mu.Unlock()

	f.mu.RLock()
	defer f.mu.RUnlock()

	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/download/"):
		rest := strings.TrimPrefix(p, "/download/")
		for _, rel := range f.releasesByTag {
			for _, a := range rel.assets {
				if rest == rel.tag+"/"+a.name {
					_, _ = w.Write(a.body)
					return
				}
			}
		}
		for _, rel := range f.latestByRepo {
			for _, a := range rel.assets {
				if rest == rel.tag+"/"+a.name {
					_, _ = w.Write(a.body)
					return
				}
			}
		}
		http.NotFound(w, r)
	case strings.HasPrefix(p, "/repos/"):
		f.handleRepoAPI(w, r, strings.TrimPrefix(p, "/repos/"))
	case strings.HasSuffix(p, ".tar.gz"):
		if body, ok := f.tarballs[p]; ok {
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeUpstreamServer) handleRepoAPI(w http.ResponseWriter, _ *http.Request, rest string) {
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 3 {
		http.NotFound(w, nil)
		return
	}
	repo := parts[0] + "/" + parts[1]
	tail := parts[2]

	switch {
	case tail == "releases/latest":
		rel, ok := f.latestByRepo[repo]
		if !ok {
			http.NotFound(w, nil)
			return
		}
		f.writeReleaseJSON(w, rel)
	case tail == "releases":
		rels := f.listByRepo[repo]
		out := make([]githubRelease, 0, len(rels))
		for _, rel := range rels {
			out = append(out, f.toGitHubRelease(rel))
		}
		_ = json.NewEncoder(w).Encode(out)
	case strings.HasPrefix(tail, "releases/tags/"):
		tag := strings.TrimPrefix(tail, "releases/tags/")
		rel, ok := f.releasesByTag[repo+":"+tag]
		if !ok {
			http.NotFound(w, nil)
			return
		}
		f.writeReleaseJSON(w, rel)
	case strings.HasPrefix(tail, "git/ref/tags/"):
		tag := strings.TrimPrefix(tail, "git/ref/tags/")
		if tagSHA, ok := f.annotatedTag[repo+":"+tag]; ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				testJSONObjectKey: map[string]string{testJSONTypeKey: "tag", testJSONSHAKey: tagSHA},
			})
			return
		}
		if commitSHA, ok := f.tagCommit[repo+":"+tag]; ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				testJSONObjectKey: map[string]string{testJSONTypeKey: "commit", testJSONSHAKey: commitSHA},
			})
			return
		}
		http.NotFound(w, nil)
	case strings.HasPrefix(tail, "git/tags/"):
		tagSHA := strings.TrimPrefix(tail, "git/tags/")
		if commitSHA, ok := f.tagCommit[repo+":tagobj:"+tagSHA]; ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				testJSONObjectKey: map[string]string{testJSONTypeKey: "commit", testJSONSHAKey: commitSHA},
			})
			return
		}
		http.NotFound(w, nil)
	default:
		http.NotFound(w, nil)
	}
}

func (f *fakeUpstreamServer) toGitHubRelease(rel fakeRelease) githubRelease {
	assets := make([]githubAsset, 0, len(rel.assets))
	for _, a := range rel.assets {
		assets = append(assets, githubAsset{
			Name:               a.name,
			BrowserDownloadURL: fmt.Sprintf("%s/download/%s/%s", f.server.URL, rel.tag, a.name),
			Digest:             a.apiDigest,
		})
	}
	return githubRelease{
		TagName:    rel.tag,
		Draft:      rel.draft,
		Prerelease: rel.prerelease,
		Assets:     assets,
	}
}

func (f *fakeUpstreamServer) writeReleaseJSON(w http.ResponseWriter, rel fakeRelease) {
	_ = json.NewEncoder(w).Encode(f.toGitHubRelease(rel))
}

func populateFullFakeRepo(t *testing.T, f *fakeUpstreamServer) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".config"), 0o755))

	type assetContent struct {
		name string
		data []byte
	}
	register := func(repo, tag string, items ...assetContent) map[string]string {
		digests := make(map[string]string, len(items))
		assets := make([]fakeAsset, 0, len(items))
		for _, it := range items {
			d := sha256Hex(it.data)
			digests[it.name] = d
			assets = append(assets, fakeAsset{
				name:      it.name,
				body:      it.data,
				apiDigest: "sha256:" + d,
			})
		}
		rel := fakeRelease{tag: tag, assets: assets}
		f.releasesByTag[repo+":"+tag] = rel
		f.latestByRepo[repo] = rel
		return digests
	}

	z3 := register("Z3Prover/z3", "z3-5.4.2",
		assetContent{"z3-5.4.2-x64-glibc-2.39.zip", []byte("z3-239")},
		assetContent{"z3-5.4.2-x64-glibc-2.43.zip", []byte("z3-243")},
	)
	verus := register("verus-lang/verus", "release/0.2026.11.29.f823b28",
		assetContent{"verus-0.2026.11.29.f823b28-x86-linux.zip", []byte("verus-x86")},
		assetContent{"verus-0.2026.11.29.f823b28-arm64-linux.zip", []byte("verus-arm64")},
	)
	f.listByRepo["verus-lang/verus"] = []fakeRelease{
		{tag: "draft-tag", draft: true},
		f.releasesByTag["verus-lang/verus:release/0.2026.11.29.f823b28"],
	}
	audit := register("rustsec/rustsec", "cargo-audit/v0.23.0",
		assetContent{"cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz", []byte("audit-x86")},
		assetContent{"cargo-audit-aarch64-unknown-linux-gnu-v0.23.0.tgz", []byte("audit-arm64")},
	)
	f.listByRepo["rustsec/rustsec"] = []fakeRelease{
		{tag: "rustsec/v0.30.0"},
		f.releasesByTag["rustsec/rustsec:cargo-audit/v0.23.0"],
	}
	deny := register("EmbarkStudios/cargo-deny", "0.22.3",
		assetContent{testCargoDenyAMD64, []byte("deny-x86")},
		assetContent{"cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz", []byte("deny-arm64")},
		assetContent{testCargoDenyAMD64 + ".sha256", []byte("fake-sidecar-file\n")},
	)
	sc := register("koalaman/shellcheck", testShellcheckVer,
		assetContent{testShellcheckAsset, []byte("shellcheck")},
	)
	kani := register("model-checking/kani", "kani-0.68.0",
		assetContent{"kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz", []byte("kani")},
	)
	elan := register("leanprover/elan", "v4.5.0",
		assetContent{"elan-x86_64-unknown-linux-gnu.tar.gz", []byte("elan")},
	)
	cov := register("taiki-e/cargo-llvm-cov", "v0.9.2",
		assetContent{"cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz", []byte("cov-x86")},
		assetContent{"cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz", []byte("cov-arm64")},
	)
	hugo := register("gohugoio/hugo", "v0.171.0",
		assetContent{"hugo_extended_0.171.0_linux-amd64.tar.gz", []byte("hugo-amd64")},
		assetContent{"hugo_extended_0.171.0_linux-arm64.tar.gz", []byte("hugo-arm64")},
	)
	gitleaks := register("gitleaks/gitleaks", "v8.30.1",
		assetContent{"gitleaks_8.30.1_linux_x64.tar.gz", []byte("gitleaks")},
	)
	cdx := register("cdxgen/cdxgen", "v13.9.0",
		assetContent{"cdx-convert-linux-amd64", []byte("cdx-amd64")},
		assetContent{"cdx-convert-linux-arm64", []byte("cdx-arm64")},
	)
	cosign := register("sigstore/cosign", "v3.1.6",
		assetContent{"cosign-linux-amd64", []byte("cosign-amd64")},
		assetContent{"cosign-linux-arm64", []byte("cosign-arm64")},
	)

	hextraCommit := "adf732f8d97cb8e149d4aba232a449d41cd9e38c"
	hextraTarball := []byte("hextra-tarball-bytes")
	hextraTarballSHA := sha256Hex(hextraTarball)
	f.latestByRepo["imfing/hextra"] = fakeRelease{tag: "v0.13.0"}
	f.annotatedTag["imfing/hextra:v0.13.0"] = "tagobjsha1111"
	f.tagCommit["imfing/hextra:tagobj:tagobjsha1111"] = hextraCommit
	f.tarballs["/imfing/hextra/archive/"+hextraCommit+".tar.gz"] = hextraTarball

	envContent := strings.Join([]string{
		"SHELLCHECK_LINUX_AMD64=v0.12.0@" + sc[testShellcheckAsset],
		"GITLEAKS_LINUX_AMD64=v8.30.1@" + gitleaks["gitleaks_8.30.1_linux_x64.tar.gz"],
		"CDXGEN_LINUX_AMD64=v13.9.0@" + cdx["cdx-convert-linux-amd64"],
		"CDXGEN_LINUX_ARM64=v13.9.0@" + cdx["cdx-convert-linux-arm64"],
		"COSIGN_LINUX_AMD64=v3.1.6@" + cosign["cosign-linux-amd64"],
		"COSIGN_LINUX_ARM64=v3.1.6@" + cosign["cosign-linux-arm64"],
		"Z3_LINUX_AMD64=z3-5.4.2@" + z3["z3-5.4.2-x64-glibc-2.43.zip"],
		"Z3_LINUX_AMD64_GLIBC=2.43",
		"KANI_LINUX_AMD64=kani-0.68.0@" + kani["kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz"],
		"ELAN_LINUX_AMD64=v4.5.0@" + elan["elan-x86_64-unknown-linux-gnu.tar.gz"],
		"VERUS_LINUX_AMD64=v0.2026.11.29.f823b28@" + verus["verus-0.2026.11.29.f823b28-x86-linux.zip"],
		"VERUS_LINUX_ARM64=v0.2026.11.29.f823b28@" + verus["verus-0.2026.11.29.f823b28-arm64-linux.zip"],
		"CARGO_LLVM_COV_LINUX_AMD64=v0.9.2@" + cov["cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz"],
		"CARGO_LLVM_COV_LINUX_ARM64=v0.9.2@" + cov["cargo-llvm-cov-aarch64-unknown-linux-musl.tar.gz"],
		"CARGO_AUDIT_LINUX_AMD64=v0.23.0@" + audit["cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz"],
		"CARGO_AUDIT_LINUX_ARM64=v0.23.0@" + audit["cargo-audit-aarch64-unknown-linux-gnu-v0.23.0.tgz"],
		"CARGO_DENY_LINUX_AMD64=0.22.3@" + deny[testCargoDenyAMD64],
		"CARGO_DENY_LINUX_ARM64=0.22.3@" + deny["cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz"],
		"HUGO_LINUX_AMD64=v0.171.0@" + hugo["hugo_extended_0.171.0_linux-amd64.tar.gz"],
		"HUGO_LINUX_ARM64=v0.171.0@" + hugo["hugo_extended_0.171.0_linux-arm64.tar.gz"],
		"HEXTRA_SOURCE=v0.13.0@" + hextraCommit,
		"HEXTRA_TARBALL_SHA256=" + hextraTarballSHA,
	}, "\n") + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, toolVersionsRelPath), []byte(envContent), 0o644))
	return dir
}

func TestVerifyUpstreamAndRefreshAllTools(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	dir := populateFullFakeRepo(t, f)

	opts := ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
		Token:         "test-secret-token",
	}

	results, err := VerifyUpstream(context.Background(), dir, opts)
	require.NoError(t, err)
	assert.Len(t, results, 21)

	f.mu.RLock()
	assert.NotEmpty(t, f.seenAuth)
	assert.Equal(t, "Bearer test-secret-token", f.seenAuth[0])
	f.mu.RUnlock()

	for _, tool := range SupportedToolNames() {
		t.Run("refresh_"+tool, func(t *testing.T) {
			t.Parallel()
			out, refreshErr := RefreshTool(context.Background(), dir, tool, "", opts)
			require.NoError(t, refreshErr)
			assert.Contains(t, out, "# renovate:")
			assert.NotContains(t, out, ".sha256")
		})
	}
}

func TestVerifyUpstreamRejectsSidecarDigestAndMismatches(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	dir := populateFullFakeRepo(t, f)
	opts := ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
	}

	sidecarBody := []byte("fake-sidecar-file\n")
	sidecarDigest := sha256Hex(sidecarBody)
	envPath := filepath.Join(dir, toolVersionsRelPath)
	raw, err := os.ReadFile(envPath)
	require.NoError(t, err)
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "CARGO_DENY_LINUX_AMD64=") {
			lines[i] = "CARGO_DENY_LINUX_AMD64=0.22.3@" + sidecarDigest
		}
	}
	require.NoError(t, os.WriteFile(envPath, []byte(strings.Join(lines, "\n")), 0o644))

	_, err = VerifyUpstream(context.Background(), dir, opts)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "matches sidecar asset")
	assert.Contains(t, err.Error(), "cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz.sha256")
}

func TestIsSidecarAssetAndHelpers(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"foo.tar.gz.sha256",
		"foo.sha512",
		"foo.sigstore.json",
		"checksums.txt",
		"foo.asc",
		"foo.sig?token=123",
	} {
		assert.True(t, IsSidecarAsset(s), "expected sidecar for %s", s)
	}
	for _, s := range []string{
		"cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
		"z3-5.4.2-x64-glibc-2.43.zip",
		"cosign-linux-amd64",
	} {
		assert.False(t, IsSidecarAsset(s), "unexpected sidecar for %s", s)
	}

	assert.Positive(t, compareGlibc("2.43", "2.39"))
	assert.Negative(t, compareGlibc("2.39", "2.43"))
	assert.Equal(t, 0, compareGlibc("2.43", "2.43"))
}

func TestRefreshToolErrorsAndVersionOverride(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	dir := populateFullFakeRepo(t, f)
	opts := ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
	}

	_, err := RefreshTool(context.Background(), dir, "", "", opts)
	require.Error(t, err)

	_, err = RefreshTool(context.Background(), dir, "unknown-tool", "", opts)
	require.ErrorContains(t, err, "unsupported tool")

	out, err := RefreshTool(context.Background(), dir, "z3", "5.4.2", opts)
	require.NoError(t, err)
	assert.Contains(t, out, "Z3_LINUX_AMD64=z3-5.4.2@")
	assert.Contains(t, out, "Z3_LINUX_AMD64_GLIBC=2.43")

	outHextra, err := RefreshTool(context.Background(), dir, "hextra", "0.13.0", opts)
	require.NoError(t, err)
	assert.Contains(t, outHextra, "HEXTRA_SOURCE=v0.13.0@adf732f8d97cb8e149d4aba232a449d41cd9e38c")
}

func TestStreamSHA256RejectsOversizedAndHTTPError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("a", 128)))
		case "/err":
			http.Error(w, "boom", http.StatusBadGateway)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	t.Cleanup(srv.Close)

	client := normalizeClientOptions(ClientOptions{HTTPClient: srv.Client(), GitHubAPIBase: srv.URL, GitHubBase: srv.URL})
	_, err := streamSHA256(context.Background(), client, srv.URL+"/big", 64, false)
	require.ErrorContains(t, err, "exceeded 64 byte limit")

	_, err = streamSHA256(context.Background(), client, srv.URL+"/err", 64, false)
	require.ErrorContains(t, err, "HTTP 502")
}

func TestUpstreamErrorPathsAndEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("missing_and_mismatched_pins", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{
			HTTPClient:    f.server.Client(),
			GitHubAPIBase: f.server.URL,
			GitHubBase:    f.server.URL,
		}

		// Corrupt HEXTRA_SOURCE commit and HEXTRA_TARBALL_SHA256.
		envPath := filepath.Join(dir, toolVersionsRelPath)
		raw, err := os.ReadFile(envPath)
		require.NoError(t, err)
		bad := strings.Replace(string(raw), "HEXTRA_SOURCE=v0.13.0@adf732f8d97cb8e149d4aba232a449d41cd9e38c",
			"HEXTRA_SOURCE=v0.13.0@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 1)
		// Also swap CARGO_DENY_LINUX_ARM64 version to trigger paired mismatch.
		bad = strings.Replace(bad, "CARGO_DENY_LINUX_ARM64=0.22.3@", "CARGO_DENY_LINUX_ARM64=0.22.1@", 1)
		// Also use wrong digest for Z3 (non-sidecar mismatch).
		bad = strings.Replace(bad, "Z3_LINUX_AMD64=z3-5.4.2@", "Z3_LINUX_AMD64=z3-5.4.2@"+strings.Repeat("a", 64)+"#", 1)
		require.NoError(t, os.WriteFile(envPath, []byte(bad), 0o644))

		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HEXTRA_SOURCE commit mismatch")
		assert.Contains(t, err.Error(), "version mismatch between CARGO_DENY_LINUX_AMD64")
		assert.Contains(t, err.Error(), "digest mismatch")
	})

	t.Run("hextra_lightweight_tag_and_tarball_mismatch", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		delete(f.annotatedTag, "imfing/hextra:v0.13.0")
		f.tagCommit["imfing/hextra:v0.13.0"] = "adf732f8d97cb8e149d4aba232a449d41cd9e38c"

		envPath := filepath.Join(dir, toolVersionsRelPath)
		raw, err := os.ReadFile(envPath)
		require.NoError(t, err)
		bad := strings.Replace(string(raw), "HEXTRA_TARBALL_SHA256=", "HEXTRA_TARBALL_SHA256="+strings.Repeat("b", 64)+"#", 1)
		require.NoError(t, os.WriteFile(envPath, []byte(bad), 0o644))

		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}
		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HEXTRA_TARBALL_SHA256 mismatch")
	})

	t.Run("sidecar_via_api_digest_and_refresh_edge_cases", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		// No preferred glibc -> selectZ3RefreshAssets picks highest (2.43).
		out, err := RefreshTool(context.Background(), "", "z3", "", opts)
		require.NoError(t, err)
		assert.Contains(t, out, "Z3_LINUX_AMD64_GLIBC=2.43")

		// Missing z3 asset in release.
		f.releasesByTag["Z3Prover/z3:z3-5.4.2"] = fakeRelease{tag: "z3-5.4.2"}
		_, err = RefreshTool(context.Background(), dir, "z3", "5.4.2", opts)
		require.ErrorContains(t, err, "no z3-*-x64-glibc-*.zip asset found")

		// Prefixed release not found.
		f.listByRepo["verus-lang/verus"] = []fakeRelease{{tag: "other/1.0"}}
		_, err = RefreshTool(context.Background(), dir, "verus", "", opts)
		require.ErrorContains(t, err, "no published release found")

		// Bad release tag prefix on Verus / cargo-audit.
		f.releasesByTag["verus-lang/verus:release/bad"] = fakeRelease{tag: "badtag"}
		_, err = RefreshTool(context.Background(), dir, "verus", "bad", opts)
		require.ErrorContains(t, err, "unexpected Verus release tag")

		f.releasesByTag["rustsec/rustsec:cargo-audit/bad"] = fakeRelease{tag: "badtag"}
		_, err = RefreshTool(context.Background(), dir, "cargo-audit", "bad", opts)
		require.ErrorContains(t, err, "unexpected cargo-audit release tag")
	})

	t.Run("download_and_digest_errors_and_fetch_json_errors", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/huge":
				_, _ = w.Write([]byte(strings.Repeat("x", 1024)))
			case "/badjson":
				_, _ = w.Write([]byte("{bad"))
			case "/fail":
				http.Error(w, "nope", http.StatusInternalServerError)
			default:
				_, _ = w.Write([]byte("payload"))
			}
		}))
		t.Cleanup(srv.Close)

		client := normalizeClientOptions(ClientOptions{HTTPClient: srv.Client(), GitHubAPIBase: srv.URL, GitHubBase: srv.URL, Token: "tok"})
		_, err := downloadAndDigestAsset(context.Background(), client, githubAsset{Name: "x"})
		require.ErrorContains(t, err, "empty browser_download_url")

		_, err = downloadAndDigestAsset(context.Background(), client, githubAsset{
			Name:               "x.sha256",
			BrowserDownloadURL: srv.URL + "/ok",
		})
		require.ErrorContains(t, err, "refusing sidecar asset")

		_, err = downloadAndDigestAsset(context.Background(), client, githubAsset{
			Name:               "x.tar.gz",
			BrowserDownloadURL: srv.URL + "/ok",
			Digest:             "sha256:" + strings.Repeat("0", sha256HexLen),
		})
		require.ErrorContains(t, err, "disagrees with API digest")

		var dst map[string]any
		err = fetchJSON(context.Background(), client, srv.URL+"/fail", &dst)
		require.ErrorContains(t, err, "HTTP 500")
		err = fetchJSON(context.Background(), client, srv.URL+"/badjson", &dst)
		require.Error(t, err)
	})

	t.Run("missing_assets_and_sidecar_via_api_digest", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		// Sidecar matched via API Digest without downloading sidecar body.
		sidecarSHA := strings.Repeat("c", sha256HexLen)
		f.releasesByTag["EmbarkStudios/cargo-deny:0.22.3"] = fakeRelease{
			tag: "0.22.3",
			assets: []fakeAsset{
				{name: testCargoDenyAMD64, body: []byte("real-amd64")},
				{name: "cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz", body: []byte("real-arm64")},
				{name: "cargo-deny-0.22.3.tar.gz.sha256", apiDigest: "sha256:" + sidecarSHA},
			},
		}
		envPath := filepath.Join(dir, toolVersionsRelPath)
		raw, err := os.ReadFile(envPath)
		require.NoError(t, err)
		updated := strings.Replace(string(raw),
			"CARGO_DENY_LINUX_AMD64=0.22.3@"+sha256Hex([]byte("deny-x86")),
			"CARGO_DENY_LINUX_AMD64=0.22.3@"+sidecarSHA, 1)
		require.NoError(t, os.WriteFile(envPath, []byte(updated), 0o644))

		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "matches sidecar asset \"cargo-deny-0.22.3.tar.gz.sha256\"")

		// Missing assets in refresh.
		f.latestByRepo["koalaman/shellcheck"] = fakeRelease{tag: testShellcheckVer}
		_, err = RefreshTool(context.Background(), dir, "shellcheck", "", opts)
		require.ErrorContains(t, err, "not found in release")

		f.latestByRepo["EmbarkStudios/cargo-deny"] = fakeRelease{tag: "0.22.3"}
		_, err = RefreshTool(context.Background(), dir, "cargo-deny", "", opts)
		require.ErrorContains(t, err, "not found in release")

		f.latestByRepo["EmbarkStudios/cargo-deny"] = fakeRelease{
			tag:    "0.22.3",
			assets: []fakeAsset{{name: testCargoDenyAMD64, body: []byte("ok")}},
		}
		_, err = RefreshTool(context.Background(), dir, "cargo-deny", "", opts)
		require.ErrorContains(t, err, "CARGO_DENY_LINUX_ARM64")

		// Missing asset during verifyReleaseTool.
		f.releasesByTag["koalaman/shellcheck:v0.12.0"] = fakeRelease{tag: testShellcheckVer}
		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.ErrorContains(t, err, "SHELLCHECK_LINUX_AMD64: asset")
	})

	t.Run("hextra_errors_and_empty_env_helpers", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		_, err := verifyHextra(context.Background(), normalizeClientOptions(opts), map[string]envEntry{})
		require.ErrorContains(t, err, "missing HEXTRA_SOURCE")

		_, err = verifyHextra(context.Background(), normalizeClientOptions(opts), map[string]envEntry{
			"HEXTRA_SOURCE": {Value: "v0.13.0@abc"},
		})
		require.ErrorContains(t, err, "missing HEXTRA_TARBALL_SHA256")

		_, err = singleArchiveSpec(map[string]envEntry{}, "SHELLCHECK_LINUX_AMD64", func(s string) string { return s })
		require.ErrorContains(t, err, "missing SHELLCHECK_LINUX_AMD64")

		_, err = pairedArchiveSpecs(map[string]envEntry{}, "A", "B", func(s string) (string, string) { return s, s })
		require.ErrorContains(t, err, "missing A")

		_, err = pairedArchiveSpecs(map[string]envEntry{"A": {Value: "1@abc"}}, "A", "B", func(s string) (string, string) { return s, s })
		require.ErrorContains(t, err, "missing B")

		delete(f.latestByRepo, "imfing/hextra")
		_, err = RefreshTool(context.Background(), dir, "hextra", "", opts)
		require.ErrorContains(t, err, "HTTP 404")

		def := normalizeClientOptions(ClientOptions{})
		assert.Equal(t, defaultGitHubAPIBase, def.githubAPIBase)
		assert.Equal(t, defaultGitHubBase, def.githubBase)
		assert.NotNil(t, def.httpClient)

		assert.Equal(t, "", readPreferredZ3Glibc(filepath.Join(t.TempDir(), "missing")))
	})

	t.Run("sidecar_streaming_fallback_and_git_tag_errors", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		// Sidecar asset WITHOUT apiDigest -> forces findMatchingSidecar to stream the sidecar URL.
		sidecarBody := []byte("streamed-sidecar-bytes")
		sidecarSHA := sha256Hex(sidecarBody)
		f.releasesByTag["EmbarkStudios/cargo-deny:0.22.3"] = fakeRelease{
			tag: "0.22.3",
			assets: []fakeAsset{
				{name: testCargoDenyAMD64, body: []byte("real-amd64")},
				{name: "cargo-deny-0.22.3-aarch64-unknown-linux-musl.tar.gz", body: []byte("real-arm64")},
				{name: "checksums.txt", body: sidecarBody},
			},
		}
		envPath := filepath.Join(dir, toolVersionsRelPath)
		raw, err := os.ReadFile(envPath)
		require.NoError(t, err)
		updated := strings.Replace(string(raw),
			"CARGO_DENY_LINUX_AMD64=0.22.3@"+sha256Hex([]byte("deny-x86")),
			"CARGO_DENY_LINUX_AMD64=0.22.3@"+sidecarSHA, 1)
		require.NoError(t, os.WriteFile(envPath, []byte(updated), 0o644))

		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "matches sidecar asset \"checksums.txt\"")

		// VerifyUpstream missing env file.
		_, err = VerifyUpstream(context.Background(), t.TempDir(), opts)
		require.Error(t, err)

		// Annotated tag pointing to non-commit & direct ref pointing to tree.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.Path, "/git/ref/tags/tree"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					testJSONObjectKey: map[string]string{testJSONTypeKey: "tree", testJSONSHAKey: "1234"},
				})
			case strings.Contains(r.URL.Path, "/git/ref/tags/ann"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					testJSONObjectKey: map[string]string{testJSONTypeKey: "tag", testJSONSHAKey: "tag1"},
				})
			case strings.Contains(r.URL.Path, "/git/tags/tag1"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					testJSONObjectKey: map[string]string{testJSONTypeKey: "tree", testJSONSHAKey: "5678"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		rc := normalizeClientOptions(ClientOptions{HTTPClient: srv.Client(), GitHubAPIBase: srv.URL, GitHubBase: srv.URL})
		_, err = resolveGitTagCommit(context.Background(), rc, "imfing/hextra", "tree")
		require.ErrorContains(t, err, "unexpected object type \"tree\"")
		_, err = resolveGitTagCommit(context.Background(), rc, "imfing/hextra", "ann")
		require.ErrorContains(t, err, "annotated tag ann resolved to unexpected object type \"tree\"")

		// Verify annotated tag object lookup HTTP error and fetchReleaseByTag error.
		_, err = resolveGitTagCommit(context.Background(), rc, "imfing/hextra", "missing")
		require.ErrorContains(t, err, "HTTP 404")
		_, err = fetchReleaseByTag(context.Background(), rc, "imfing/hextra", "missing")
		require.ErrorContains(t, err, "HTTP 404")

		// streamSHA256 invalid URL error and fetchJSON invalid URL error.
		_, err = streamSHA256(context.Background(), rc, "://bad-url", maxAssetBytes, false)
		require.Error(t, err)
		var dummy any
		err = fetchJSON(context.Background(), rc, "://bad-url", &dummy)
		require.Error(t, err)

		// compareGlibc fallback branches and z3 missing pins.
		assert.Negative(t, compareGlibc("2.39", "invalid"))
		assert.Positive(t, compareGlibc("invalid", "2.39"))
		assert.Negative(t, compareGlibc("2.39", "2.40.1"))
		assert.Positive(t, compareGlibc("3.0", "2.43"))

		_, err = supportedTools[0].assetsForPin(map[string]envEntry{})
		require.ErrorContains(t, err, "missing Z3_LINUX_AMD64")
		_, err = supportedTools[0].assetsForPin(map[string]envEntry{"Z3_LINUX_AMD64": {Value: "z3-5.4.2@abc"}})
		require.ErrorContains(t, err, "missing Z3_LINUX_AMD64_GLIBC")

		// RefreshTool rejecting sidecar browser_download_url.
		f.latestByRepo["koalaman/shellcheck"] = fakeRelease{
			tag: testShellcheckVer,
			assets: []fakeAsset{
				{name: testShellcheckAsset, body: []byte("ok")},
			},
		}
		f.releasesByTag["koalaman/shellcheck:v0.12.0"] = fakeRelease{
			tag: testShellcheckVer,
			assets: []fakeAsset{
				{name: testShellcheckAsset, body: []byte("ok")},
			},
		}
		// Refresh with custom server returning a sidecar URL for an archive name.
		sidecarURLSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: testShellcheckVer,
				Assets: []githubAsset{
					{
						Name:               testShellcheckAsset,
						BrowserDownloadURL: "https://example.invalid/shellcheck.tar.xz.sha256",
					},
				},
			})
		}))
		t.Cleanup(sidecarURLSrv.Close)
		scOpts := ClientOptions{HTTPClient: sidecarURLSrv.Client(), GitHubAPIBase: sidecarURLSrv.URL, GitHubBase: sidecarURLSrv.URL}
		_, err = RefreshTool(context.Background(), dir, "shellcheck", "", scOpts)
		require.ErrorContains(t, err, "refusing sidecar asset")
		_, err = verifyReleaseTool(context.Background(), normalizeClientOptions(scOpts), supportedTools[4], map[string]envEntry{
			"SHELLCHECK_LINUX_AMD64": {Value: "v0.12.0@" + strings.Repeat("a", sha256HexLen)},
		})
		require.ErrorContains(t, err, "points to a sidecar asset")

		// VerifyUpstream invalid env syntax and refreshHextra tarball error.
		badDir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(badDir, ".config"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(badDir, toolVersionsRelPath), []byte("BROKEN\n"), 0o644))
		_, err = VerifyUpstream(context.Background(), badDir, opts)
		require.ErrorContains(t, err, "invalid assignment line")

		delete(f.tarballs, "/imfing/hextra/archive/adf732f8d97cb8e149d4aba232a449d41cd9e38c.tar.gz")
		_, err = RefreshTool(context.Background(), dir, "hextra", testShellcheckVer[:1]+"0.13.0", opts)
		require.ErrorContains(t, err, "HTTP 404")
	})
}

func TestSelectZ3RefreshAssetsHonorsPreferredGlibcRegardlessOfOrder(t *testing.T) {
	t.Parallel()
	f := newFakeUpstreamServer(t)
	dir := populateFullFakeRepo(t, f)
	f.releasesByTag["Z3Prover/z3:z3-5.5.0"] = fakeRelease{
		tag: "z3-5.5.0",
		assets: []fakeAsset{
			{name: "z3-5.5.0-x64-glibc-2.43.zip", body: []byte("z3-243")},
			{name: "z3-5.5.0-x64-glibc-2.45.zip", body: []byte("z3-245")},
		},
	}
	opts := ClientOptions{
		HTTPClient:    f.server.Client(),
		GitHubAPIBase: f.server.URL,
		GitHubBase:    f.server.URL,
	}
	out, err := RefreshTool(context.Background(), dir, "z3", "5.5.0", opts)
	require.NoError(t, err)
	assert.Contains(t, out, "Z3_LINUX_AMD64_GLIBC=2.43")
}

func TestUpstreamAdditionalEdgeAndTransportErrors(t *testing.T) {
	t.Parallel()

	t.Run("refresh_and_verify_transport_and_asset_failures", func(t *testing.T) {
		t.Parallel()
		f := newFakeUpstreamServer(t)
		dir := populateFullFakeRepo(t, f)
		opts := ClientOptions{HTTPClient: f.server.Client(), GitHubAPIBase: f.server.URL, GitHubBase: f.server.URL}

		// Non-matching asset skipped by selectZ3RefreshAssets + compareGlibc non-numeric 2-part branch.
		f.releasesByTag["Z3Prover/z3:z3-5.6.0"] = fakeRelease{
			tag: "z3-5.6.0",
			assets: []fakeAsset{
				{name: "z3-5.6.0-x64-win.zip", body: []byte("win")},
				{name: "z3-5.6.0-x64-glibc-2.43.zip", body: []byte("z3-243")},
			},
		}
		out, err := RefreshTool(context.Background(), dir, "z3", "5.6.0", opts)
		require.NoError(t, err)
		assert.Contains(t, out, "Z3_LINUX_AMD64=z3-5.6.0@")
		assert.Greater(t, compareGlibc("2.x", "2.43"), 0)

		// readPreferredZ3Glibc returns empty on malformed env file.
		badRoot := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(badRoot, ".config"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(badRoot, toolVersionsRelPath), []byte("BROKEN\n"), 0o644))
		assert.Equal(t, "", readPreferredZ3Glibc(badRoot))

		// RefreshTool download failure when asset URL is unreachable / 404.
		brokenAssetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/releases/latest") {
				_ = json.NewEncoder(w).Encode(githubRelease{
					TagName: testShellcheckVer,
					Assets: []githubAsset{{
						Name:               testShellcheckAsset,
						BrowserDownloadURL: "http://" + r.Host + "/missing-asset",
					}},
				})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(brokenAssetSrv.Close)
		brokenOpts := ClientOptions{
			HTTPClient:    brokenAssetSrv.Client(),
			GitHubAPIBase: brokenAssetSrv.URL,
			GitHubBase:    brokenAssetSrv.URL,
		}
		_, err = RefreshTool(context.Background(), dir, "shellcheck", "", brokenOpts)
		require.ErrorContains(t, err, "HTTP 404")

		// verifyReleaseTool fetchReleaseByTag error, sidecar assetName guard, and download failure.
		delete(f.releasesByTag, "koalaman/shellcheck:v0.12.0")
		_, err = VerifyUpstream(context.Background(), dir, opts)
		require.ErrorContains(t, err, "HTTP 404")

		sidecarPinTool := toolDefinition{
			name:       "synthetic",
			repo:       "org/repo",
			releaseTag: identityTag,
			assetsForPin: func(_ map[string]envEntry) ([]assetSpec, error) {
				return []assetSpec{{key: "SYNTH", assetName: "foo.sha256", pinnedVal: strings.Repeat("a", sha256HexLen)}}, nil
			},
		}
		f.releasesByTag["org/repo:"] = fakeRelease{tag: "v1"}
		_, err = verifyReleaseTool(context.Background(), normalizeClientOptions(opts), sidecarPinTool, map[string]envEntry{})
		require.ErrorContains(t, err, "sidecar asset \"foo.sha256\" is forbidden")

		// Broken tagBrokenSrv for /releases/tags/... -> return release pointing to /missing-asset.
		tagBrokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/releases/tags/") {
				_ = json.NewEncoder(w).Encode(githubRelease{
					TagName: testShellcheckVer,
					Assets: []githubAsset{{
						Name:               testShellcheckAsset,
						BrowserDownloadURL: "http://" + r.Host + "/missing-asset",
					}},
				})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(tagBrokenSrv.Close)
		_, err = verifyReleaseTool(
			context.Background(),
			normalizeClientOptions(ClientOptions{HTTPClient: tagBrokenSrv.Client(), GitHubAPIBase: tagBrokenSrv.URL, GitHubBase: tagBrokenSrv.URL}),
			supportedTools[4],
			map[string]envEntry{"SHELLCHECK_LINUX_AMD64": {Value: testShellcheckVer + "@" + strings.Repeat("a", sha256HexLen)}},
		)
		require.ErrorContains(t, err, "HTTP 404")

		// verifyHextra tag lookup failure and tarball download failure.
		delete(f.annotatedTag, "imfing/hextra:v0.13.0")
		delete(f.tagCommit, "imfing/hextra:v0.13.0")
		_, err = verifyHextra(context.Background(), normalizeClientOptions(opts), map[string]envEntry{
			"HEXTRA_SOURCE":         {Value: "v0.13.0@adf732f8d97cb8e149d4aba232a449d41cd9e38c"},
			"HEXTRA_TARBALL_SHA256": {Value: strings.Repeat("a", sha256HexLen)},
		})
		require.ErrorContains(t, err, "HTTP 404")
		_, err = RefreshTool(context.Background(), dir, "hextra", "0.13.0", opts)
		require.ErrorContains(t, err, "HTTP 404")

		f.tagCommit["imfing/hextra:v0.13.0"] = "adf732f8d97cb8e149d4aba232a449d41cd9e38c"
		delete(f.tarballs, "/imfing/hextra/archive/adf732f8d97cb8e149d4aba232a449d41cd9e38c.tar.gz")
		_, err = verifyHextra(context.Background(), normalizeClientOptions(opts), map[string]envEntry{
			"HEXTRA_SOURCE":         {Value: "v0.13.0@adf732f8d97cb8e149d4aba232a449d41cd9e38c"},
			"HEXTRA_TARBALL_SHA256": {Value: strings.Repeat("a", sha256HexLen)},
		})
		require.ErrorContains(t, err, "HEXTRA_TARBALL_SHA256: HTTP 404")

		// findMatchingSidecar skips sidecar without BrowserDownloadURL and Digest.
		assert.Equal(t, "", findMatchingSidecar(context.Background(), normalizeClientOptions(opts), []githubAsset{
			{Name: "empty.sha256"},
		}, strings.Repeat("a", sha256HexLen)))

		// fetchLatestPrefixedRelease HTTP error.
		_, err = fetchLatestPrefixedRelease(context.Background(), normalizeClientOptions(brokenOpts), "verus-lang/verus", "release/")
		require.ErrorContains(t, err, "HTTP 404")
	})

	t.Run("annotated_tag_lookup_error_oversized_api_and_stream_failures", func(t *testing.T) {
		t.Parallel()
		var gotAuth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/imfing/hextra/git/ref/tags/v0.13.0":
				_ = json.NewEncoder(w).Encode(map[string]any{
					testJSONObjectKey: map[string]string{testJSONTypeKey: "tag", testJSONSHAKey: "missing-tag-obj"},
				})
			case "/oversized-json":
				_, _ = w.Write(make([]byte, maxAPIBodyBytes+1))
			case "/broken-body":
				w.Header().Set("Content-Length", "100")
				_, _ = w.Write([]byte("short"))
			case "/auth-asset":
				gotAuth = r.Header.Get("Authorization")
				_, _ = w.Write([]byte("hello"))
			default:
				http.NotFound(w, r)
			}
		}))

		rc := normalizeClientOptions(ClientOptions{
			HTTPClient:    srv.Client(),
			GitHubAPIBase: srv.URL,
			GitHubBase:    srv.URL,
			Token:         "unit-test-token",
		})
		_, err := resolveGitTagCommit(context.Background(), rc, "imfing/hextra", "v0.13.0")
		require.ErrorContains(t, err, "HTTP 404")

		var dst map[string]any
		err = fetchJSON(context.Background(), rc, srv.URL+"/oversized-json", &dst)
		require.ErrorContains(t, err, "exceeded")

		err = fetchJSON(context.Background(), rc, srv.URL+"/broken-body", &dst)
		require.Error(t, err)

		sha, err := streamSHA256(context.Background(), rc, srv.URL+"/auth-asset", maxAssetBytes, true)
		require.NoError(t, err)
		assert.Equal(t, sha256Hex([]byte("hello")), sha)
		assert.Equal(t, "Bearer unit-test-token", gotAuth)

		_, err = streamSHA256(context.Background(), rc, srv.URL+"/broken-body", maxAssetBytes, false)
		require.Error(t, err)

		// Close server to exercise Do(req) transport error paths in fetchJSON and streamSHA256.
		srv.Close()
		err = fetchJSON(context.Background(), rc, srv.URL+"/auth-asset", &dst)
		require.Error(t, err)
		_, err = streamSHA256(context.Background(), rc, srv.URL+"/auth-asset", maxAssetBytes, false)
		require.Error(t, err)
	})
}

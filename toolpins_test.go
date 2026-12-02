package microfat

import (
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func requireDigest32(t *testing.T, digest string, expectOCIPrefix bool) {
	t.Helper()
	rawHex := digest
	if expectOCIPrefix {
		var ok bool
		rawHex, ok = strings.CutPrefix(digest, "sha256:")
		require.True(t, ok, "OCI digest %q must carry sha256: prefix", digest)
	}
	decoded, err := hex.DecodeString(rawHex)
	require.NoError(t, err)
	require.Len(t, decoded, 32)
}

func TestToolPins(t *testing.T) {
	t.Parallel()
	require.Empty(t, ToolPin("UNKNOWN"))
	require.NotEmpty(t, ToolPin("TASK_VERSION"))
	for line := range strings.Lines(toolDefinitions) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.HasSuffix(key, "_VERSION") {
			require.Regexp(t, regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`), value, "%s must be an exact release", key)
		}
	}
	version, commit, ok := strings.Cut(ToolPin("HOMEBREW_SOURCE"), "@")
	require.True(t, ok)
	require.Regexp(t, `^v[0-9]+\.[0-9]+\.[0-9]+$`, version)
	require.Regexp(t, `^[0-9a-f]{40}$`, commit)

	const semverVPattern = `^v[0-9]+\.[0-9]+\.[0-9]+$`
	tools := []struct {
		name      string
		versionRe string
		hasARM64  bool
		ociDigest bool
	}{
		{name: "COSIGN", versionRe: semverVPattern, hasARM64: true},
		{name: "CDXGEN", versionRe: semverVPattern, hasARM64: true},
		{name: "SHELLCHECK", versionRe: semverVPattern},
		{name: "GOBRA", versionRe: `^v[0-9]+\.[0-9]+$`, ociDigest: true},
		{name: "Z3", versionRe: `^z3-[0-9]+\.[0-9]+\.[0-9]+$`},
		{name: "KANI", versionRe: `^kani-[0-9]+\.[0-9]+\.[0-9]+$`},
		{name: "ELAN", versionRe: semverVPattern},
		{name: "VERUS", versionRe: `^v0\.[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9a-f]+$`, hasARM64: true},
		{name: "CARGO_LLVM_COV", versionRe: semverVPattern, hasARM64: true},
		{name: "CARGO_AUDIT", versionRe: semverVPattern, hasARM64: true},
		{name: "CARGO_DENY", versionRe: `^[0-9]+\.[0-9]+\.[0-9]+$`, hasARM64: true},
	}
	for _, tool := range tools {
		t.Run(tool.name, func(t *testing.T) {
			t.Parallel()
			amd64, digest, ok := strings.Cut(ToolPin(tool.name+"_LINUX_AMD64"), "@")
			require.True(t, ok)
			require.Regexp(t, tool.versionRe, amd64)
			requireDigest32(t, digest, tool.ociDigest)
			if tool.hasARM64 {
				arm64, armDigest, ok := strings.Cut(ToolPin(tool.name+"_LINUX_ARM64"), "@")
				require.True(t, ok)
				require.Equal(t, amd64, arm64, "platform pins must advance together")
				requireDigest32(t, armDigest, tool.ociDigest)
			}
		})
	}
}

func TestStandaloneBootstrapPinsMatchSharedTools(t *testing.T) {
	t.Parallel()
	bootstrap, err := os.ReadFile("scripts/install.sh")
	require.NoError(t, err)
	for _, arch := range []string{"amd64", "arm64"} {
		require.Contains(t, string(bootstrap), "readonly cosign_"+arch+"='"+ToolPin("COSIGN_LINUX_"+strings.ToUpper(arch))+"'")
	}
}

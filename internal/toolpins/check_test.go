package toolpins

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckStaticRepository(t *testing.T) {
	t.Parallel()
	repoRoot := filepath.Join("..", "..")
	require.NoError(t, CheckStatic(repoRoot))
}

func TestCheckStaticRejectsInvalidRoot(t *testing.T) {
	t.Parallel()
	err := CheckStatic(filepath.Join(t.TempDir(), "does-not-exist"))
	require.Error(t, err)

	filePath := filepath.Join(t.TempDir(), "file.txt")
	require.NoError(t, os.WriteFile(filePath, []byte("x"), 0o644))
	err = CheckStatic(filePath)
	require.ErrorContains(t, err, "not a directory")
}

func TestCheckStaticRejectsPinAndConfigMutations(t *testing.T) {
	t.Parallel()
	repoRoot := filepath.Join("..", "..")

	baseEnv, err := os.ReadFile(filepath.Join(repoRoot, toolVersionsRelPath))
	require.NoError(t, err)
	baseRenovate, err := os.ReadFile(filepath.Join(repoRoot, renovateRelPath))
	require.NoError(t, err)
	baseZ3Script, err := os.ReadFile(filepath.Join(repoRoot, installZ3RelPath))
	require.NoError(t, err)
	baseBootScript, err := os.ReadFile(filepath.Join(repoRoot, installBootRelPath))
	require.NoError(t, err)

	setupTree := func(t *testing.T, env, ren, z3s, boot string) string {
		t.Helper()
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, ".config"), 0o755))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "scripts"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, toolVersionsRelPath), []byte(env), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, renovateRelPath), []byte(ren), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, installZ3RelPath), []byte(z3s), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, installBootRelPath), []byte(boot), 0o644))
		return dir
	}

	cases := []struct {
		name      string
		mutate    func(env, ren, z3s, boot string) (string, string, string, string)
		wantError string
	}{
		{
			name: "cargo_deny_using_github_release_attachments",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"# renovate: datasource=github-releases depName=EmbarkStudios/cargo-deny",
					"# renovate: datasource=github-release-attachments depName=EmbarkStudios/cargo-deny",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "outside verified allowlist",
		},
		{
			name: "hardcoded_glibc_2_39_in_install_z3",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				z3s = strings.ReplaceAll(z3s, "${Z3_LINUX_AMD64_GLIBC}", "2.39")
				z3s += "\n# z3-5.4.2-x64-glibc-2.39.zip\n"
				return env, ren, z3s, boot
			},
			wantError: "glibc-2.39",
		},
		{
			name: "z3_glibc_missing",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(env, "Z3_LINUX_AMD64_GLIBC=2.43\n", "", 1)
				return env, ren, z3s, boot
			},
			wantError: "missing required pin Z3_LINUX_AMD64_GLIBC",
		},
		{
			name: "z3_glibc_invalid_format",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(env, "Z3_LINUX_AMD64_GLIBC=2.43", "Z3_LINUX_AMD64_GLIBC=2.43.1", 1)
				return env, ren, z3s, boot
			},
			wantError: "failed format validation",
		},
		{
			name: "z3_glibc_has_renovate_annotation",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"Z3_LINUX_AMD64_GLIBC=2.43",
					"# renovate: datasource=github-releases depName=Z3Prover/z3\nZ3_LINUX_AMD64_GLIBC=2.43",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "must not carry a # renovate annotation",
		},
		{
			name: "all_zero_sha256_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				oldHex := "e8013a406d87d0f196b10d45a9b3da8001adab56144518c6233023c97e0f5515"
				env = strings.Replace(env, oldHex, strings.Repeat("0", sha256HexLen), 1)
				return env, ren, z3s, boot
			},
			wantError: "all-zero SHA-256 digest",
		},
		{
			name: "all_zero_git_commit_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				oldCommit := "adf732f8d97cb8e149d4aba232a449d41cd9e38c"
				env = strings.Replace(env, oldCommit, strings.Repeat("0", gitSHALen), 1)
				return env, ren, z3s, boot
			},
			wantError: "all-zero commit SHA",
		},
		{
			name: "all_zero_raw_sha256_and_oci_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"f60fc17457a34b522c0d91a56d9bcbb6827a2da8dfb1dd88bf777320a9d9ec14",
					strings.Repeat("0", sha256HexLen),
					1,
				)
				env = strings.Replace(
					env,
					"5e96431b06c2e6209aa767df9153bb4cf8b2620598598f1d7d3f3a74c09c14f9",
					strings.Repeat("0", sha256HexLen),
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "all-zero OCI digest",
		},
		{
			name: "paired_arch_version_mismatch",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(env, "CARGO_DENY_LINUX_ARM64=0.22.3@", "CARGO_DENY_LINUX_ARM64=0.22.2@", 1)
				return env, ren, z3s, boot
			},
			wantError: "paired cargo-deny pins mismatch",
		},
		{
			name: "unclassified_key_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env += "\nUNKNOWN_EXTRA_PIN=1.0.0\n"
				return env, ren, z3s, boot
			},
			wantError: "unclassified pin key UNKNOWN_EXTRA_PIN",
		},
		{
			name: "bad_pin_format_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(env, "TASK_VERSION=3.55.0", "TASK_VERSION=invalid", 1)
				return env, ren, z3s, boot
			},
			wantError: "failed format validation",
		},
		{
			name: "duplicate_key_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env += "\nTASK_VERSION=3.55.0\n"
				return env, ren, z3s, boot
			},
			wantError: "duplicate pin key TASK_VERSION",
		},
		{
			name: "blank_line_after_renovate_comment",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"# renovate: datasource=github-releases depName=go-task/task\nTASK_VERSION=",
					"# renovate: datasource=github-releases depName=go-task/task\n\nTASK_VERSION=",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "blank line after # renovate annotation",
		},
		{
			name: "bootstrap_cosign_drift",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(boot, "v3.1.6@318a99ad", "v3.1.5@318a99ad", 1)
				return env, ren, z3s, boot
			},
			wantError: "disagrees with .config/tool-versions.env COSIGN_LINUX_AMD64",
		},
		{
			name: "bootstrap_cosign_missing_annotation",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(
					boot,
					"    # renovate: datasource=github-release-attachments depName=sigstore/cosign\n    readonly cosign_amd64=",
					"    # plain comment\n    readonly cosign_amd64=",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "missing # renovate annotation before cosign_amd64",
		},
		{
			name: "renovate_dashboard_disabled",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "enabled: true", "enabled: false", 1)
				return env, ren, z3s, boot
			},
			wantError: "dependencyDashboard.enabled must be true",
		},
		{
			name: "renovate_missing_dashboard_approval",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "'EmbarkStudios/cargo-deny', ", "", 1)
				return env, ren, z3s, boot
			},
			wantError: "missing dependencyDashboardApproval: true for EmbarkStudios/cargo-deny",
		},
		{
			name: "renovate_attachment_missing_digest_capture",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "(?<currentDigest>[a-f0-9]{64})", "[a-f0-9]{64}", 1)
				return env, ren, z3s, boot
			},
			wantError: "must capture both currentValue and currentDigest",
		},
		{
			name: "renovate_unmatched_env_entry",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "CARGO_DENY_LINUX_(?:AMD64|ARM64)", "OTHER_VAR", 1)
				return env, ren, z3s, boot
			},
			wantError: "is not matched by any customManager",
		},
		{
			name: "renovate_invalid_json5",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				return env, "{not-valid-json5", z3s, boot
			},
			wantError: "parsing renovate.json5",
		},
		{
			name: "renovate_unverified_attachment_custom_manager",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"depNameTemplate: 'model-checking/kani',\n      datasourceTemplate: 'github-release-attachments',",
					"depNameTemplate: 'evil/sidecar',\n      datasourceTemplate: 'github-release-attachments',",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "uses github-release-attachments for unverified repo",
		},
		{
			name: "renovate_invalid_regex_in_custom_manager",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"CARGO_DENY_LINUX_(?:AMD64|ARM64)",
					"CARGO_DENY_LINUX_(((",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "invalid matchString regex",
		},
		{
			name: "bootstrap_cosign_missing_var",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(boot, "readonly cosign_amd64=", "readonly cosign_other=", 1)
				return env, ren, z3s, boot
			},
			wantError: "missing readonly cosign_amd64 pin",
		},
		{
			name: "bootstrap_cosign_wrong_dep_annotation",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(
					boot,
					"    # renovate: datasource=github-release-attachments depName=sigstore/cosign\n    readonly cosign_amd64=",
					"    # renovate: datasource=github-release-attachments depName=other/repo\n    readonly cosign_amd64=",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "unexpected renovate annotation for cosign_amd64",
		},
		{
			name: "bootstrap_cosign_bad_renovate_field",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(
					boot,
					"    # renovate: datasource=github-release-attachments depName=sigstore/cosign\n    readonly cosign_amd64=",
					"    # renovate: broken\n    readonly cosign_amd64=",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "invalid renovate annotation field",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, ren, z3s, boot := tc.mutate(string(baseEnv), string(baseRenovate), string(baseZ3Script), string(baseBootScript))
			dir := setupTree(t, env, ren, z3s, boot)
			checkErr := CheckStatic(dir)
			require.Error(t, checkErr)
			assert.Contains(t, checkErr.Error(), tc.wantError)
		})
	}
}

func TestParseEnvEntriesEdgeCases(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name:    "consecutive_renovate_comments",
			content: "# renovate: datasource=github-releases depName=a/b\n# renovate: datasource=github-releases depName=c/d\nFOO=1.0.0\n",
			wantErr: "consecutive # renovate annotations",
		},
		{
			name:    "comment_between_renovate_and_assignment",
			content: "# renovate: datasource=github-releases depName=a/b\n# explanatory\nFOO=1.0.0\n",
			wantErr: "comment between # renovate annotation and assignment",
		},
		{
			name:    "trailing_renovate_comment",
			content: "TASK_VERSION=3.55.0\n# renovate: datasource=github-releases depName=a/b",
			wantErr: "trailing # renovate annotation",
		},
		{
			name:    "invalid_assignment_line",
			content: "NOT_AN_ASSIGNMENT\n",
			wantErr: "invalid assignment line",
		},
		{
			name:    "empty_value",
			content: "TASK_VERSION=\n",
			wantErr: "empty key or value",
		},
		{
			name:    "invalid_renovate_field",
			content: "# renovate: brokenfield\nTASK_VERSION=3.55.0\n",
			wantErr: "invalid renovate annotation field",
		},
		{
			name:    "missing_depName",
			content: "# renovate: datasource=github-releases\nTASK_VERSION=3.55.0\n",
			wantErr: "must specify datasource and depName",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := parseEnvEntries(tc.content)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestCheckStaticMissingRepoFilesAndJSON5Helpers(t *testing.T) {
	t.Parallel()

	for _, missing := range []string{toolVersionsRelPath, renovateRelPath, installZ3RelPath, installBootRelPath} {
		t.Run("missing_"+missing, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, ".config"), 0o755))
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "scripts"), 0o755))
			for _, rel := range []string{toolVersionsRelPath, renovateRelPath, installZ3RelPath, installBootRelPath} {
				if rel == missing {
					continue
				}
				require.NoError(t, os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte("x"), 0o644))
			}
			err := CheckStatic(dir)
			require.Error(t, err)
			assert.Contains(t, err.Error(), missing)
		})
	}

	_, err := resolveWithinRoot(t.TempDir(), "../escape")
	require.ErrorContains(t, err, "escapes repository root")

	_, err = resolveWithinRoot(t.TempDir(), "/abs/escape")
	require.ErrorContains(t, err, "escapes repository root")

	norm := json5ToJSON(`{"a": "hello \"world\" // keep", 'b': true, c: [1, 2, ], d: 'x\'y', // trailing
}`)
	assert.Contains(t, norm, `"a": "hello \"world\" // keep"`)
	assert.Contains(t, norm, `"b": true`)
	assert.Contains(t, norm, `"c": [1, 2 ]`)

	// Unterminated single- and double-quoted strings should still terminate cleanly.
	assert.Equal(t, `"abc"`, json5ToJSON(`'abc`))
	assert.Equal(t, `"abc`, json5ToJSON(`"abc`))

	// validateBootstrapCosign when readonly cosign_amd64 appears on line 1 without annotation.
	errs := validateBootstrapCosign(map[string]envEntry{}, "readonly cosign_amd64='v3.1.6@"+strings.Repeat("a", sha256HexLen)+"'\n")
	require.NotEmpty(t, errs)
	assert.Contains(t, errs[0].Error(), "missing # renovate annotation before cosign_amd64")

	// readRepoFile rejects escaping paths and oversized files.
	tmpRoot := t.TempDir()
	_, err = readRepoFile(tmpRoot, "../outside")
	require.ErrorContains(t, err, "escapes repository root")

	bigPath := filepath.Join(tmpRoot, "oversized.env")
	require.NoError(t, os.WriteFile(bigPath, []byte("x"), 0o644))
	require.NoError(t, os.Truncate(bigPath, maxConfigFileBytes+1))
	_, err = readRepoFile(tmpRoot, "oversized.env")
	require.ErrorContains(t, err, "exceeds")
}

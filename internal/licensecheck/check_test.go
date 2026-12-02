package licensecheck

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	licApache20    = "Apache-2.0"
	licMIT         = "MIT"
	fixtureVersion = "v1.0.0"

	sampleApache20 = "Apache License\nVersion 2.0, January 2004\n" +
		"http://www.apache.org/licenses/\nTERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n"
	sampleMIT = "MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy " +
		"to deal in the Software without restriction.\n"
	sampleBSD3 = "Redistribution and use in source and binary forms, with or without modification, are permitted.\n" +
		"Redistributions of source code must retain the above copyright notice.\n" +
		"Redistributions in binary form must reproduce the above copyright notice.\n" +
		"Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote.\n"
	sampleBSD2 = "Redistribution and use in source and binary forms, with or without modification, are permitted.\n" +
		"Redistributions of source code must retain the above copyright notice.\n" +
		"Redistributions in binary form must reproduce the above copyright notice.\n"
	sampleISC = "ISC License\nPermission to use, copy, modify, and/or distribute this software for any purpose.\n" +
		"THE SOFTWARE IS PROVIDED AS IS provided that the above copyright notice and this permission notice appear in all copies.\n"
)

func TestClassifyLicenseText(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		text string
		want []string
	}{
		{licApache20, sampleApache20, []string{licApache20}},
		{licMIT, sampleMIT, []string{licMIT}},
		{"BSD-3-Clause", sampleBSD3, []string{"BSD-3-Clause"}},
		{"BSD-2-Clause", sampleBSD2, []string{"BSD-2-Clause"}},
		{"ISC", sampleISC, []string{"ISC"}},
		{"Dual-Apache-BSD3", sampleBSD3 + "\n---\n" + sampleApache20, []string{licApache20, "BSD-3-Clause"}},
		{"Dual-Apache-MIT", sampleMIT + "\n---\n" + sampleApache20, []string{licApache20, licMIT}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ClassifyLicenseText(tc.text)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	for _, tc := range []struct {
		name string
		text string
	}{
		{"empty", "   \n\t  "},
		{"unrecognized", "Proprietary all rights reserved license."},
		{"gpl", "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007"},
		{"lgpl", "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1"},
		{"agpl", "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3"},
		{"mpl", "Mozilla Public License Version 2.0"},
		{"sspl", "Server Side Public License Version 1"},
		{"epl", "Eclipse Public License - v 2.0"},
		{"cddl", "COMMON DEVELOPMENT AND DISTRIBUTION LICENSE Version 1.0"},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ClassifyLicenseText(tc.text)
			require.Error(t, err)
		})
	}
}

func TestFindAndClassifyModuleDir(t *testing.T) {
	t.Parallel()

	_, _, err := FindAndClassifyModuleDir("")
	require.Error(t, err)
	_, _, err = FindAndClassifyModuleDir(filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err)

	emptyDir := t.TempDir()
	_, _, err = FindAndClassifyModuleDir(emptyDir)
	require.ErrorContains(t, err, "missing root LICENSE")

	symlinkDir := t.TempDir()
	target := filepath.Join(symlinkDir, "real")
	require.NoError(t, os.WriteFile(target, []byte(sampleMIT), 0o600))
	require.NoError(t, os.Symlink(target, filepath.Join(symlinkDir, "LICENSE")))
	_, _, err = FindAndClassifyModuleDir(symlinkDir)
	require.Error(t, err)

	zeroDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(zeroDir, "LICENSE.txt"), nil, 0o600))
	_, _, err = FindAndClassifyModuleDir(zeroDir)
	require.Error(t, err)

	if os.Geteuid() != 0 {
		unreadableDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(unreadableDir, "LICENSE"), []byte(sampleMIT), 0o000))
		_, _, err = FindAndClassifyModuleDir(unreadableDir)
		require.Error(t, err)
	}

	okDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(okDir, "COPYING"), []byte(sampleMIT), 0o600))
	fileName, lics, err := FindAndClassifyModuleDir(okDir)
	require.NoError(t, err)
	assert.Equal(t, "COPYING", fileName)
	assert.Equal(t, []string{licMIT}, lics)
}

func TestCheckRustDenyPolicy(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	valid := filepath.Join(dir, "valid.toml")
	require.NoError(t, os.WriteFile(valid, []byte(`
[advisories]
version = 2
[licenses]
version = 2
# trailing comment with "GPL-3.0" ignored
allow = [
    "Apache-2.0", # inline comment
    "MIT",
]
`), 0o600))
	allowed, findings, err := CheckRustDenyPolicy(valid)
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.Equal(t, []string{licApache20, licMIT}, allowed)

	badLic := filepath.Join(dir, "bad.toml")
	require.NoError(t, os.WriteFile(badLic, []byte("[licenses]\nallow = [\"MIT\", \"GPL-3.0\"]\n"), 0o600))
	_, findings, err = CheckRustDenyPolicy(badLic)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Contains(t, findings[0].Message, "GPL-3.0")

	emptyAllow := filepath.Join(dir, "empty.toml")
	require.NoError(t, os.WriteFile(emptyAllow, []byte("[licenses]\nallow = []\n"), 0o600))
	_, findings, err = CheckRustDenyPolicy(emptyAllow)
	require.NoError(t, err)
	require.Len(t, findings, 1)

	missingAllow := filepath.Join(dir, "noallow.toml")
	require.NoError(t, os.WriteFile(missingAllow, []byte("[advisories]\nversion = 2\n"), 0o600))
	_, findings, err = CheckRustDenyPolicy(missingAllow)
	require.NoError(t, err)
	require.Len(t, findings, 1)

	_, _, err = CheckRustDenyPolicy(filepath.Join(dir, "missing.toml"))
	require.Error(t, err)
}

func TestCheckRepositoryAndModuleVersions(t *testing.T) {
	t.Parallel()
	repoRoot := filepath.Join("..", "..")

	report, err := CheckRepository(t.Context(), repoRoot, "go")
	require.NoError(t, err)
	assert.Empty(t, report.Findings)
	assert.GreaterOrEqual(t, len(report.Modules), 25)
	assert.Equal(t, []string{licApache20, licMIT}, report.RustAllowed)

	err = CheckModuleVersions(t.Context(), repoRoot, "go", map[string]string{
		"github.com/spf13/cobra":             "v1.10.2",
		"github.com/klauspost/compress":      "v1.20.5",
		"github.com/EpicBlackWolfZ/microfat": "(devel)",
		"example.com/empty":                  "",
	})
	require.NoError(t, err)

	require.NoError(t, CheckModuleVersions(t.Context(), repoRoot, "go", nil))
	require.Error(t, CheckModuleVersions(t.Context(), repoRoot, "go", map[string]string{
		"example.com/nonexistent-mod": "v9.9.9",
	}))
}

func TestLicenseCheckEdgeCasesWithFakeGo(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeGo := filepath.Join(dir, "fake-go.sh")
	modOK := filepath.Join(dir, "mod-ok")
	modBad := filepath.Join(dir, "mod-bad")
	modReplaced := filepath.Join(dir, "mod-replaced")
	require.NoError(t, os.MkdirAll(modOK, 0o755))
	require.NoError(t, os.MkdirAll(modBad, 0o755))
	require.NoError(t, os.MkdirAll(modReplaced, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(modOK, "LICENSE"), []byte(sampleMIT), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(modBad, "LICENSE"), []byte("GNU GENERAL PUBLIC LICENSE Version 3"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(modReplaced, "LICENSE"), []byte(sampleApache20), 0o600))

	script := `#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  "list -deps -test -json ./...")
    if [ "${FAKE_MODE:-}" = "badjson" ]; then
      printf '{invalid\n'
      exit 0
    fi
    if [[ "$PWD" == *"/examples/runtimeinfo/prometheus"* ]]; then
      printf '{"Module":{"Path":"example.com/missing-dir","Version":"v1.0.0"}}\n'
      exit 0
    fi
    if [[ "$PWD" == *"/examples/runtimeinfo/opentelemetry"* ]]; then
      printf '{"Module":{"Path":"example.com/bad-lic","Version":"v1.0.0","Dir":"` + modBad + `"}}\n'
      exit 0
    fi
    printf '{"Module":{"Path":"example.com/main","Version":"","Main":true}}\n'
    printf '{"Module":{"Path":"example.com/ok","Version":"v1.0.0","Dir":"` + modOK + `"}}\n'
    printf '{"Module":{"Path":"example.com/empty-dir","Version":"v1.0.0"}}\n'
    ;;
  "list -m -json all")
    if [ "${FAKE_MODE:-}" = "badjson_all" ]; then
      printf '{invalid\n'
      exit 0
    fi
    if [[ "$PWD" == *"/benchmarks/testdata"* ]]; then
      printf '{"Path":"github.com/EpicBlackWolfZ/microfat/benchmarks/testdata","Main":true}\n'
      printf '{"Path":"example.com/unexpected-isolated","Version":"v0.1.0"}\n'
      exit 0
    fi
    printf '{"Path":"example.com/main","Main":true}\n'
    printf '{"Path":"example.com/ok","Version":"v1.0.0","Replace":{"Path":"example.com/ok","Dir":"%s"}}\n' "` + modReplaced + `"
    ;;
  "list -m -json example.com/empty-dir@v1.0.0")
    printf '{"Path":"example.com/empty-dir","Version":"v1.0.0","Dir":"` + modReplaced + `"}\n'
    ;;
  "list -m -json example.com/missing-dir@v1.0.0")
    printf '{"Path":"example.com/missing-dir","Version":"v1.0.0"}\n'
    ;;
  "list -m -json example.com/bad-resolve@v1.0.0")
    printf '{invalid\n'
    ;;
  "list -m -json example.com/fail-lic@v1.0.0")
    printf '{"Path":"example.com/fail-lic","Version":"v1.0.0","Dir":"` + modBad + `"}\n'
    ;;
esac
`
	require.NoError(t, os.WriteFile(fakeGo, []byte(script), 0o700))

	// Build synthetic repository missing docs/benchmarks so we cover missing isolated & bad findings together.
	fakeRepo := filepath.Join(dir, "repo")
	for _, sub := range []string{
		"rust",
		"examples/runtimeinfo/prometheus",
		"examples/runtimeinfo/opentelemetry",
		"benchmarks/testdata",
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(fakeRepo, filepath.FromSlash(sub)), 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(fakeRepo, "LICENSE"), []byte(sampleMIT), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(fakeRepo, "rust", "deny.toml"), []byte("[licenses]\nallow = [\"MIT\"]\n"), 0o600))

	report, err := CheckRepository(t.Context(), fakeRepo, fakeGo)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(report.Findings), 4)

	// Cover CheckRepository defaults when args are empty (runs against fake missing root = fail, so test valid defaults cleanly).
	assert.Empty(t, effectiveModuleDir(ModuleRef{}))
	assert.Equal(t, modReplaced, effectiveModuleDir(ModuleRef{Replace: &ModuleRef{Dir: modReplaced}}))

	// Cover CheckModuleVersions with fakeGo (resolved via Replace.Dir, resolved via resolveSingleModuleDir, bad json, and bad license).
	require.NoError(t, CheckModuleVersions(t.Context(), fakeRepo, fakeGo, map[string]string{
		"example.com/ok":        fixtureVersion,
		"example.com/empty-dir": fixtureVersion,
	}))
	require.ErrorContains(t, CheckModuleVersions(t.Context(), fakeRepo, fakeGo, map[string]string{
		"example.com/fail-lic": fixtureVersion,
	}), "disallowed license GPL")
	require.Error(t, CheckModuleVersions(t.Context(), fakeRepo, fakeGo, map[string]string{
		"example.com/bad-resolve": fixtureVersion,
	}))
	require.Error(t, CheckModuleVersions(t.Context(), fakeRepo, fakeGo, map[string]string{
		"example.com/missing-dir": fixtureVersion,
	}))
	require.Error(t, CheckModuleVersions(t.Context(), filepath.Join(dir, "no-such-root"), fakeGo, map[string]string{
		"example.com/ok": fixtureVersion,
	}))
	require.NoError(t, CheckModuleVersions(t.Context(), filepath.Join("..", ".."), "", map[string]string{
		"github.com/spf13/cobra": "v1.10.2",
	}))

	// Cover escaped quote in stripTOMLComment and GOFLAGS stripping in cleanGoListEnv.
	assert.Equal(t, `allow = ["a\"b"] `, stripTOMLComment(`allow = ["a\"b"] # comment`))
	env := cleanGoListEnv([]string{"GOFLAGS=-p=1", "KEEP=1"})
	assert.NotContains(t, env, "GOFLAGS=-p=1")
	assert.Contains(t, env, "KEEP=1")
	assert.Contains(t, env, "GOTOOLCHAIN=local")

	// Cover default arguments and missing-root/missing-binary error paths cleanly.
	_, err = CheckRepository(nil, "", "") //nolint:staticcheck // intentionally exercise nil ctx + empty defaults
	require.Error(t, err)
	require.Error(t, CheckModuleVersions(nil, "", "", map[string]string{"example.com/missing": fixtureVersion})) //nolint:staticcheck

	noGoReport, noGoErr := CheckRepository(t.Context(), fakeRepo, filepath.Join(dir, "missing-go"))
	require.NoError(t, noGoErr)
	assert.NotEmpty(t, noGoReport.Findings)
}

func TestGoListDecodeErrors(t *testing.T) {
	dir := t.TempDir()
	badGo := filepath.Join(dir, "bad-go.sh")
	require.NoError(t, os.WriteFile(badGo, []byte("#!/usr/bin/env bash\nprintf '{invalid\\n'\n"), 0o700))

	_, err := DiscoverGoModules(t.Context(), badGo, dir)
	require.ErrorContains(t, err, "decoding go list -deps output")

	_, err = listAllModules(t.Context(), badGo, dir)
	require.ErrorContains(t, err, "decoding go list -m output")
}

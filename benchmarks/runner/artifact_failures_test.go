package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/EpicBlackWolfZ/microfat"
	"github.com/EpicBlackWolfZ/microfat/benchmarks/internal/testfixture"
	"github.com/EpicBlackWolfZ/microfat/benchmarks/schema"
	"github.com/stretchr/testify/require"
)

const missingExperimentPath = "/missing"

func TestRunningHarnessIdentity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux kernel executable references")
	}
	t.Setenv("MICROFAT_ORIGINAL_EXE", missingExperimentPath)
	opts := RunOptions{Fortio: "fortio", OutputDir: t.TempDir()}
	require.NoError(t, opts.resolve())
	require.Equal(t, fmt.Sprintf("/proc/%d/exe", os.Getpid()), opts.Helper)
	actual, err := identify(opts.Helper, "harness", "source")
	require.NoError(t, err)
	path, err := os.Executable()
	require.NoError(t, err)
	expected, err := identify(path, "harness", "source")
	require.NoError(t, err)
	require.Equal(t, expected.SHA256, actual.SHA256)
	require.Equal(t, expected.ModuleDigest, actual.ModuleDigest)
	require.Equal(t, expected.Settings, actual.Settings)
	link := filepath.Join(t.TempDir(), "untrusted-link")
	require.NoError(t, os.Symlink(path, link))
	_, err = identify(link, "tool", "source")
	require.Error(t, err, "ordinary tool paths must not follow symlinks")
	opts.Helper = path
	require.NoError(t, opts.resolve())
	require.Equal(t, path, opts.Helper, "explicit helper remains authoritative")
}

func fixtureCompiler(t *testing.T, behavior string) string {
	t.Helper()
	binary, err := os.Executable()
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "go")
	script := "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'go version go" + microfat.GoVersion() + " linux/amd64'; exit 0; fi\n" +
		"while [ \"$#\" -gt 0 ]; do if [ \"$1\" = -o ]; then shift; output=$1; fi; shift; done\n" +
		"case \"$output\" in\n" + behavior + "\n*/head-packer) cp /bin/false \"$output\"; exit 0;;\nesac\ncp '" + binary + "' \"$output\"\n"
	require.NoError(t, testfixture.WriteExecutable(path, []byte(script)))
	return path
}

func TestArtifactBuildRejectsWrongGoVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, version string }{
		{"old patch", "go version go1.27.1 linux/amd64"},
		{"other release", "go version go1.26.1 linux/amd64"},
		{"unexpected text", "unexpected go" + microfat.GoVersion() + " text"},
		{"wrapped output", "wrapped go version go" + microfat.GoVersion() + " linux/amd64"},
		{"missing platform", "go version go" + microfat.GoVersion()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			compiler := filepath.Join(t.TempDir(), "go")
			script := "#!/bin/sh\nprintf '%s\\n' '" + tc.version + "'\n"
			require.NoError(t, testfixture.WriteExecutable(compiler, []byte(script)))
			_, err := buildArtifacts(context.Background(), DefaultExperimentConfig(), RunOptions{Go: compiler}, t.TempDir())
			require.ErrorContains(t, err, "benchmark builds require Go "+microfat.GoVersion())
		})
	}
}

func fixtureCargo(t *testing.T, binary, action string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cargo")
	script := "#!/bin/sh\n" +
		"target='' target_dir='' pkg=''\n" +
		"while [ \"$#\" -gt 0 ]; do\n" +
		"  case \"$1\" in --target) shift; target=$1;; --target-dir) shift; target_dir=$1;; -p) shift; pkg=$1;; esac\n" +
		"  shift\n" +
		"done\n" +
		"out=\"$target_dir/$target/release/$pkg\"\n" +
		"mkdir -p \"$(dirname \"$out\")\"\n" +
		action + "\n" +
		"cp '" + binary + "' \"$out\"\n"
	require.NoError(t, testfixture.WriteExecutable(path, []byte(script)))
	return path
}

func TestArtifactBuildFailures(t *testing.T) {
	t.Parallel()
	repository, err := filepath.Abs("../..")
	require.NoError(t, err)
	selfBin, err := os.Executable()
	require.NoError(t, err)
	for name, behavior := range map[string]struct{ goBehavior, cargoBehavior string }{
		"native compile": {goBehavior: "*/native-*) exit 8;;"},
		"native missing": {goBehavior: "*/native-*) exit 0;;"},
		"stub compile":   {cargoBehavior: "exit 8"},
		"stub missing":   {cargoBehavior: "exit 0"},
		"invalid stub":   {cargoBehavior: "echo invalid > \"$out\"; exit 0"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultExperimentConfig()
			opts := RunOptions{
				Repository: repository,
				Go:         fixtureCompiler(t, behavior.goBehavior),
				Cargo:      fixtureCargo(t, selfBin, behavior.cargoBehavior),
			}
			_, err := buildArtifacts(context.Background(), cfg, opts, t.TempDir())
			require.Error(t, err)
		})
	}
	cfg := DefaultExperimentConfig()
	cfg.SpecializedLevel = "invalid"
	_, err = buildArtifacts(context.Background(), cfg, RunOptions{Repository: repository, Go: "go"}, t.TempDir())
	require.Error(t, err)
	_, err = buildArtifacts(context.Background(), DefaultExperimentConfig(), RunOptions{Repository: t.TempDir(), Go: "go"}, t.TempDir())
	require.Error(t, err)
	require.Error(t, identifyTools(RunOptions{Fortio: missingExperimentPath, Helper: missingExperimentPath}, &builtArtifacts{}))
	for name, behavior := range map[string]struct{ goBehavior, cargoBehavior string }{
		"base stub":      {cargoBehavior: "exit 8"},
		"base packer":    {goBehavior: "*/base-packer) exit 8;;"},
		"base packaging": {goBehavior: "*/base-packer) cp /bin/false \"$output\"; exit 0;;"},
	} {
		t.Run(name, func(t *testing.T) {
			opts := RunOptions{
				BaseRepository: repository,
				Go:             fixtureCompiler(t, behavior.goBehavior),
				Cargo:          fixtureCargo(t, selfBin, behavior.cargoBehavior),
			}
			require.Error(t, addRevisionArtifacts(context.Background(), DefaultExperimentConfig(), opts, t.TempDir(), "v1",
				map[string]string{"v1": missingExperimentPath}, &builtArtifacts{}))
		})
	}
	require.Error(t, addRevisionArtifacts(context.Background(), DefaultExperimentConfig(), RunOptions{BaseRepository: missingExperimentPath},
		t.TempDir(), "v1", nil, &builtArtifacts{}))
	exp := &schema.ExperimentV2{Schedule: []schema.ScheduledTrial{{ID: "trial", ConfigurationID: "missing"}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, executeSchedule(ctx, DefaultExperimentConfig(), RunOptions{}, t.TempDir(), t.TempDir(), &builtArtifacts{}, exp, nil))
}

func TestRustTargetTriple(t *testing.T) {
	t.Parallel()
	require.Equal(t, "x86_64-unknown-linux-musl", rustTargetTriple("amd64"))
	require.Equal(t, "aarch64-unknown-linux-musl", rustTargetTriple("arm64"))
	require.NotEqual(t, rustTargetDir("/tmp/work/stub"), rustTargetDir("/tmp/work/base-stub"))
	require.Equal(t, filepath.Join("/tmp/work", "stub-cargo-target"), rustTargetDir("/tmp/work/stub"))
	require.Equal(t, filepath.Join("/tmp/work", "base-stub-cargo-target"), rustTargetDir("/tmp/work/base-stub"))
}

func TestCompileStubLegacyAndRustEdges(t *testing.T) {
	selfBin, err := os.Executable()
	require.NoError(t, err)

	legacyRepo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(legacyRepo, "cmd", "microfat-stub"), 0o755))
	legacyOut := filepath.Join(t.TempDir(), "legacy-stub")
	err = compileStub(context.Background(), RunOptions{
		Repository: legacyRepo,
		Go:         fixtureCompiler(t, ""),
	}, legacyOut, "v1", minimalProfile)
	require.NoError(t, err)

	cargoDir := t.TempDir()
	fakeCargo := fixtureCargo(t, selfBin, "")
	require.NoError(t, os.Rename(fakeCargo, filepath.Join(cargoDir, "cargo")))
	t.Setenv("PATH", cargoDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	rustRepo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(rustRepo, "rust"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(rustRepo, "rust", "Cargo.toml"), []byte("[workspace]\n"), 0o600))

	rustOut := filepath.Join(t.TempDir(), "rust-stub")
	require.NoError(t, compileStub(context.Background(), RunOptions{
		Repository: rustRepo,
	}, rustOut, "v1", "full"))

	lockedDir := filepath.Join(t.TempDir(), "locked")
	require.NoError(t, os.MkdirAll(lockedDir, 0o755))
	lockedCargoDir := t.TempDir()
	lockedCargo := fixtureCargo(t, selfBin, "chmod 0111 \""+lockedDir+"\"")
	require.NoError(t, os.Rename(lockedCargo, filepath.Join(lockedCargoDir, "cargo")))
	t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o755) })
	t.Setenv("PATH", lockedCargoDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	err = compileRustStub(context.Background(), RunOptions{
		Repository: rustRepo,
	}, filepath.Join(lockedDir, "rust-stub"), minimalProfile)
	require.Error(t, err)
}

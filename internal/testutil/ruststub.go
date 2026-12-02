package testutil

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/EpicBlackWolfZ/microfat"
	"github.com/stretchr/testify/require"
)

const (
	stubProfileFull    = "full"
	stubProfileMinimal = "minimal"
	rustTargetAMD64    = "x86_64-unknown-linux-musl"
	rustTargetARM64    = "aarch64-unknown-linux-musl"
	execMode           = 0o755
)

var (
	rustBuildMu  sync.Mutex
	builtTargets = make(map[string]bool)
)

// RepoRoot walks up from the current working directory to locate the repository root.
func RepoRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if _, rustErr := os.Stat(filepath.Join(dir, "rust", "Cargo.toml")); rustErr == nil {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("failed to locate microfat repository root from %s", dir)
		}
		dir = parent
	}
}

// RustTargetTriple maps a microfat target architecture to the static musl Rust target.
func RustTargetTriple(arch string) (string, error) {
	switch arch {
	case "amd64", "x86_64":
		return rustTargetAMD64, nil
	case "arm64", "aarch64":
		return rustTargetARM64, nil
	default:
		return "", fmt.Errorf("unsupported Rust stub architecture %q", arch)
	}
}

// BuildRustStub builds (once per process/target) and copies the Rust launcher stub
// for the requested architecture and profile ("minimal" or "full") to destPath.
func BuildRustStub(repoRoot, arch, profile, destPath string) error {
	target, err := RustTargetTriple(arch)
	if err != nil {
		return err
	}

	var binName string
	switch profile {
	case "", stubProfileMinimal:
		binName = "microfat-stub-minimal"
	case stubProfileFull:
		binName = "microfat-stub-full"
	default:
		return fmt.Errorf("unsupported Rust stub profile %q", profile)
	}

	rustDir := filepath.Join(repoRoot, "rust")
	key := rustDir + "|" + target
	srcPath := filepath.Join(rustDir, "target", target, "release", binName)

	rustBuildMu.Lock()
	defer rustBuildMu.Unlock()

	if !builtTargets[key] {
		rustVersion := microfat.ToolPin("RUST_VERSION")
		if rustVersion == "" {
			return fmt.Errorf("RUST_VERSION pin missing from .config/tool-versions.env")
		}
		// #nosec G204 -- pinned cargo build inside repository rust workspace.
		cmd := exec.Command("cargo", "build", "--release", "--locked", "--target", target,
			"-p", "microfat-stub-minimal", "-p", "microfat-stub-full")
		cmd.Dir = rustDir
		cmd.Env = append(os.Environ(), "RUSTUP_TOOLCHAIN="+rustVersion)
		if out, buildErr := cmd.CombinedOutput(); buildErr != nil {
			return fmt.Errorf("cargo build (%s): %w\noutput: %s", target, buildErr, string(out))
		}
		builtTargets[key] = true
	}

	if err := os.MkdirAll(filepath.Dir(destPath), execMode); err != nil {
		return fmt.Errorf("creating stub output dir: %w", err)
	}
	return copyExecutable(srcPath, destPath)
}

func copyExecutable(srcPath, dstPath string) error {
	// #nosec G304 -- srcPath is a freshly built artifact inside rust/target.
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	// #nosec G304 -- dstPath is controlled by the test fixture.
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, execMode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

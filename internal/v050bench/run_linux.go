//go:build linux

package v050bench

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nodewright/microfat/benchmarks/process"
	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/nodewright/microfat/benchmarks/system"
	"github.com/nodewright/microfat/internal/microarch"
	"golang.org/x/sys/unix"
)

type linuxPlatformDeps struct{}

func newPlatformDeps() runDeps { return linuxPlatformDeps{} }

func (linuxPlatformDeps) prepareEnvironment(ctx context.Context, cfg Config, workDir string) (EnvironmentInfo, buildProductSet, error) {
	buildCtx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()

	var info EnvironmentInfo
	var products buildProductSet

	levels, err := VariantLevelsForArch(cfg.Arch)
	if err != nil {
		return info, products, err
	}
	host := microarch.Detect()
	selected, err := SelectedLevelForHost(cfg.Arch, host, levels)
	if err != nil {
		return info, products, fmt.Errorf("resolve host tier: %w", err)
	}
	headCommit, err := gitRevParse(buildCtx, cfg.RepoRoot)
	if err != nil {
		return info, products, err
	}

	var baseCommit string
	if cfg.BaseRepo != "" {
		baseCommit, err = gitRevParse(buildCtx, cfg.BaseRepo)
		if err != nil {
			return info, products, err
		}
	}

	var uname unix.Utsname
	kernel := runtime.GOOS
	if err := unix.Uname(&uname); err == nil {
		kernel = fmt.Sprintf("%s %s %s",
			unix.ByteSliceToString(uname.Sysname[:]),
			unix.ByteSliceToString(uname.Release[:]),
			unix.ByteSliceToString(uname.Machine[:]))
	}

	info = EnvironmentInfo{
		GOOS:          runtime.GOOS,
		GOARCH:        cfg.Arch,
		GoVersion:     runtime.Version(),
		Kernel:        kernel,
		HostLevel:     host.Level,
		SelectedLevel: selected,
		VariantLevels: levels,
		PageSize:      os.Getpagesize(),
		CgroupRoot:    cfg.CgroupRoot,
		CgroupActive:  cfg.CgroupRoot != "",
	}

	variants, err := buildWorkloadVariants(buildCtx, cfg, workDir, levels)
	if err != nil {
		return info, products, err
	}

	trampolineBytes, err := system.BuildTrampolineELF(cfg.Arch)
	if err != nil {
		return info, products, fmt.Errorf("build peakmem trampoline: %w", err)
	}
	trampolinePath := filepath.Join(workDir, "trampoline")
	if err := os.WriteFile(trampolinePath, trampolineBytes, execPerm); err != nil {
		return info, products, fmt.Errorf("write trampoline: %w", err)
	}

	packers := make(map[string]string)
	stubs := make(map[string]map[string]string)

	headPacker := filepath.Join(workDir, "packer-head")
	if err := buildGoBinary(buildCtx, cfg.GoBinary, cfg.RepoRoot, "./cmd/microfat", headPacker, levels[0], cfg.Arch, ""); err != nil {
		return info, products, err
	}
	packers[cfg.Revision] = headPacker

	headStubs, err := buildRevisionStubs(buildCtx, cfg, cfg.RepoRoot, workDir, "head", levels[0])
	if err != nil {
		return info, products, err
	}
	stubs[cfg.Revision] = headStubs

	if cfg.BaseRepo != "" {
		basePacker := filepath.Join(workDir, "packer-base")
		if err := buildGoBinary(buildCtx, cfg.GoBinary, cfg.BaseRepo, "./cmd/microfat", basePacker, levels[0], cfg.Arch, ""); err != nil {
			return info, products, err
		}
		packers[cfg.BaseRevision] = basePacker

		baseStubs, err := buildRevisionStubs(buildCtx, cfg, cfg.BaseRepo, workDir, "base", levels[0])
		if err != nil {
			return info, products, err
		}
		stubs[cfg.BaseRevision] = baseStubs
	}

	products = buildProductSet{
		HeadCommit:    headCommit,
		BaseCommit:    baseCommit,
		Kernel:        kernel,
		HostLevel:     host.Level,
		SelectedLevel: selected,
		VariantLevels: levels,
		NativePath:    variants[selected],
		Variants:      variants,
		Packers:       packers,
		Stubs:         stubs,
		Trampoline:    trampolinePath,
	}
	return info, products, nil
}

func buildWorkloadVariants(ctx context.Context, cfg Config, workDir string, levels []string) (map[string]string, error) {
	variantDir := filepath.Join(workDir, "variants")
	if err := os.MkdirAll(variantDir, dirPerm); err != nil {
		return nil, err
	}
	variants := make(map[string]string, len(levels))
	for _, level := range levels {
		out := filepath.Join(variantDir, "workload-"+level)
		if err := buildGoBinary(ctx, cfg.GoBinary, cfg.RepoRoot, cfg.WorkloadPkg, out, level, cfg.Arch, ""); err != nil {
			return nil, fmt.Errorf("build variant %s: %w", level, err)
		}
		variants[level] = out
	}
	return variants, nil
}

func buildRevisionStubs(ctx context.Context, cfg Config, repoDir, workDir, tag, baseLevel string) (map[string]string, error) {
	stubDir := filepath.Join(workDir, "stubs-"+tag)
	if err := os.MkdirAll(stubDir, dirPerm); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(cfg.Profiles))
	legacyDir := filepath.Join(repoDir, "cmd", "microfat-stub")
	_, legacyErr := os.Stat(legacyDir)
	hasGoStub := legacyErr == nil

	for _, profile := range cfg.Profiles {
		dst := filepath.Join(stubDir, "stub-"+profile)
		if hasGoStub {
			tags := ""
			if profile == ProfileMinimal {
				tags = ProfileMinimal
			}
			if err := buildGoBinary(ctx, cfg.GoBinary, repoDir, "./cmd/microfat-stub", dst, baseLevel, cfg.Arch, tags); err != nil {
				return nil, fmt.Errorf("build legacy Go stub (%s/%s): %w", tag, profile, err)
			}
		} else {
			cargoDir := filepath.Join(workDir, "cargo-"+tag+"-"+profile)
			if err := buildRustStub(ctx, cfg.CargoBinary, repoDir, dst, cfg.Arch, profile, cargoDir); err != nil {
				return nil, fmt.Errorf("build Rust stub (%s/%s): %w", tag, profile, err)
			}
		}
		out[profile] = dst
	}
	return out, nil
}

func buildGoBinary(ctx context.Context, goBin, repoDir, pkg, output, level, arch, tags string) error {
	args := []string{"build", "-trimpath", "-ldflags=-s -w", "-o", output}
	if tags != "" {
		args = append(args, "-tags="+tags)
	}
	args = append(args, pkg)
	_, stderr, err := process.Run(ctx, process.Spec{
		Path: goBin,
		Args: args,
		Dir:  repoDir,
		Env:  variantBuildEnv(arch, level),
	})
	if err != nil {
		return fmt.Errorf("go build %s in %s: %w: %s", pkg, repoDir, err, stderr)
	}
	return nil
}

func buildRustStub(ctx context.Context, cargoBin, repoDir, output, arch, profile, targetDir string) error {
	rustDir := filepath.Join(repoDir, "rust")
	target := rustTargetTriple(arch)
	crate := rustCrateName(profile)
	args := []string{
		"build", "--release", "--locked",
		"--manifest-path", filepath.Join(rustDir, "Cargo.toml"),
		"--target", target,
		"--target-dir", targetDir,
		"-p", crate,
	}
	_, stderr, err := process.Run(ctx, process.Spec{
		Path: cargoBin,
		Args: args,
		Dir:  rustDir,
		Env:  rustToolchainEnv(cleanBaseEnv()),
	})
	if err != nil {
		return fmt.Errorf("cargo build %s: %w: %s", crate, err, stderr)
	}
	built := filepath.Join(targetDir, target, "release", crate)
	data, err := os.ReadFile(built) // #nosec G304 -- built into isolated work directory
	if err != nil {
		return fmt.Errorf("read built stub %s: %w", built, err)
	}
	return os.WriteFile(output, data, execPerm) // #nosec G703 -- output path is inside controlled temporary workspace
}

func (linuxPlatformDeps) execMeasured(ctx context.Context, cfg Config, products buildProductSet, req execRequest) execOutcome {
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = runTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if req.EnforceCgroup && cfg.CgroupRoot != "" && cfg.HelperBinary != "" {
		return execInCgroup(runCtx, cfg, req)
	}
	return execIsolated(runCtx, products.Trampoline, req)
}

func execIsolated(ctx context.Context, trampoline string, req execRequest) execOutcome {
	res, err := system.RunIsolated(ctx, trampoline, system.IsolatedSpec{
		Path: req.Binary,
		Args: req.Args,
		Env:  req.Env,
		Dir:  req.Dir,
	})
	outcome := execOutcome{
		WallNS:       res.WallDuration.Nanoseconds(),
		PeakRSSBytes: res.MaxRSSBytes,
		PeakSource:   sourceTrampolineRusage,
		ExitCode:     res.ExitCode,
	}
	if res.CgroupPeak != nil {
		outcome.PeakRSSBytes = *res.CgroupPeak
		outcome.PeakSource = res.CgroupSource
	}
	if err != nil {
		var exitErr *system.IsolatedExitError
		if errors.As(err, &exitErr) {
			outcome.ExitCode = exitErr.ExitCode
			if exitErr.Signal != 0 {
				outcome.ErrText = err.Error()
			}
			return outcome
		}
		outcome.ExitCode = -1
		outcome.ErrText = err.Error()
	}
	return outcome
}

func execInCgroup(ctx context.Context, cfg Config, req execRequest) execOutcome {
	target, err := system.Prepare(system.Options{
		CgroupRoot:  cfg.CgroupRoot,
		Version:     "v2",
		CPUPeriodUS: system.DefaultPeriod,
		MemoryBytes: int64(req.BudgetMiB) * bytesPerMiB,
	})
	if err != nil {
		return execOutcome{ExitCode: -1, PeakSource: sourceCgroupPeak, ErrText: err.Error()}
	}
	defer func() { _ = target.Close() }()

	if len(target.Paths) == 0 || len(target.Procs) == 0 {
		return execOutcome{ExitCode: -1, PeakSource: sourceCgroupPeak, ErrText: "cgroup controls unavailable"}
	}
	return measureInSandbox(ctx, preparedSandbox{target}, cfg, req)
}

type cgroupSandbox interface {
	Wrap(helper string, spec process.Spec) process.Spec
	PeakMemoryBytes() (int64, string, error)
	Read(phase string) map[string]schema.Measurement
	SwapMaxPath() string
}

type preparedSandbox struct{ *system.Sandbox }

func (p preparedSandbox) SwapMaxPath() string {
	if len(p.Paths) == 0 {
		return ""
	}
	return filepath.Join(p.Paths[0], "memory.swap.max")
}

func measureInSandbox(ctx context.Context, sb cgroupSandbox, cfg Config, req execRequest) execOutcome {
	if req.BudgetMiB > 0 {
		if swapPath := sb.SwapMaxPath(); swapPath != "" {
			_ = os.WriteFile(swapPath, []byte("0"), filePerm)
		}
	}
	wrapped := sb.Wrap(cfg.HelperBinary, process.Spec{
		Path: req.Binary,
		Args: req.Args,
		Env:  req.Env,
		Dir:  req.Dir,
	})
	start := time.Now()
	child, err := process.Start(ctx, wrapped)
	if err != nil {
		return execOutcome{ExitCode: -1, PeakSource: sourceCgroupPeak, ErrText: err.Error()}
	}
	waitErr := child.Wait()
	wall := time.Since(start).Nanoseconds()

	exitCode := -1
	if state := child.State(); state != nil {
		exitCode = state.ExitCode()
	}
	peakBytes, peakSrc, _ := sb.PeakMemoryBytes()
	if peakSrc == "" {
		peakSrc = sourceCgroupPeak
	}
	metrics := sb.Read("envelope")
	oomEvents := measurementInt(metrics[cgroupOOMEventMetric])
	oomKills := measurementInt(metrics[cgroupOOMKillMetric])

	var errText string
	if waitErr != nil {
		if strings.TrimSpace(string(child.Stderr())) != "" {
			errText = fmt.Sprintf("%v: %s", waitErr, strings.TrimSpace(string(child.Stderr())))
		} else {
			errText = waitErr.Error()
		}
	}
	return execOutcome{
		WallNS:       wall,
		PeakRSSBytes: peakBytes,
		PeakSource:   peakSrc,
		ExitCode:     exitCode,
		OOMEvents:    oomEvents,
		OOMKills:     oomKills,
		ErrText:      errText,
	}
}

func measurementInt(m schema.Measurement) int64 {
	if m.Value == nil {
		return 0
	}
	return int64(*m.Value)
}

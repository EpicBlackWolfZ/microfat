package v050bench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/benchmarks/process"
	"github.com/nodewright/microfat/internal/format"
)

const (
	goosLinux         = "linux"
	rustTargetAMD64   = "x86_64-unknown-linux-musl"
	rustTargetARM64   = "aarch64-unknown-linux-musl"
	rustCrateFull     = "microfat-stub-full"
	rustCrateMinimal  = "microfat-stub-minimal"
	packCmdName       = "pack"
	formatVersionFlag = "--format-version"
	compressionFlag   = "--compression"
	stubFlag          = "--stub"
	archFlag          = "--arch"
)

type buildProductSet struct {
	HeadCommit    string
	BaseCommit    string
	Kernel        string
	HostLevel     string
	SelectedLevel string
	VariantLevels []string
	NativePath    string
	Variants      map[string]string
	Packers       map[string]string
	Stubs         map[string]map[string]string
	Trampoline    string
}

type execRequest struct {
	Binary        string
	Args          []string
	Env           []string
	Dir           string
	Timeout       time.Duration
	BudgetMiB     int
	EnforceCgroup bool
}

type execOutcome struct {
	WallNS       int64
	PeakRSSBytes int64
	PeakSource   string
	ExitCode     int
	OOMEvents    int64
	OOMKills     int64
	ErrText      string
}

type runDeps interface {
	prepareEnvironment(ctx context.Context, cfg Config, workDir string) (EnvironmentInfo, buildProductSet, error)
	execMeasured(ctx context.Context, cfg Config, products buildProductSet, req execRequest) execOutcome
}

// Run builds workload variants, packers, and stubs, then executes paired Pack, Startup,
// and memory-envelope measurements and persists all artifacts to cfg.OutputDir.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	resolved, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	return runWithDeps(ctx, resolved, newPlatformDeps())
}

func normalizeConfig(cfg Config) (Config, error) {
	cfg.ApplyDefaults()
	var err error
	if cfg.RepoRoot != "" {
		cfg.RepoRoot, err = filepath.Abs(cfg.RepoRoot)
		if err != nil {
			return cfg, fmt.Errorf("resolve repo root: %w", err)
		}
	}
	if cfg.BaseRepo != "" {
		cfg.BaseRepo, err = filepath.Abs(cfg.BaseRepo)
		if err != nil {
			return cfg, fmt.Errorf("resolve base repo: %w", err)
		}
	}
	if cfg.OutputDir != "" {
		cfg.OutputDir, err = filepath.Abs(cfg.OutputDir)
		if err != nil {
			return cfg, fmt.Errorf("resolve output dir: %w", err)
		}
	}
	if cfg.HelperBinary == "" && cfg.CgroupRoot != "" {
		if exe, exeErr := os.Executable(); exeErr == nil {
			cfg.HelperBinary = exe
		}
	}
	return cfg, cfg.Validate()
}

func runWithDeps(ctx context.Context, cfg Config, deps runDeps) (*Report, error) {
	workDir, err := os.MkdirTemp("", "microfat-v050bench-*")
	if err != nil {
		return nil, fmt.Errorf("create temp workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	logStep(cfg.LogWriter, "preparing toolchain, variants, packers, and stubs in %s", workDir)
	envInfo, products, err := deps.prepareEnvironment(ctx, cfg, workDir)
	if err != nil {
		return nil, err
	}

	arms := BuildArms(cfg)
	fatArms := filterFatArms(arms)
	artifacts := make(map[string]ArtifactMeta, len(arms))
	nativeMeta, err := inspectArtifact(products.NativePath, ArmIDNative, 0, true)
	if err != nil {
		return nil, fmt.Errorf("inspect native binary: %w", err)
	}
	artifacts[ArmIDNative] = nativeMeta

	retained := map[string]string{ArmIDNative: products.NativePath}
	packs, err := collectPackBlocks(ctx, cfg, deps, products, workDir, fatArms, retained, artifacts)
	if err != nil {
		return nil, err
	}

	logStep(cfg.LogWriter, "collecting %d paired startup blocks across %d arms", cfg.StartupBlocks, len(arms))
	startups, err := collectStartupBlocks(ctx, cfg, deps, products, workDir, arms, retained)
	if err != nil {
		return nil, err
	}

	logStep(cfg.LogWriter, "collecting memory envelopes (%v MiB) across %d arms", cfg.MemoryBudgetsMiB, len(arms))
	envelopes, err := collectMemoryEnvelopes(ctx, cfg, deps, products, workDir, arms, retained)
	if err != nil {
		return nil, err
	}

	summaries := BuildArmSummaries(arms, artifacts, nativeMeta.Bytes, packs, startups)
	comparisons, err := ComputeComparisons(cfg, arms, artifacts, packs, startups)
	if err != nil {
		return nil, err
	}
	decision := SummarizeADR0014(comparisons, envelopes)

	rep := &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Config:        cfg,
		Environment:   envInfo,
		HeadCommit:    products.HeadCommit,
		BaseCommit:    products.BaseCommit,
		NativeBytes:   nativeMeta.Bytes,
		Arms:          summaries,
		Packs:         packs,
		Startups:      startups,
		Envelopes:     envelopes,
		Comparisons:   comparisons,
		ADR0014:       decision,
	}
	if err := WriteArtifacts(cfg.OutputDir, *rep); err != nil {
		return nil, err
	}
	return rep, nil
}

func filterFatArms(arms []Arm) []Arm {
	out := make([]Arm, 0, len(arms))
	for _, a := range arms {
		if !a.NativeOnly {
			out = append(out, a)
		}
	}
	return out
}

func collectPackBlocks(
	ctx context.Context,
	cfg Config,
	deps runDeps,
	products buildProductSet,
	workDir string,
	fatArms []Arm,
	retained map[string]string,
	artifacts map[string]ArtifactMeta,
) ([]PackObservation, error) {
	if len(fatArms) == 0 {
		return nil, nil
	}
	packRoot := filepath.Join(workDir, "packs")
	if err := os.MkdirAll(packRoot, dirPerm); err != nil {
		return nil, err
	}
	stubSizes := map[string]int64{}
	var observations []PackObservation

	for block := range cfg.PackBlocks {
		order := PermutedOrder(len(fatArms), cfg.Seed, block)
		for pos, armIdx := range order {
			arm := fatArms[armIdx]
			packer := products.Packers[arm.Revision]
			stub := products.Stubs[arm.Revision][arm.Profile]
			if packer == "" || stub == "" {
				return nil, fmt.Errorf("missing packer or stub for arm %s (revision=%s profile=%s)", arm.ID, arm.Revision, arm.Profile)
			}
			outPath := filepath.Join(packRoot, fmt.Sprintf("%s-b%d.bin", arm.ID, block))
			args := packArgs(arm, stub, outPath, products.VariantLevels, products.Variants, cfg.Arch)
			env := append(cleanBaseEnv(), "SOURCE_DATE_EPOCH=0")
			res := deps.execMeasured(ctx, cfg, products, execRequest{
				Binary:        packer,
				Args:          args,
				Env:           env,
				Timeout:       packTimeout,
				EnforceCgroup: cfg.CgroupRoot != "",
			})

			obs := PackObservation{
				ArmID:       arm.ID,
				Block:       block,
				Order:       pos,
				WallNS:      res.WallNS,
				PeakRSSByte: res.PeakRSSBytes,
				PeakSource:  res.PeakSource,
				ExitCode:    res.ExitCode,
				OOMEvents:   res.OOMEvents,
				OOMKills:    res.OOMKills,
				Error:       res.ErrText,
			}
			if res.ExitCode == 0 && res.ErrText == "" {
				if info, statErr := os.Stat(outPath); statErr == nil {
					obs.OutputBytes = info.Size()
				} else {
					obs.Error = statErr.Error()
				}
			}
			observations = append(observations, obs)

			if _, ok := retained[arm.ID]; !ok && obs.Error == "" && obs.ExitCode == 0 {
				retained[arm.ID] = outPath
				stubBytes := cachedStubSize(stub, stubSizes)
				meta, metaErr := inspectArtifact(outPath, arm.ID, stubBytes, false)
				if metaErr != nil {
					return nil, fmt.Errorf("inspect packed artifact %s: %w", arm.ID, metaErr)
				}
				artifacts[arm.ID] = meta
			} else {
				_ = os.Remove(outPath)
			}
		}
	}
	return observations, nil
}

func cachedStubSize(stubPath string, cache map[string]int64) int64 {
	if sz, ok := cache[stubPath]; ok {
		return sz
	}
	if info, err := os.Stat(stubPath); err == nil {
		cache[stubPath] = info.Size()
		return info.Size()
	}
	return 0
}

func collectStartupBlocks(
	ctx context.Context,
	cfg Config,
	deps runDeps,
	products buildProductSet,
	workDir string,
	arms []Arm,
	retained map[string]string,
) ([]StartupObservation, error) {
	cacheRoot := filepath.Join(workDir, "startup-cache")
	if err := os.MkdirAll(cacheRoot, dirPerm); err != nil {
		return nil, err
	}
	var observations []StartupObservation

	for block := range cfg.StartupBlocks {
		order := PermutedOrder(len(arms), cfg.Seed+uint64(block+1)*pcgStreamSeed, block)
		for pos, armIdx := range order {
			arm := arms[armIdx]
			binPath := retained[arm.ID]
			if binPath == "" {
				for _, mode := range startupModesForArm(arm) {
					observations = append(observations, StartupObservation{
						ArmID:    arm.ID,
						Mode:     mode,
						Block:    block,
						Order:    pos,
						ExitCode: -1,
						Error:    "missing packed artifact",
					})
				}
				continue
			}

			blockArmDir := filepath.Join(cacheRoot, fmt.Sprintf("b%d-a%d", block, armIdx))
			warmDir := filepath.Join(blockArmDir, "warm")
			memfdDir := filepath.Join(blockArmDir, "memfd")
			if err := os.MkdirAll(warmDir, dirPerm); err != nil {
				return nil, err
			}
			if err := os.MkdirAll(memfdDir, dirPerm); err != nil {
				return nil, err
			}

			for _, mode := range startupModesForArm(arm) {
				req := execRequest{
					Binary:  binPath,
					Args:    cfg.WorkloadArgs,
					Timeout: runTimeout,
				}
				switch mode {
				case ModeColdMemfd:
					req.Env = executionEnv(ModeMemfd, memfdDir)
				case ModeColdCache:
					req.Env = executionEnv(ModeCache, warmDir)
				case ModeWarmAuto:
					req.Env = executionEnv("auto", warmDir)
				case ModeNative:
					req.Env = executionEnv(ModeNative, memfdDir)
				}
				res := deps.execMeasured(ctx, cfg, products, req)
				observations = append(observations, StartupObservation{
					ArmID:       arm.ID,
					Mode:        mode,
					Block:       block,
					Order:       pos,
					WallNS:      res.WallNS,
					PeakRSSByte: res.PeakRSSBytes,
					PeakSource:  res.PeakSource,
					ExitCode:    res.ExitCode,
					Error:       res.ErrText,
				})
			}
			_ = os.RemoveAll(blockArmDir)
		}
	}
	return observations, nil
}

func collectMemoryEnvelopes(
	ctx context.Context,
	cfg Config,
	deps runDeps,
	products buildProductSet,
	workDir string,
	arms []Arm,
	retained map[string]string,
) ([]EnvelopeObservation, error) {
	envRoot := filepath.Join(workDir, "envelopes")
	if err := os.MkdirAll(envRoot, dirPerm); err != nil {
		return nil, err
	}
	var observations []EnvelopeObservation

	for _, budgetMiB := range cfg.MemoryBudgetsMiB {
		enforced := cfg.CgroupRoot != "" && budgetMiB > 0
		for _, arm := range arms {
			binPath := retained[arm.ID]
			for _, mode := range envelopeModesForArm(arm) {
				if binPath == "" {
					observations = append(observations, EnvelopeObservation{
						ArmID:     arm.ID,
						BudgetMiB: budgetMiB,
						Mode:      mode,
						Enforced:  enforced,
						ExitCode:  -1,
						Error:     "missing packed artifact",
					})
					continue
				}
				cacheDir := filepath.Join(envRoot, fmt.Sprintf("%s-m%d-%s", arm.ID, budgetMiB, mode))
				if err := os.MkdirAll(cacheDir, dirPerm); err != nil {
					return nil, err
				}
				res := deps.execMeasured(ctx, cfg, products, execRequest{
					Binary:        binPath,
					Args:          cfg.WorkloadArgs,
					Env:           executionEnv(mode, cacheDir),
					Timeout:       runTimeout,
					BudgetMiB:     budgetMiB,
					EnforceCgroup: enforced,
				})
				_ = os.RemoveAll(cacheDir)
				observations = append(observations, EnvelopeObservation{
					ArmID:       arm.ID,
					BudgetMiB:   budgetMiB,
					Mode:        mode,
					Enforced:    enforced,
					WallNS:      res.WallNS,
					PeakRSSByte: res.PeakRSSBytes,
					PeakSource:  res.PeakSource,
					ExitCode:    res.ExitCode,
					OOMEvents:   res.OOMEvents,
					OOMKills:    res.OOMKills,
					Error:       res.ErrText,
				})
			}
		}
	}
	return observations, nil
}

func packArgs(arm Arm, stub, outPath string, levels []string, variants map[string]string, arch string) []string {
	args := []string{
		packCmdName,
		archFlag, arch,
		stubFlag, stub,
		formatVersionFlag, strconv.Itoa(arm.Format),
		compressionFlag, arm.Codec,
		"-o", outPath,
	}
	if arm.Dictionary {
		args = append(args, "--dict")
	}
	for _, level := range levels {
		args = append(args, "-v", level+"="+variants[level])
	}
	return args
}

func executionEnv(execMode, cacheDir string) []string {
	env := cleanBaseEnv()
	env = append(env,
		"MICROFAT_EXEC_MODE="+execMode,
		"MICROFAT_CACHE_DIR="+cacheDir,
		"XDG_CACHE_HOME="+cacheDir,
		"TMPDIR="+cacheDir,
	)
	return env
}

func cleanBaseEnv() []string {
	var env []string
	for _, key := range []string{
		"PATH", "HOME", "TMPDIR", "GOCACHE", "GOPATH", "GOPROXY", "GOSUMDB",
		"RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN",
	} {
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	env = append(env, "GOTOOLCHAIN=local", "LC_ALL=C", "TZ=UTC")
	return env
}

func rustTargetTriple(arch string) string {
	if arch == archARM64 {
		return rustTargetARM64
	}
	return rustTargetAMD64
}

func rustCrateName(profile string) string {
	if profile == ProfileMinimal {
		return rustCrateMinimal
	}
	return rustCrateFull
}

func variantBuildEnv(arch, level string) []string {
	env := cleanBaseEnv()
	env = append(env, "CGO_ENABLED=0", "GOOS="+goosLinux, "GOARCH="+arch)
	if arch == archARM64 {
		env = append(env, "GOARM64="+level)
	} else {
		env = append(env, "GOAMD64="+level)
	}
	return env
}

func inspectArtifact(path, armID string, stubBytes int64, nativeOnly bool) (ArtifactMeta, error) {
	file, err := os.Open(path) // #nosec G304 -- controlled workspace artifact path
	if err != nil {
		return ArtifactMeta{}, err
	}
	defer func() { _ = file.Close() }()

	stat, err := file.Stat()
	if err != nil {
		return ArtifactMeta{}, err
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return ArtifactMeta{}, err
	}
	meta := ArtifactMeta{
		ArmID:     armID,
		SHA256:    hex.EncodeToString(hash.Sum(nil)),
		Bytes:     stat.Size(),
		StubBytes: stubBytes,
	}
	if nativeOnly {
		meta.VariantCount = 1
		return meta, nil
	}
	idx, err := format.ReadTrailerAndIndex(file, stat.Size())
	if err != nil {
		return ArtifactMeta{}, fmt.Errorf("read index for %s: %w", path, err)
	}
	meta.DictionarySize = idx.DictionarySize
	meta.VariantCount = len(idx.Variants)
	return meta, nil
}

func logStep(w io.Writer, msgFmt string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "[v050-bench] "+msgFmt+"\n", args...)
}

func rustToolchainEnv(env []string) []string {
	out := slices.Clone(env)
	if rustVer := microfat.ToolPin("RUST_VERSION"); rustVer != "" {
		out = append(out, "RUSTUP_TOOLCHAIN="+rustVer)
	}
	return out
}

func gitRevParse(ctx context.Context, goOrGitDir string) (string, error) {
	stdout, stderr, err := process.Run(ctx, process.Spec{
		Path: "git",
		Args: []string{"rev-parse", "HEAD"},
		Dir:  goOrGitDir,
	})
	if err != nil {
		return "", fmt.Errorf("git rev-parse HEAD in %s: %w: %s", goOrGitDir, err, stderr)
	}
	return strings.TrimSpace(string(stdout)), nil
}

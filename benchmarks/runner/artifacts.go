package runner

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/benchmarks/process"
	"github.com/nodewright/microfat/benchmarks/report"
	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
)

const (
	nativeMode    = "native"
	buildTimeout  = 5 * time.Minute
	targetPackage = "./benchmarks/workloads/server/cmd/bench-server"
	levelSymbol   = "github.com/nodewright/microfat/benchmarks/workloads/server.Level"
)

type builtArtifacts struct {
	Artifacts      []schema.Artifact
	Configurations []schema.Configuration
	SourceSHA      string
	Dirty          bool
}

func buildArtifacts(ctx context.Context, cfg ExperimentConfig, opts RunOptions, root string) (*builtArtifacts, error) {
	matched, err := cfg.matchedEnvironment()
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" {
		return nil, errors.New("fat executable experiments require Linux")
	}
	ctx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	version, _, err := process.Run(ctx, process.Spec{Path: opts.Go, Args: []string{"version"}, Dir: opts.Repository, Env: cleanEnvironment()})
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(version)), "go version go"+microfat.GoVersion()+" ") {
		return nil, errors.New("benchmark builds require Go " + microfat.GoVersion())
	}
	source, dirty, err := repositorySource(ctx, opts.Repository)
	if err != nil {
		return nil, err
	}
	built := &builtArtifacts{SourceSHA: source, Dirty: dirty}
	headOpts := opts
	if opts.HeadRepository != "" {
		headOpts.Repository = opts.HeadRepository
	}
	headSource := source
	if headOpts.Repository != opts.Repository {
		headSource, dirty, err = repositorySource(ctx, headOpts.Repository)
		if err != nil {
			return nil, err
		}
		built.Dirty = built.Dirty || dirty
	}
	generic := "v1"
	if runtime.GOARCH == "arm64" {
		generic = "v8.0"
	}
	host := microarch.Detect()
	specialized := cfg.SpecializedLevel
	if specialized == "" {
		specialized = host.Level
	}
	if _, err := microarch.SelectVariantForHost(runtime.GOARCH, host, []string{specialized}, microarch.Policy{}); err != nil {
		return nil, fmt.Errorf("specialized level incompatible with host: %w", err)
	}
	paths := make(map[string]string)
	for _, level := range []string{generic, specialized} {
		if paths[level] != "" {
			continue
		}
		file := filepath.Join(root, "native-"+level)
		if err := compile(ctx, headOpts, file, targetPackage, level, ""); err != nil {
			return nil, err
		}
		paths[level] = file
		artifact, err := identify(file, "native-"+level, headSource)
		if err != nil {
			return nil, err
		}
		built.Artifacts = append(built.Artifacts, artifact)
	}
	stub := filepath.Join(root, "stub")
	if err := compileStub(ctx, headOpts, stub, generic, cfg.Profile); err != nil {
		return nil, err
	}
	stubArtifact, err := identify(stub, "stub", headSource)
	if err != nil {
		return nil, err
	}
	built.Artifacts = append(built.Artifacts, stubArtifact)
	fat := filepath.Join(root, "fat-server")
	packerArtifact, err := buildPacker(ctx, headOpts, root, generic, headSource)
	if err != nil {
		return nil, err
	}

	built.Artifacts = append(built.Artifacts, packerArtifact)
	if err := packagePayloads(ctx, cfg, packerArtifact.Path, stub, fat, paths); err != nil {
		return nil, err
	}

	artifact, err := identify(fat, "fat", headSource)
	if err != nil {
		return nil, err
	}
	artifact.Settings["format"], artifact.Settings["codec"], artifact.Settings["profile"] = strconv.Itoa(cfg.Format), cfg.Codec, cfg.Profile
	built.Artifacts = append(built.Artifacts, artifact)
	built.Configurations = artifactConfigurations(cfg, matched, generic, specialized)
	if opts.BaseRepository != "" {
		if err := addRevisionArtifacts(ctx, cfg, opts, root, generic, paths, built); err != nil {
			return nil, err
		}
	}
	return built, nil
}

func artifactConfigurations(cfg ExperimentConfig, matched map[string]string, generic, specialized string) []schema.Configuration {
	configurations := []schema.Configuration{
		{ID: "native-generic", ArtifactID: "native-" + generic, Level: generic, Mode: nativeMode, Tuning: tuningMatched, Environment: matched},
		{ID: "native-specialized", ArtifactID: "native-" + specialized, Level: specialized, Mode: nativeMode,
			Tuning: tuningMatched, Environment: matched},
		{ID: "fat-memfd", ArtifactID: "fat", Level: specialized, Mode: "memfd", Cache: "absent", Tuning: tuningMatched, Environment: matched},
	}
	for _, state := range cfg.CacheStates {
		configurations = append(configurations, schema.Configuration{ID: "fat-cache-" + state,
			ArtifactID: "fat", Level: specialized, Mode: "cache", Cache: state, Tuning: tuningMatched, Environment: matched})
	}
	if cfg.Tuning == "on-off" {
		configurations = nil
		for _, toggle := range []string{"off", "on"} {
			value := "0"
			if toggle == "on" {
				value = "1"
			}
			configurations = append(configurations, schema.Configuration{ID: "fat-memfd-tuning-" + toggle,
				ArtifactID: "fat", Level: specialized, Mode: "memfd", Cache: "absent", Tuning: toggle,
				Environment: map[string]string{"MICROFAT_AUTOTUNE": value}})
		}
	}
	return configurations
}

func addRevisionArtifacts(ctx context.Context, cfg ExperimentConfig, opts RunOptions, root, generic string,
	paths map[string]string, built *builtArtifacts) error {
	baseOpts := opts
	baseOpts.Repository = opts.BaseRepository
	baseSHA, dirty, err := repositorySource(ctx, baseOpts.Repository)
	if err != nil {
		return err
	}
	built.Dirty = built.Dirty || dirty
	baseCfg := cfg
	baseCfg.Format = cfg.effectiveBaseFormat()
	baseCfg.Profile = cfg.effectiveBaseProfile()
	stub, packer, fat := filepath.Join(root, "base-stub"), filepath.Join(root, "base-packer"), filepath.Join(root, "base-fat")
	if err := compileStub(ctx, baseOpts, stub, generic, baseCfg.Profile); err != nil {
		return err
	}
	if err := compile(ctx, baseOpts, packer, "./cmd/microfat", generic, ""); err != nil {
		return err
	}
	if err := packagePayloads(ctx, baseCfg, packer, stub, fat, paths); err != nil {
		return err
	}

	for id, path := range map[string]string{"base-stub": stub, "base-packer": packer, "base-fat": fat} {
		artifact, err := identify(path, id, baseSHA)
		if err != nil {
			return err
		}
		if id == "base-fat" {
			artifact.Settings["format"] = strconv.Itoa(baseCfg.Format)
			artifact.Settings["codec"] = baseCfg.Codec
			artifact.Settings["profile"] = baseCfg.Profile
		}
		built.Dirty = built.Dirty || artifact.Settings["vcs.modified"] == "true"
		built.Artifacts = append(built.Artifacts, artifact)
	}
	original := slices.Clone(built.Configurations)
	built.Configurations = nil
	for _, cfg := range original {
		base, head := cfg, cfg
		base.ID, head.ID = "base-"+cfg.ID, "head-"+cfg.ID
		if cfg.ArtifactID == "fat" {
			base.ArtifactID = "base-fat"
		}
		built.Configurations = append(built.Configurations, base, head)
	}
	return nil
}

func repositorySource(ctx context.Context, repository string) (string, bool, error) {
	sha, _, err := process.Run(ctx, process.Spec{Path: "git", Args: []string{"rev-parse", "HEAD"}, Dir: repository})
	if err != nil {
		return "", false, err
	}
	dirty, _, err := process.Run(ctx, process.Spec{Path: "git", Args: []string{"status", "--porcelain"}, Dir: repository})
	if err != nil {
		return "", false, err
	}
	return strings.TrimSpace(string(sha)), len(dirty) > 0, nil
}

func compileStub(ctx context.Context, opts RunOptions, output, level, profile string) error {
	legacyStub := filepath.Join(opts.Repository, "cmd", "microfat-stub")
	rustManifest := filepath.Join(opts.Repository, "rust", "Cargo.toml")
	_, legacyErr := os.Stat(legacyStub)
	rustStat, rustErr := os.Stat(rustManifest)
	if os.IsNotExist(legacyErr) && rustErr == nil && !rustStat.IsDir() {
		return compileRustStub(ctx, opts, output, profile)
	}
	tags := ""
	if profile == minimalProfile {
		tags = minimalProfile
	}
	return compile(ctx, opts, output, "./cmd/microfat-stub", level, tags)
}

func rustTargetTriple(goarch string) string {
	if goarch == "arm64" {
		return "aarch64-unknown-linux-musl"
	}
	return "x86_64-unknown-linux-musl"
}

func rustTargetDir(output string) string {
	return filepath.Join(filepath.Dir(output), filepath.Base(output)+"-cargo-target")
}

func compileRustStub(ctx context.Context, opts RunOptions, output, profile string) error {
	target := rustTargetTriple(runtime.GOARCH)
	crate := "microfat-stub-full"
	if profile == minimalProfile {
		crate = "microfat-stub-minimal"
	}
	cargoPath := opts.Cargo
	if cargoPath == "" {
		cargoPath = "cargo"
	}
	rustDir := filepath.Join(opts.Repository, "rust")
	targetDir := rustTargetDir(output)
	args := []string{
		"build", "--release", "--locked",
		"--manifest-path", filepath.Join(rustDir, "Cargo.toml"),
		"--target", target,
		"--target-dir", targetDir,
		"-p", crate,
	}
	env := cleanEnvironment()
	if rustVer := microfat.ToolPin("RUST_VERSION"); rustVer != "" {
		env = append(env, "RUSTUP_TOOLCHAIN="+rustVer)
	}
	if _, stderr, err := process.Run(ctx, process.Spec{Path: cargoPath, Args: args, Dir: rustDir, Env: env}); err != nil {
		return fmt.Errorf("building %s: %w: %s", crate, err, stderr)
	}
	builtPath := filepath.Join(targetDir, target, "release", crate)
	data, err := os.ReadFile(builtPath) // #nosec G304 -- built in controlled temp target-dir
	if err != nil {
		return fmt.Errorf("reading %s: %w", builtPath, err)
	}
	const execPerm = 0o755
	cleanOut := filepath.Clean(output)
	outDir, outFile := filepath.Dir(cleanOut), filepath.Base(cleanOut)
	outRoot, err := os.OpenRoot(outDir)
	if err != nil {
		return err
	}
	writeErr := outRoot.WriteFile(outFile, data, execPerm)
	return errors.Join(writeErr, outRoot.Close())
}

func compile(ctx context.Context, opts RunOptions, output, pkg, level, tags string) error {
	args := []string{"build", "-trimpath", "-buildvcs=true", "-ldflags=-s -w -X " + levelSymbol + "=" + level, "-o", output}
	if tags != "" {
		args = append(args, "-tags="+tags)
	}
	args = append(args, pkg)
	env := cleanEnvironment()
	env = append(env, "GOOS=linux", "GOARCH="+runtime.GOARCH, "GOTOOLCHAIN=local")
	if runtime.GOARCH == "arm64" {
		env = append(env, "GOARM64="+level)
	} else {
		env = append(env, "GOAMD64="+level)
	}
	_, stderr, err := process.Run(ctx, process.Spec{Path: opts.Go, Args: args, Dir: opts.Repository, Env: env})
	if err != nil {
		return fmt.Errorf("building %s: %w: %s", pkg, err, stderr)
	}
	return nil
}

func identify(path, id, source string) (schema.Artifact, error) {
	data, err := readArtifact(path)
	if err != nil {
		return schema.Artifact{}, err
	}
	artifact := schema.Artifact{ID: id, Path: path, SHA256: schema.Digest(data), Bytes: int64(len(data)),
		SourceSHA: source, Settings: make(map[string]string)}
	if info, err := buildinfo.Read(bytes.NewReader(data)); err == nil {
		artifact.GoVersion = info.GoVersion
		artifact.ModuleDigest = schema.Digest([]byte(info.String()))
		for _, setting := range info.Settings {
			artifact.Settings[setting.Key] = setting.Value
		}
	} else if prov, err := format.ReadStubProvenanceFromReader(bytes.NewReader(data)); err == nil && prov != nil {
		artifact.GoVersion = "rustc" + prov.RustcVersion
		artifact.Settings["stub_impl"] = prov.StubImpl
		artifact.Settings["profile"] = prov.Profile
		artifact.Settings["target_triple"] = prov.TargetTriple
		artifact.Settings["baseline_tier"] = prov.BaselineTier
		artifact.Settings["crate_version"] = prov.CrateVersion
		artifact.Settings["commit"] = prov.Commit
	}
	return artifact, nil
}

func readArtifact(path string) ([]byte, error) {
	if runtime.GOOS != "linux" || path != fmt.Sprintf("/proc/%d/exe", os.Getpid()) {
		return report.ReadBounded(path)
	}
	// Only our exact kernel executable reference may follow a magic link.
	// User-supplied tool/artifact paths retain the no-symlink evidence policy.
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(file, schema.MaxEvidenceBytes+1))
	err = errors.Join(readErr, file.Close())
	if len(data) > schema.MaxEvidenceBytes {
		return nil, errors.New("running harness exceeds evidence size limit")
	}
	return data, err
}

func cleanEnvironment() []string {
	var result []string
	for _, name := range []string{
		"PATH", "HOME", "TMPDIR", "GOCACHE", "GOPATH", "GOPROXY", "GOSUMDB",
		"RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN",
	} {
		if value, ok := os.LookupEnv(name); ok {
			result = append(result, name+"="+value)
		}
	}
	return result
}

func packagePayloads(ctx context.Context, cfg ExperimentConfig, packer, stub, fat string, paths map[string]string) error {
	args := []string{"pack", "--stub", stub, "--output", fat, "--format-version", strconv.Itoa(cfg.Format),
		"--compression", cfg.Codec, "--arch", runtime.GOARCH}
	if cfg.Dictionary {
		args = append(args, "--dict")
	}
	levels := make([]string, 0, len(paths))
	for level := range paths {
		levels = append(levels, level)
	}
	slices.Sort(levels)
	for _, level := range levels {
		args = append(args, "--variant", level+"="+paths[level])
	}
	_, stderr, err := process.Run(ctx, process.Spec{Path: packer, Args: args, Env: cleanEnvironment()})
	if err != nil {
		return fmt.Errorf("packaging failed: %w: %s", err, stderr)
	}
	return nil
}

func buildPacker(ctx context.Context, opts RunOptions, root, generic, source string) (schema.Artifact, error) {
	path := filepath.Join(root, "head-packer")
	if err := compile(ctx, opts, path, "./cmd/microfat", generic, ""); err != nil {
		return schema.Artifact{}, err
	}
	return identify(path, "head-packer", source)
}

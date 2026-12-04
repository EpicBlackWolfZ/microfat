package v050bench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/nodewright/microfat/benchmarks/process"
	"github.com/nodewright/microfat/benchmarks/schema"
	"github.com/nodewright/microfat/benchmarks/system"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testArmCountTotal   = 25
	testArmCountHead    = 17
	testBlockPairsSix   = 6
	testTwoBlocks       = 2
	testOneBlock        = 1
	testBaseSizeBytes   = int64(2000000)
	testV3WinBytes      = int64(1600000)
	testNativeSizeBytes = int64(1000000)
	testFakeBaseWall    = int64(20000000)
	testFakeV3WinWall   = int64(18000000)
	testFakeV3SlowWall  = int64(26000000)
	testFakeRSSBytes    = int64(8 * bytesPerMiB)
	testFakePackWall    = int64(50000000)
	testExitCodeSeven   = 7
	testBudget32MiB     = 32
	testFileMode        = 0o600
	testExecMode        = 0o700
	testDictBytes       = 128
	testMinNanValue     = 10.0
	testMidVal          = 20.0
	testMaxVal          = 30.0
	testExpectedMean    = 20.0
	testThreeCount      = 3
	testShell           = "/bin/sh"
)

func TestConfigApplyDefaultsAndValidate(t *testing.T) {
	t.Parallel()
	cfg := Config{RepoRoot: ".", BaseRepo: "../base", OutputDir: "out", CgroupRoot: "/sys/fs/cgroup/cg", LogWriter: io.Discard}
	norm, err := normalizeConfig(cfg)
	require.NoError(t, err)
	assert.NotEmpty(t, norm.HelperBinary)
	assert.True(t, filepath.IsAbs(norm.RepoRoot))
	assert.True(t, filepath.IsAbs(norm.BaseRepo))
	assert.True(t, filepath.IsAbs(norm.OutputDir))
	assert.Equal(t, RevisionBaseline, norm.BaseRevision)
	assert.Equal(t, []int{DefaultBudgetLowMiB, DefaultBudgetMidMiB, DefaultBudgetHighMiB, DefaultBudgetUnbounded}, norm.MemoryBudgetsMiB)

	badCases := map[string]func(*Config){
		"empty_repo":      func(c *Config) { c.RepoRoot = "" },
		"empty_output":    func(c *Config) { c.OutputDir = "" },
		"bad_arch":        func(c *Config) { c.Arch = "386" },
		"zero_startup":    func(c *Config) { c.StartupBlocks = 0 },
		"zero_pack":       func(c *Config) { c.PackBlocks = 0 },
		"empty_formats":   func(c *Config) { c.Formats = nil },
		"bad_format":      func(c *Config) { c.Formats = []int{1} },
		"empty_profiles":  func(c *Config) { c.Profiles = nil },
		"bad_profile":     func(c *Config) { c.Profiles = []string{"tiny"} },
		"empty_codecs":    func(c *Config) { c.Codecs = nil },
		"bad_codec":       func(c *Config) { c.Codecs = []string{"brotli"} },
		"negative_budget": func(c *Config) { c.MemoryBudgetsMiB = []int{-1} },
	}
	base := DefaultConfig()
	base.RepoRoot, base.OutputDir, base.LogWriter = "/tmp/repo", "/tmp/out", io.Discard
	require.NoError(t, base.Validate())
	for name, mutate := range badCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := base
			mutate(&c)
			require.Error(t, c.Validate())
		})
	}
}

func TestBuildArmsAndHelpers(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.RepoRoot, cfg.OutputDir, cfg.LogWriter = "/tmp/repo", "/tmp/out", io.Discard
	headOnly := BuildArms(cfg)
	require.Len(t, headOnly, testArmCountHead)

	cfg.BaseRepo = ""
	cfg.BaseRevision = RevisionBaseline
	require.Len(t, BuildArms(cfg), testArmCountTotal)
	cfg.BaseRepo = "/tmp/base"
	cfg.BaseRevision = ""
	paired := BuildArms(cfg)
	require.Len(t, paired, testArmCountTotal)
	assert.Equal(t, ArmIDNative, paired[0].ID)

	var headF2, headF3, baseF2, baseF3 int
	for _, a := range paired {
		if a.NativeOnly {
			continue
		}
		if a.Revision == RevisionCurrent && a.Format == format.FormatVersion2 {
			headF2++
		}
		if a.Revision == RevisionCurrent && a.Format == format.FormatVersion3 {
			headF3++
		}
		if a.Revision == RevisionBaseline && a.Format == format.FormatVersion2 {
			baseF2++
		}
		if a.Revision == RevisionBaseline && a.Format == format.FormatVersion3 {
			baseF3++
		}
	}
	assert.Equal(t, testThreeCount*testThreeCount-1, headF2)
	assert.Equal(t, testThreeCount*testThreeCount-1, headF3)
	assert.Equal(t, testThreeCount*testThreeCount-1, baseF2)
	assert.Zero(t, baseF3, "v0.4.1 must never include Format v3")

	assert.Equal(t, []string{ProfileFull, ProfileMinimal}, cfg.Profiles)
	amdLevels, err := VariantLevelsForArch(archAMD64)
	require.NoError(t, err)
	assert.Equal(t, []string{"v1", "v2", "v3"}, amdLevels)
	armLevels, err := VariantLevelsForArch(archARM64)
	require.NoError(t, err)
	assert.Equal(t, []string{"v8.0", "v8.1", "v8.2"}, armLevels)
	_, err = VariantLevelsForArch("riscv64")
	require.Error(t, err)

	sel, err := SelectedLevelForHost(archAMD64, microarch.Info{Arch: archAMD64, Level: "v2"}, amdLevels)
	require.NoError(t, err)
	assert.Equal(t, "v2", sel)
	_, err = SelectedLevelForHost(archAMD64, microarch.Info{Arch: archARM64, Level: "v8.0"}, amdLevels)
	require.Error(t, err)

	assert.Equal(t, PermutedOrder(testArmCountTotal, 1, 0), PermutedOrder(testArmCountTotal, 1, 0))
	assert.Equal(t, PermutedOrder(testThreeCount, 1, 0), PermutedOrder(testThreeCount, 1, -1))
	assert.NotEqual(t, PermutedOrder(testArmCountTotal, 1, 0), PermutedOrder(testArmCountTotal, 1, 1))
	assert.Equal(t, []int{0}, PermutedOrder(1, 1, 0))
	assert.Equal(t, rustTargetAMD64, rustTargetTriple(archAMD64))
	assert.Equal(t, rustTargetARM64, rustTargetTriple(archARM64))
	assert.Equal(t, rustCrateFull, rustCrateName(ProfileFull))
	assert.Equal(t, rustCrateMinimal, rustCrateName(ProfileMinimal))
	assert.Contains(t, variantBuildEnv(archARM64, "v8.0"), "GOARM64=v8.0")
	assert.Contains(t, variantBuildEnv(archAMD64, "v1"), "GOAMD64=v1")
}

func TestSummarizeValuesAndADR0014Decisions(t *testing.T) {
	t.Parallel()
	empty := SummarizeValues(nil)
	assert.Zero(t, empty.Count)

	q := SummarizeValues([]float64{testMaxVal, math.NaN(), testMinNanValue, math.Inf(1), testMidVal})
	assert.Equal(t, testThreeCount, q.Count)
	assert.Equal(t, testMinNanValue, q.Min)
	assert.Equal(t, testExpectedMean, q.Mean)
	assert.Equal(t, testMidVal, q.P50)
	assert.Equal(t, testMaxVal, q.Max)

	cfg := Config{
		Revision:     RevisionCurrent,
		BaseRevision: RevisionBaseline,
		Seed:         1,
		Formats:      []int{format.FormatVersion2, format.FormatVersion3},
		Profiles:     []string{ProfileMinimal},
		Codecs:       []string{CodecZstd},
	}
	arms := []Arm{
		{ID: ArmIDNative, Revision: RevisionCurrent, Profile: ProfileNative, Codec: CodecNone, NativeOnly: true},
		{ID: ArmID(RevisionCurrent, format.FormatVersion2, ProfileMinimal, CodecZstd, false),
			Revision: RevisionCurrent, Format: format.FormatVersion2, Profile: ProfileMinimal, Codec: CodecZstd},
		{ID: ArmID(RevisionCurrent, format.FormatVersion3, ProfileMinimal, CodecZstd, false),
			Revision: RevisionCurrent, Format: format.FormatVersion3, Profile: ProfileMinimal, Codec: CodecZstd},
		{ID: ArmID(RevisionBaseline, format.FormatVersion2, ProfileMinimal, CodecZstd, false),
			Revision: RevisionBaseline, Format: format.FormatVersion2, Profile: ProfileMinimal, Codec: CodecZstd},
	}
	artifacts := map[string]ArtifactMeta{
		ArmIDNative: {ArmID: ArmIDNative, Bytes: testNativeSizeBytes},
		arms[1].ID:  {ArmID: arms[1].ID, Bytes: testBaseSizeBytes},
		arms[2].ID:  {ArmID: arms[2].ID, Bytes: testV3WinBytes},
		arms[3].ID:  {ArmID: arms[3].ID, Bytes: testBaseSizeBytes},
	}
	var packs []PackObservation
	var startups []StartupObservation
	for block := range testBlockPairsSix {
		delta := int64(block * testDictBytes)
		for _, pairObs := range []struct {
			id   string
			wall int64
		}{
			{arms[1].ID, testFakeBaseWall + delta},
			{arms[2].ID, testFakeV3WinWall + delta},
			{arms[3].ID, testFakeBaseWall + delta},
		} {
			packs = append(packs, PackObservation{
				ArmID: pairObs.id, Block: block, WallNS: testFakePackWall + delta, PeakRSSByte: testFakeRSSBytes,
			})
			for _, mode := range []string{ModeColdMemfd, ModeColdCache, ModeWarmAuto} {
				startups = append(startups, StartupObservation{
					ArmID: pairObs.id, Mode: mode, Block: block, WallNS: pairObs.wall, PeakRSSByte: testFakeRSSBytes,
				})
			}
		}
		startups = append(startups, StartupObservation{
			ArmID: ArmIDNative, Mode: ModeNative, Block: block, WallNS: testFakeV3WinWall, PeakRSSByte: testFakeRSSBytes,
		})
	}

	winComps, err := ComputeComparisons(cfg, arms, artifacts, packs, startups)
	require.NoError(t, err)
	require.NotEmpty(t, winComps)
	winDecision := SummarizeADR0014(winComps, nil)
	assert.Equal(t, DecisionDefaultCandidate, winDecision.Recommendation)

	var regressStartups []StartupObservation
	for _, s := range startups {
		if s.ArmID == arms[2].ID {
			s.WallNS = testFakeV3SlowWall + int64(s.Block*testDictBytes)
		}
		regressStartups = append(regressStartups, s)
	}
	regressComps, err := ComputeComparisons(cfg, arms, artifacts, packs, regressStartups)
	require.NoError(t, err)
	regressDecision := SummarizeADR0014(regressComps, []EnvelopeObservation{{ArmID: arms[2].ID, OOMKills: 1}})
	assert.Equal(t, DecisionOptIn, regressDecision.Recommendation)
	assert.Equal(t, 1, regressDecision.V3OOMKills)

	inconclusive := SummarizeADR0014(nil, nil)
	assert.Equal(t, DecisionInconclusive, inconclusive.Recommendation)
}

type fakeRunDeps struct {
	headRepo string
	baseRepo string
}

func (f fakeRunDeps) prepareEnvironment(_ context.Context, cfg Config, workDir string) (EnvironmentInfo, buildProductSet, error) {
	levels, err := VariantLevelsForArch(cfg.Arch)
	if err != nil {
		return EnvironmentInfo{}, buildProductSet{}, err
	}
	native := filepath.Join(workDir, "native")
	if err := os.WriteFile(native, make([]byte, testNativeSizeBytes), testExecMode); err != nil {
		return EnvironmentInfo{}, buildProductSet{}, err
	}
	packer := filepath.Join(workDir, "packer")
	if err := os.WriteFile(packer, []byte("packer"), testExecMode); err != nil {
		return EnvironmentInfo{}, buildProductSet{}, err
	}
	stubFull := filepath.Join(workDir, "stub-full")
	stubMin := filepath.Join(workDir, "stub-min")
	for _, p := range []string{stubFull, stubMin} {
		if err := os.WriteFile(p, []byte("stub"), testExecMode); err != nil {
			return EnvironmentInfo{}, buildProductSet{}, err
		}
	}
	variants := make(map[string]string, len(levels))
	for _, lvl := range levels {
		variants[lvl] = native
	}
	products := buildProductSet{
		HeadCommit:    "headsha",
		BaseCommit:    "basesha",
		Kernel:        "Linux fake",
		HostLevel:     levels[len(levels)-1],
		SelectedLevel: levels[len(levels)-1],
		VariantLevels: levels,
		NativePath:    native,
		Variants:      variants,
		Packers:       map[string]string{cfg.Revision: packer, cfg.BaseRevision: packer},
		Stubs: map[string]map[string]string{
			cfg.Revision:     {ProfileFull: stubFull, ProfileMinimal: stubMin},
			cfg.BaseRevision: {ProfileFull: stubFull, ProfileMinimal: stubMin},
		},
	}
	return EnvironmentInfo{
		GOOS: runtime.GOOS, GOARCH: cfg.Arch, GoVersion: runtime.Version(), Kernel: "Linux fake",
		HostLevel: products.SelectedLevel, SelectedLevel: products.SelectedLevel, VariantLevels: levels,
		PageSize: os.Getpagesize(), CgroupActive: cfg.CgroupRoot != "",
	}, products, nil
}

func (f fakeRunDeps) execMeasured(_ context.Context, _ Config, _ buildProductSet, req execRequest) execOutcome {
	for i, arg := range req.Args {
		if arg == "-o" && i+1 < len(req.Args) {
			outPath := req.Args[i+1]
			isV3 := strings.Contains(strings.Join(req.Args, " "), formatVersionFlag+" 3")
			hasDict := strings.Contains(strings.Join(req.Args, " "), "--dict")
			_ = writeMockFatBinary(outPath, isV3, hasDict)
			return execOutcome{WallNS: testFakePackWall, PeakRSSBytes: testFakeRSSBytes, PeakSource: sourceTrampolineRusage}
		}
	}
	if req.BudgetMiB == DefaultBudgetLowMiB {
		return execOutcome{
			WallNS: testFakeBaseWall, PeakRSSBytes: int64(DefaultBudgetLowMiB) * bytesPerMiB,
			PeakSource: sourceCgroupPeak, ExitCode: testExitCodeSeven, OOMEvents: 1, OOMKills: 1, ErrText: "killed",
		}
	}
	return execOutcome{WallNS: testFakeV3WinWall, PeakRSSBytes: testFakeRSSBytes, PeakSource: sourceTrampolineRusage}
}

func writeMockFatBinary(path string, isV3, withDict bool) error {
	var buf bytes.Buffer
	buf.WriteString("STUB")
	var dict []byte
	if withDict {
		dict = bytes.Repeat([]byte{0x5a}, testDictBytes)
		buf.Write(dict)
	}
	payload := []byte("variant-payload")
	payloadOffset := int64(buf.Len())
	buf.Write(payload)
	idxOffset := int64(buf.Len())
	var dictSum [sha256.Size]byte
	if withDict {
		dictSum = sha256.Sum256(dict)
	}
	payloadSum := sha256.Sum256(payload)
	if isV3 {
		v3 := format.V3Index{
			Version:    format.FormatVersion3,
			TargetOS:   goosLinux,
			TargetArch: archAMD64,
			AppName:    "bench",
			Machine:    format.V3MachineX86_64,
			HasDict:    withDict,
			DictOffset: uint64(len("STUB")),
			DictSize:   uint32(len(dict)),
			DictSHA256: dictSum,
			Blocks: []format.V3BlockMeta{{
				SHA256:         payloadSum,
				Codec:          format.V3CodecNone,
				CompressedSize: uint32(len(payload)),
				RawSize:        uint32(len(payload)),
				Offset:         uint64(payloadOffset),
			}},
			Variants: []format.V3VariantMeta{{
				Level:            "v1",
				UncompressedSize: uint64(len(payload)),
				OrigSHA256:       payloadSum,
				Extents: []format.V3Extent{{
					BlockIdx: 0,
					Length:   uint32(len(payload)),
				}},
			}},
		}
		if withDict {
			v3.DictID = 1
		}
		if _, err := format.WriteV3IndexAndTrailer(&buf, &v3, idxOffset); err != nil {
			return err
		}
		return os.WriteFile(path, buf.Bytes(), testExecMode)
	}
	idx := &format.Index{
		TargetOS:         goosLinux,
		TargetArch:       archAMD64,
		AppName:          "bench",
		DictionaryOffset: int64(len("STUB")),
		DictionarySize:   int64(len(dict)),
		DictionarySHA256: hex.EncodeToString(dictSum[:]),
		Variants: []format.VariantEntry{{
			Level:            "v1",
			Offset:           payloadOffset,
			CompressedSize:   int64(len(payload)),
			UncompressedSize: int64(len(payload)),
			SHA256:           hex.EncodeToString(payloadSum[:]),
			Compression:      CodecNone,
		}},
	}
	if _, err := format.WriteIndexAndTrailerWithVersion(&buf, idx, idxOffset, format.FormatVersion2); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), testExecMode)
}

func TestRunWithMockDepsAndWriteArtifacts(t *testing.T) {
	t.Parallel()
	outDir := filepath.Join(t.TempDir(), "results")
	cfg := Config{
		RepoRoot:         t.TempDir(),
		BaseRepo:         t.TempDir(),
		OutputDir:        outDir,
		Arch:             archAMD64,
		CgroupRoot:       "/sys/fs/cgroup/mock",
		HelperBinary:     "/bin/true",
		StartupBlocks:    testTwoBlocks,
		PackBlocks:       testOneBlock,
		Formats:          []int{format.FormatVersion2, format.FormatVersion3},
		Profiles:         []string{ProfileFull, ProfileMinimal},
		Codecs:           []string{CodecZstd},
		MemoryBudgetsMiB: []int{DefaultBudgetLowMiB, DefaultBudgetUnbounded},
		LogWriter:        io.Discard,
	}
	cfg.ApplyDefaults()
	rep, err := runWithDeps(context.Background(), cfg, fakeRunDeps{headRepo: cfg.RepoRoot, baseRepo: cfg.BaseRepo})
	require.NoError(t, err)
	assert.Len(t, rep.Arms, 1+2*2*2+2*2)
	assert.NotEmpty(t, rep.Comparisons)
	assert.Equal(t, DecisionInconclusive, rep.ADR0014.Recommendation)

	sumsData, err := os.ReadFile(filepath.Join(outDir, "SHA256SUMS"))
	require.NoError(t, err)
	for line := range strings.SplitSeq(strings.TrimSpace(string(sumsData)), "\n") {
		fields := strings.Fields(line)
		require.Len(t, fields, testTwoBlocks)
		content, readErr := os.ReadFile(filepath.Join(outDir, fields[1]))
		require.NoError(t, readErr)
		got := sha256.Sum256(content)
		assert.Equal(t, fields[0], hex.EncodeToString(got[:]), fields[1])
	}
}

func TestLinuxPlatformDepsUnitSmoke(t *testing.T) {
	if runtime.GOOS != goosLinux || (runtime.GOARCH != archAMD64 && runtime.GOARCH != archARM64) {
		t.Skip("Linux amd64/arm64 trampoline and git unit smoke only")
	}
	t.Parallel()

	tmp := t.TempDir()
	headRepo := filepath.Join(tmp, "head")
	baseRepo := filepath.Join(tmp, "base")
	for _, dir := range []string{
		filepath.Join(headRepo, "rust"),
		filepath.Join(baseRepo, "cmd", "microfat-stub"),
	} {
		require.NoError(t, os.MkdirAll(dir, dirPerm))
	}
	require.NoError(t, os.WriteFile(filepath.Join(headRepo, "rust", "Cargo.toml"), []byte("[workspace]\n"), testFileMode))
	for _, repo := range []string{headRepo, baseRepo} {
		initEmptyGitRepo(t, repo, "init")
	}

	fakeGo := filepath.Join(tmp, "go")
	fakeCargo := filepath.Join(tmp, "cargo")
	goScript := "#!/bin/sh\nset -eu\nout=''\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = -o ]; then shift; out=$1; fi\n  shift\ndone\n" +
		"printf '#!/bin/sh\\nexit 0\\n' > \"$out\"\nchmod +x \"$out\"\n"
	cargoScript := "#!/bin/sh\nset -eu\ntarget='' tdir='' crate=''\nwhile [ $# -gt 0 ]; do\n" +
		"  case \"$1\" in --target) shift; target=$1;; --target-dir) shift; tdir=$1;; -p) shift; crate=$1;; esac\n" +
		"  shift\ndone\nmkdir -p \"$tdir/$target/release\"\n" +
		"printf '#!/bin/sh\\nexit 0\\n' > \"$tdir/$target/release/$crate\"\nchmod +x \"$tdir/$target/release/$crate\"\n"
	require.NoError(t, os.WriteFile(fakeGo, []byte(goScript), testExecMode))
	require.NoError(t, os.WriteFile(fakeCargo, []byte(cargoScript), testExecMode))

	cfg := DefaultConfig()
	cfg.RepoRoot = headRepo
	cfg.BaseRepo = baseRepo
	cfg.OutputDir = filepath.Join(tmp, "out")
	cfg.Profiles = []string{ProfileMinimal}
	cfg.Codecs = []string{CodecNone}
	cfg.GoBinary = fakeGo
	cfg.CargoBinary = fakeCargo
	cfg.LogWriter = io.Discard
	cfg.ApplyDefaults()

	workDir := filepath.Join(tmp, "work")
	require.NoError(t, os.MkdirAll(workDir, dirPerm))
	deps := linuxPlatformDeps{}
	info, products, err := deps.prepareEnvironment(context.Background(), cfg, workDir)
	require.NoError(t, err)
	assert.Equal(t, runtime.GOARCH, info.GOARCH)
	require.FileExists(t, products.Trampoline)
	require.FileExists(t, products.Stubs[RevisionCurrent][ProfileMinimal])
	require.FileExists(t, products.Stubs[RevisionBaseline][ProfileMinimal])

	okOut := deps.execMeasured(context.Background(), cfg, products, execRequest{
		Binary: testShell,
		Args:   []string{"-c", "exit 0"},
	})
	assert.Zero(t, okOut.ExitCode)
	assert.Positive(t, okOut.WallNS)
	assert.Equal(t, sourceTrampolineRusage, okOut.PeakSource)

	failOut := deps.execMeasured(context.Background(), cfg, products, execRequest{
		Binary: testShell,
		Args:   []string{"-c", "exit " + strconv.Itoa(testExitCodeSeven)},
	})
	assert.Equal(t, testExitCodeSeven, failOut.ExitCode)
	assert.Empty(t, failOut.ErrText)

	badCfg := cfg
	badCfg.CgroupRoot = filepath.Join(tmp, "missing-cgroup")
	badCfg.HelperBinary = "/bin/true"
	badOut := deps.execMeasured(context.Background(), badCfg, products, execRequest{
		Binary:        testShell,
		Args:          []string{"-c", "exit 0"},
		BudgetMiB:     testBudget32MiB,
		EnforceCgroup: true,
	})
	assert.Equal(t, -1, badOut.ExitCode)
	assert.NotEmpty(t, badOut.ErrText)

	realRunCfg := cfg
	realRunCfg.OutputDir = filepath.Join(tmp, "run-out")
	realRunCfg.StartupBlocks = testOneBlock
	realRunCfg.PackBlocks = testOneBlock
	realRunCfg.Formats = []int{format.FormatVersion2}
	realRunCfg.WorkloadArgs = []string{"-version"}
	realRep, runRealErr := Run(context.Background(), realRunCfg)
	require.NoError(t, runRealErr)
	assert.NotEmpty(t, realRep.Packs)
	assert.NotEmpty(t, realRep.Packs[0].Error)
}

type mockSandbox struct {
	swapPath string
	peak     int64
	peakSrc  string
	oom      float64
	oomKill  float64
}

func (m mockSandbox) Wrap(_ string, spec process.Spec) process.Spec { return spec }
func (m mockSandbox) SwapMaxPath() string                           { return m.swapPath }
func (m mockSandbox) PeakMemoryBytes() (int64, string, error)       { return m.peak, m.peakSrc, nil }
func (m mockSandbox) Read(phase string) map[string]schema.Measurement {
	return map[string]schema.Measurement{
		cgroupOOMEventMetric: schema.Measured(m.oom, "count", phase, sourceCgroupPeak),
		cgroupOOMKillMetric:  schema.Measured(m.oomKill, "count", phase, sourceCgroupPeak),
	}
}

func TestMeasureInSandboxAndErrorPaths(t *testing.T) {
	t.Parallel()
	swap := filepath.Join(t.TempDir(), "memory.swap.max")
	sb := mockSandbox{swapPath: swap, peak: testFakeRSSBytes, peakSrc: "cgroup/memory.peak", oom: 1, oomKill: 1}
	cfg := Config{HelperBinary: "/bin/true"}

	okRes := measureInSandbox(context.Background(), sb, cfg, execRequest{
		Binary: testShell, Args: []string{"-c", "exit 0"}, BudgetMiB: DefaultBudgetLowMiB,
	})
	assert.Zero(t, okRes.ExitCode)
	assert.Equal(t, testFakeRSSBytes, okRes.PeakRSSBytes)
	assert.Equal(t, int64(1), okRes.OOMEvents)
	assert.Equal(t, int64(1), okRes.OOMKills)
	data, err := os.ReadFile(swap)
	require.NoError(t, err)
	assert.Equal(t, "0", string(data))

	failRes := measureInSandbox(context.Background(), mockSandbox{}, cfg, execRequest{
		Binary: testShell, Args: []string{"-c", "echo fail >&2; exit 2"}, BudgetMiB: 0,
	})
	assert.Equal(t, testTwoBlocks, failRes.ExitCode)
	assert.Contains(t, failRes.ErrText, "fail")
	assert.Zero(t, measurementInt(schema.Measurement{}))

	psb := preparedSandbox{&system.Sandbox{}}
	assert.Empty(t, psb.SwapMaxPath())
	psb.Paths = []string{"/tmp/cg"}
	assert.Equal(t, "/tmp/cg/memory.swap.max", psb.SwapMaxPath())

	outDir := filepath.Join(t.TempDir(), "partial")
	partialCfg := Config{
		RepoRoot: t.TempDir(), OutputDir: outDir, Arch: archAMD64,
		StartupBlocks: testOneBlock, PackBlocks: testOneBlock,
		Formats: []int{format.FormatVersion2}, Profiles: []string{ProfileFull},
		Codecs: []string{CodecNone}, MemoryBudgetsMiB: []int{DefaultBudgetUnbounded},
		LogWriter: &bytes.Buffer{},
	}
	partialCfg.ApplyDefaults()
	rep, err := runWithDeps(context.Background(), partialCfg, failingPackDeps{})
	require.NoError(t, err)
	assert.NotEmpty(t, rep.Startups)
	assert.NotEmpty(t, rep.Envelopes)
	var sawMissing bool
	for _, s := range rep.Startups {
		if strings.Contains(s.Error, "missing packed artifact") {
			sawMissing = true
			break
		}
	}
	assert.True(t, sawMissing)

	_, err = gitRevParse(context.Background(), t.TempDir())
	require.Error(t, err)

	nonFat := filepath.Join(t.TempDir(), "plain")
	require.NoError(t, os.WriteFile(nonFat, []byte("plain bytes"), testFileMode))
	_, err = inspectArtifact(nonFat, "x", 0, false)
	require.Error(t, err)
	metaNative, err := inspectArtifact(nonFat, "x", 0, true)
	require.NoError(t, err)
	assert.Equal(t, 1, metaNative.VariantCount)

	fileAsDir := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(fileAsDir, []byte("file"), testFileMode))
	require.Error(t, WriteArtifacts(fileAsDir, *rep))

	failScript := filepath.Join(t.TempDir(), "fail-tool")
	require.NoError(t, os.WriteFile(failScript, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), testExecMode))
	tmpOut := filepath.Join(t.TempDir(), "out")
	require.Error(t, buildGoBinary(context.Background(), failScript, t.TempDir(), "./cmd/x", tmpOut, "v1", archAMD64, ""))
	require.Error(t, buildRustStub(context.Background(), failScript, t.TempDir(), tmpOut, archAMD64, ProfileFull, t.TempDir()))

	tramp, err := system.BuildTrampolineELF(runtime.GOARCH)
	require.NoError(t, err)
	trampPath := filepath.Join(t.TempDir(), "tramp")
	require.NoError(t, os.WriteFile(trampPath, tramp, testExecMode))
	missingExec := execIsolated(context.Background(), trampPath, execRequest{Binary: filepath.Join(t.TempDir(), "no-such-bin")})
	assert.Equal(t, -1, missingExec.ExitCode)
	assert.NotEmpty(t, missingExec.ErrText)

	badBuild := cfgWithMissingGit(t)
	_, _, prepErr := linuxPlatformDeps{}.prepareEnvironment(context.Background(), badBuild, t.TempDir())
	require.Error(t, prepErr)
	badBuild.Arch = "invalid"
	_, _, archErr := linuxPlatformDeps{}.prepareEnvironment(context.Background(), badBuild, t.TempDir())
	require.Error(t, archErr)

	_, missStubErr := collectPackBlocks(context.Background(), partialCfg, fakeRunDeps{}, buildProductSet{},
		t.TempDir(), []Arm{{ID: "x", Revision: RevisionCurrent, Profile: ProfileFull}}, map[string]string{}, map[string]ArtifactMeta{})
	require.Error(t, missStubErr)
	nilPacks, nilPackErr := collectPackBlocks(context.Background(), partialCfg, fakeRunDeps{}, buildProductSet{},
		t.TempDir(), nil, map[string]string{}, map[string]ArtifactMeta{})
	require.NoError(t, nilPackErr)
	assert.Nil(t, nilPacks)
	assert.Zero(t, cachedStubSize(filepath.Join(t.TempDir(), "missing"), map[string]int64{}))
	logStep(nil, "ignored %s", "msg")
	_, found := matchingArm(nil, RevisionCurrent, format.FormatVersion2, ProfileFull, CodecNone, false)
	assert.False(t, found)

	emptyEnvRep := *rep
	emptyEnvRep.Envelopes = nil
	assert.NotContains(t, FormatSummaryMarkdown(emptyEnvRep), "Memory Envelope Observations")

	_, dupErr := ComputeComparisons(partialCfg,
		[]Arm{{ID: ArmIDNative, NativeOnly: true}, {ID: "cand", Revision: RevisionCurrent, Profile: ProfileFull, Codec: CodecNone}},
		map[string]ArtifactMeta{}, nil, []StartupObservation{
			{ArmID: ArmIDNative, Mode: ModeNative, Block: -1, WallNS: testFakeBaseWall},
			{ArmID: "cand", Mode: ModeColdMemfd, Block: -1, WallNS: testFakeBaseWall},
		})
	require.Error(t, dupErr)
	assert.Nil(t, buildStartupPairs("unknown_metric", "a", "b", indexedObs{}, false))

	partialCfg.Codecs = []string{CodecZstd}
	v3NoV2 := []Arm{{
		ID:       ArmID(RevisionCurrent, format.FormatVersion3, ProfileFull, CodecZstd, false),
		Revision: RevisionCurrent, Format: format.FormatVersion3, Profile: ProfileFull, Codec: CodecZstd,
	}}
	v3Comps, err := ComputeComparisons(partialCfg, v3NoV2, map[string]ArtifactMeta{}, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, v3Comps)

	noRSSComps, err := ComputeComparisons(partialCfg,
		[]Arm{
			{ID: ArmIDNative, Revision: RevisionCurrent, NativeOnly: true},
			{ID: "a-f2", Revision: RevisionCurrent, Format: format.FormatVersion2, Profile: ProfileFull, Codec: CodecZstd},
			{ID: "a-f3", Revision: RevisionCurrent, Format: format.FormatVersion3, Profile: ProfileFull, Codec: CodecZstd},
		},
		map[string]ArtifactMeta{},
		[]PackObservation{{ArmID: "a-f2", Block: 0, WallNS: 1}, {ArmID: "a-f3", Block: 0, WallNS: testTwoBlocks}},
		[]StartupObservation{
			{ArmID: ArmIDNative, Mode: ModeNative, Block: 0, WallNS: 1},
			{ArmID: "a-f2", Mode: ModeColdMemfd, Block: 0, WallNS: 1},
			{ArmID: "a-f3", Mode: ModeColdMemfd, Block: 0, WallNS: testTwoBlocks},
		})
	require.NoError(t, err)
	assert.NotEmpty(t, noRSSComps)
	assert.Nil(t, buildPackPairs("pack_rss_bytes", "a-f2", "missing", indexedObs{}))

	_, err = buildWorkloadVariants(context.Background(), badBuild, fileAsDir, []string{"v1"})
	require.Error(t, err)
	missRepo := t.TempDir()
	_, err = buildWorkloadVariants(context.Background(), badBuild, t.TempDir(), []string{"v1"})
	require.Error(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(missRepo, "cmd", "microfat-stub"), dirPerm))
	_, stubErr := buildRevisionStubs(context.Background(), badBuild, missRepo, t.TempDir(), "tag", "v1")
	require.Error(t, stubErr)
	badGitBase := t.TempDir()
	_, _, gitFail := linuxPlatformDeps{}.prepareEnvironment(context.Background(), Config{
		RepoRoot: filepath.Dir(failScript), OutputDir: t.TempDir(), Arch: runtime.GOARCH,
		StartupBlocks: testOneBlock, PackBlocks: testOneBlock, Formats: []int{format.FormatVersion2},
		Profiles: []string{ProfileFull}, Codecs: []string{CodecNone},
	}, t.TempDir())
	require.Error(t, gitFail)

	headOnlyGit := filepath.Join(t.TempDir(), "git-head")
	require.NoError(t, os.MkdirAll(headOnlyGit, dirPerm))
	initEmptyGitRepo(t, headOnlyGit, "x")
	_, _, baseGitErr := linuxPlatformDeps{}.prepareEnvironment(context.Background(), Config{
		RepoRoot: headOnlyGit, BaseRepo: badGitBase, OutputDir: t.TempDir(), Arch: runtime.GOARCH,
		GoBinary: failScript, StartupBlocks: testOneBlock, PackBlocks: testOneBlock,
		Formats: []int{format.FormatVersion2}, Profiles: []string{ProfileFull}, Codecs: []string{CodecNone},
	}, t.TempDir())
	require.Error(t, baseGitErr)
	_, _, buildStepErr := linuxPlatformDeps{}.prepareEnvironment(context.Background(), Config{
		RepoRoot: headOnlyGit, OutputDir: t.TempDir(), Arch: runtime.GOARCH,
		GoBinary: failScript, StartupBlocks: testOneBlock, PackBlocks: testOneBlock,
		Formats: []int{format.FormatVersion2}, Profiles: []string{ProfileFull}, Codecs: []string{CodecNone},
	}, t.TempDir())
	require.Error(t, buildStepErr)

	_, missInspectErr := inspectArtifact(filepath.Join(t.TempDir(), "nofile"), "x", 0, true)
	require.Error(t, missInspectErr)
	_, writeFailRunErr := runWithDeps(context.Background(), partialCfgWithOut(fileAsDir), fakeRunDeps{})
	require.Error(t, writeFailRunErr)
	_, prepFailRunErr := runWithDeps(context.Background(), partialCfgWithOut(t.TempDir()), errPrepDeps{})
	require.Error(t, prepFailRunErr)

	passThreeScript := filepath.Join(t.TempDir(), "pass-three")
	passScriptBody := "#!/bin/sh\nset -eu\ncnt=\"$0.cnt\"\nn=0\nif [ -f \"$cnt\" ]; then n=$(cat \"$cnt\"); fi\n" +
		"n=$((n+1)); printf '%s' \"$n\" > \"$cnt\"\nif [ \"$n\" -gt 3 ]; then exit 1; fi\nout=''\n" +
		"while [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then shift; out=$1; fi; shift; done\n" +
		"printf '#!/bin/sh\\nexit 0\\n' > \"$out\"\nchmod +x \"$out\"\n"
	require.NoError(t, os.WriteFile(passThreeScript, []byte(passScriptBody), testExecMode))
	_, _, stubStepErr := linuxPlatformDeps{}.prepareEnvironment(context.Background(), Config{
		RepoRoot: headOnlyGit, OutputDir: t.TempDir(), Arch: runtime.GOARCH, GoBinary: passThreeScript, CargoBinary: failScript,
		StartupBlocks: testOneBlock, PackBlocks: testOneBlock, Formats: []int{format.FormatVersion2},
		Profiles: []string{ProfileFull}, Codecs: []string{CodecNone},
	}, t.TempDir())
	require.Error(t, stubStepErr)

	_, packMkdirErr := collectPackBlocks(context.Background(), partialCfg, fakeRunDeps{}, buildProductSet{},
		fileAsDir, []Arm{{ID: "x"}}, map[string]string{}, map[string]ArtifactMeta{})
	require.Error(t, packMkdirErr)
	_, startMkdirErr := collectStartupBlocks(context.Background(), partialCfg, fakeRunDeps{}, buildProductSet{},
		fileAsDir, []Arm{{ID: ArmIDNative, NativeOnly: true}}, map[string]string{})
	require.Error(t, startMkdirErr)
	_, envMkdirErr := collectMemoryEnvelopes(context.Background(), partialCfg, fakeRunDeps{}, buildProductSet{},
		fileAsDir, []Arm{{ID: ArmIDNative, NativeOnly: true}}, map[string]string{})
	require.Error(t, envMkdirErr)

	var zeroCfg Config
	zeroCfg.ApplyDefaults()
	assert.NotNil(t, zeroCfg.LogWriter)

	var eqComps []PairedComparison
	eqArts := map[string]ArtifactMeta{
		ArmID(RevisionCurrent, format.FormatVersion2, ProfileMinimal, CodecZstd, false): {Bytes: testBaseSizeBytes},
		ArmID(RevisionCurrent, format.FormatVersion3, ProfileMinimal, CodecZstd, false): {Bytes: testBaseSizeBytes},
	}
	var eqStartups []StartupObservation
	for block := range testBlockPairsSix {
		eqStartups = append(eqStartups,
			StartupObservation{ArmID: ArmID(RevisionCurrent, format.FormatVersion2, ProfileMinimal, CodecZstd, false),
				Mode: ModeColdMemfd, Block: block, WallNS: testFakeBaseWall},
			StartupObservation{ArmID: ArmID(RevisionCurrent, format.FormatVersion3, ProfileMinimal, CodecZstd, false),
				Mode: ModeColdMemfd, Block: block, WallNS: testFakeBaseWall},
		)
	}
	eqComps, err = ComputeComparisons(Config{Revision: RevisionCurrent, Seed: 1, Formats: []int{format.FormatVersion2, format.FormatVersion3},
		Profiles: []string{ProfileMinimal}, Codecs: []string{CodecZstd}},
		BuildArms(Config{Revision: RevisionCurrent, Formats: []int{format.FormatVersion2, format.FormatVersion3},
			Profiles: []string{ProfileMinimal}, Codecs: []string{CodecZstd}}),
		eqArts, nil, eqStartups)
	require.NoError(t, err)
	eqDec := SummarizeADR0014(eqComps, nil)
	assert.Equal(t, DecisionOptIn, eqDec.Recommendation)

	f2Cand := Arm{ID: "c-f2", Revision: RevisionCurrent, Format: format.FormatVersion2, Profile: ProfileFull, Codec: CodecNone}
	f3Cand := Arm{ID: "c-f3", Revision: RevisionCurrent, Format: format.FormatVersion3, Profile: ProfileFull, Codec: CodecNone}
	bF2 := Arm{ID: "b-f2", Revision: RevisionBaseline, Format: format.FormatVersion2, Profile: ProfileFull, Codec: CodecNone}
	_, v3PairErr := ComputeComparisons(Config{Revision: RevisionCurrent, Seed: 1}, []Arm{f2Cand, f3Cand}, nil, nil,
		[]StartupObservation{
			{ArmID: f2Cand.ID, Mode: ModeColdMemfd, Block: -1, WallNS: 1},
			{ArmID: f3Cand.ID, Mode: ModeColdMemfd, Block: -1, WallNS: 1},
		})
	require.Error(t, v3PairErr)
	_, basePairErr := ComputeComparisons(Config{Revision: RevisionCurrent, BaseRevision: RevisionBaseline, Seed: 1},
		[]Arm{f2Cand, bF2}, nil, nil,
		[]StartupObservation{
			{ArmID: bF2.ID, Mode: ModeColdMemfd, Block: -1, WallNS: 1},
			{ArmID: f2Cand.ID, Mode: ModeColdMemfd, Block: -1, WallNS: 1},
		})
	require.Error(t, basePairErr)
	noBaseComps, err := ComputeComparisons(Config{Revision: RevisionCurrent, BaseRevision: RevisionBaseline, Seed: 1},
		[]Arm{f2Cand}, nil, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, noBaseComps)

	require.Error(t, WriteArtifacts(t.TempDir(), Report{Arms: []ArmSummary{{SizeRatio: math.NaN()}}}))
	blockedDir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(blockedDir, "comparisons.tsv"), dirPerm))
	require.Error(t, WriteArtifacts(blockedDir, Report{}))

	_, badNativeErr := runWithDeps(context.Background(), partialCfgWithOut(t.TempDir()), badNativeDeps{})
	require.Error(t, badNativeErr)
	_, missPackerErr := runWithDeps(context.Background(), partialCfgWithOut(t.TempDir()), emptyPackerDeps{})
	require.Error(t, missPackerErr)
	_, badPackOutErr := runWithDeps(context.Background(), partialCfgWithOut(t.TempDir()), invalidFatOutDeps{})
	require.Error(t, badPackOutErr)

	noopScript := filepath.Join(t.TempDir(), "noop")
	require.NoError(t, os.WriteFile(noopScript, []byte("#!/bin/sh\nexit 0\n"), testExecMode))
	require.Error(t, buildRustStub(context.Background(), noopScript, t.TempDir(), tmpOut, archAMD64, ProfileFull, t.TempDir()))

	const (
		goHeadPackerCount = 4
		goBasePackerCount = 5
	)
	for _, limit := range []int{goHeadPackerCount, goBasePackerCount} {
		cntScript := filepath.Join(t.TempDir(), "pass-n-"+strconv.Itoa(limit))
		body := "#!/bin/sh\nset -eu\ncnt=\"$0.cnt\"\nn=0\nif [ -f \"$cnt\" ]; then n=$(cat \"$cnt\"); fi\n" +
			"n=$((n+1)); printf '%s' \"$n\" > \"$cnt\"\nif [ \"$n\" -gt " + strconv.Itoa(limit) + " ]; then exit 1; fi\nout=''\n" +
			"while [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then shift; out=$1; fi; shift; done\n" +
			"printf '#!/bin/sh\\nexit 0\\n' > \"$out\"\nchmod +x \"$out\"\n"
		require.NoError(t, os.WriteFile(cntScript, []byte(body), testExecMode))
		_, _, baseFailErr := linuxPlatformDeps{}.prepareEnvironment(context.Background(), Config{
			RepoRoot: headOnlyGit, BaseRepo: baseRepoWithStub(t), OutputDir: t.TempDir(), Arch: runtime.GOARCH,
			GoBinary: cntScript, CargoBinary: failScript, StartupBlocks: testOneBlock, PackBlocks: testOneBlock,
			Formats: []int{format.FormatVersion2}, Profiles: []string{ProfileFull}, Codecs: []string{CodecNone},
		}, t.TempDir())
		require.Error(t, baseFailErr)
	}

	sigOut := execIsolated(context.Background(), trampPath, execRequest{Binary: testShell, Args: []string{"-c", "kill -9 $$"}})
	assert.NotEmpty(t, sigOut.ErrText)

	relCgOut := execInCgroup(context.Background(), Config{CgroupRoot: "relative/cgroup"}, execRequest{Binary: testShell})
	assert.Equal(t, -1, relCgOut.ExitCode)
	assert.NotEmpty(t, relCgOut.ErrText)

	canceledCtx, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	missingStart := measureInSandbox(canceledCtx, mockSandbox{}, Config{HelperBinary: "/nonexistent/helper"},
		execRequest{Binary: testShell})
	assert.Equal(t, -1, missingStart.ExitCode)
	assert.NotEmpty(t, missingStart.ErrText)

	quietFail := measureInSandbox(context.Background(), mockSandbox{}, Config{HelperBinary: "/bin/true"},
		execRequest{Binary: testShell, Args: []string{"-c", "exit 2"}})
	assert.Equal(t, testTwoBlocks, quietFail.ExitCode)
	assert.NotEmpty(t, quietFail.ErrText)
}

func initEmptyGitRepo(t *testing.T, repo, msg string) {
	t.Helper()
	for _, gitArgs := range [][]string{
		{"init", "--quiet"},
		{"-c", "user.name=t", "-c", "user.email=t@invalid", "commit", "--allow-empty", "--quiet", "-m", msg},
	} {
		_, stderr, err := process.Run(context.Background(), process.Spec{Path: "git", Args: gitArgs, Dir: repo})
		require.NoError(t, err, "%s", stderr)
	}
}

func baseRepoWithStub(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "base")
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "cmd", "microfat-stub"), dirPerm))
	initEmptyGitRepo(t, repo, "b")
	return repo
}

type badNativeDeps struct{ fakeRunDeps }

func (badNativeDeps) prepareEnvironment(ctx context.Context, cfg Config, workDir string) (EnvironmentInfo, buildProductSet, error) {
	info, p, err := fakeRunDeps{}.prepareEnvironment(ctx, cfg, workDir)
	p.NativePath = filepath.Join(workDir, "missing-native")
	return info, p, err
}

type emptyPackerDeps struct{ fakeRunDeps }

func (emptyPackerDeps) prepareEnvironment(ctx context.Context, cfg Config, workDir string) (EnvironmentInfo, buildProductSet, error) {
	info, p, err := fakeRunDeps{}.prepareEnvironment(ctx, cfg, workDir)
	p.Packers = nil
	return info, p, err
}

type invalidFatOutDeps struct{}

func (invalidFatOutDeps) execMeasured(_ context.Context, _ Config, _ buildProductSet, req execRequest) execOutcome {
	for i, arg := range req.Args {
		if arg == "-o" && i+1 < len(req.Args) {
			_ = os.WriteFile(req.Args[i+1], []byte("plain-not-fat"), testFileMode)
			return execOutcome{WallNS: 1}
		}
	}
	return execOutcome{WallNS: 1}
}

func (invalidFatOutDeps) prepareEnvironment(ctx context.Context, cfg Config, workDir string) (EnvironmentInfo, buildProductSet, error) {
	return fakeRunDeps{}.prepareEnvironment(ctx, cfg, workDir)
}

type errPrepDeps struct{ fakeRunDeps }

func (errPrepDeps) prepareEnvironment(context.Context, Config, string) (EnvironmentInfo, buildProductSet, error) {
	return EnvironmentInfo{}, buildProductSet{}, os.ErrNotExist
}

func partialCfgWithOut(out string) Config {
	c := DefaultConfig()
	c.RepoRoot, c.OutputDir, c.StartupBlocks, c.PackBlocks, c.LogWriter = out, out, testOneBlock, testOneBlock, io.Discard
	c.Formats, c.Profiles, c.Codecs, c.MemoryBudgetsMiB = []int{format.FormatVersion2}, []string{ProfileFull}, []string{CodecNone}, nil
	c.ApplyDefaults()
	return c
}

func cfgWithMissingGit(t *testing.T) Config {
	t.Helper()
	cfg := DefaultConfig()
	cfg.RepoRoot = t.TempDir()
	cfg.OutputDir = t.TempDir()
	cfg.ApplyDefaults()
	return cfg
}

type failingPackDeps struct{ fakeRunDeps }

func (failingPackDeps) execMeasured(ctx context.Context, cfg Config, p buildProductSet, req execRequest) execOutcome {
	for _, a := range req.Args {
		if a == packCmdName {
			return execOutcome{ExitCode: 1, ErrText: "pack failed"}
		}
	}
	return fakeRunDeps{}.execMeasured(ctx, cfg, p, req)
}

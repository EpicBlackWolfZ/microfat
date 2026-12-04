package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/nodewright/microfat/internal/v050bench"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunMainDispatchAndFlags(t *testing.T) {
	t.Parallel()

	t.Run("flag_parsing_with_base_repo", func(t *testing.T) {
		t.Parallel()
		const (
			wantStartup = 6
			wantPack    = 3
			wantSeed    = uint64(42)
			wantF2      = 2
			wantF3      = 3
			wantLowMiB  = 128
			wantMidMiB  = 256
		)
		var gotCfg v050bench.Config
		var out, errBuf bytes.Buffer
		err := runMain([]string{
			"-repo", "/tmp/head",
			"-base-repo", "/tmp/base",
			"-output", "/tmp/out",
			"-cgroup-root", "/sys/fs/cgroup/microfat-ci-1",
			"-startup-blocks", "6",
			"-pack-blocks", "3",
			"-seed", "42",
			"-formats", "2, 3",
			"-profiles", "minimal",
			"-codecs", "none,zstd",
			"-budgets", "128,256,0",
		}, &out, &errBuf, func(_ context.Context, cfg v050bench.Config) (*v050bench.Report, error) {
			gotCfg = cfg
			return &v050bench.Report{
				ADR0014: v050bench.ADR0014Decision{Recommendation: v050bench.DecisionDefaultCandidate},
				Arms:    make([]v050bench.ArmSummary, 1),
			}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, "/tmp/head", gotCfg.RepoRoot)
		assert.Equal(t, "/tmp/base", gotCfg.BaseRepo)
		assert.Equal(t, v050bench.RevisionBaseline, gotCfg.BaseRevision)
		assert.Equal(t, "/sys/fs/cgroup/microfat-ci-1", gotCfg.CgroupRoot)
		assert.Equal(t, []int{wantF2, wantF3}, gotCfg.Formats)
		assert.Equal(t, []string{"minimal"}, gotCfg.Profiles)
		assert.Equal(t, []string{"none", "zstd"}, gotCfg.Codecs)
		assert.Equal(t, []int{wantLowMiB, wantMidMiB, 0}, gotCfg.MemoryBudgetsMiB)
		assert.Equal(t, wantStartup, gotCfg.StartupBlocks)
		assert.Equal(t, wantPack, gotCfg.PackBlocks)
		assert.Equal(t, wantSeed, gotCfg.Seed)
		assert.Contains(t, out.String(), "ADR-0014 recommendation: default-candidate")
	})

	t.Run("flag_and_parse_errors", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			args []string
		}{
			{name: "bad_flag", args: []string{"-unknown-flag"}},
			{name: "bad_formats", args: []string{"-formats", "two"}},
			{name: "bad_budgets", args: []string{"-budgets", "128,bad"}},
			{name: "bad_child_argc", args: []string{"benchmark", "child"}},
			{name: "bad_child_json", args: []string{"benchmark", "child", "{not-json"}},
			{name: "bad_child_exec", args: []string{"benchmark", "child", `{"path":"/bin/true","procs":["/nonexistent/cgroup.procs"]}`}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var out, errBuf bytes.Buffer
				err := runMain(tc.args, &out, &errBuf, func(context.Context, v050bench.Config) (*v050bench.Report, error) {
					return nil, errors.New("unexpected collector call")
				})
				require.Error(t, err)
			})
		}
	})

	t.Run("collector_error_propagates", func(t *testing.T) {
		t.Parallel()
		var out, errBuf bytes.Buffer
		want := errors.New("collection failed")
		code := execute([]string{"-repo", "/tmp/head"}, &out, &errBuf, func(context.Context, v050bench.Config) (*v050bench.Report, error) {
			return nil, want
		})
		assert.Equal(t, 1, code)
		assert.Contains(t, errBuf.String(), "collection failed")

		var okOut, okErr bytes.Buffer
		okCode := execute([]string{"-repo", "/tmp/head"}, &okOut, &okErr, func(context.Context, v050bench.Config) (*v050bench.Report, error) {
			return &v050bench.Report{
				ADR0014: v050bench.ADR0014Decision{Recommendation: v050bench.DecisionOptIn},
			}, nil
		})
		assert.Zero(t, okCode)
		assert.Contains(t, okOut.String(), "ADR-0014 recommendation: opt-in")
	})

	t.Run("main_entrypoint", func(t *testing.T) {
		if os.Getenv("V050_BENCH_MAIN_HELPER") == "1" {
			os.Args = []string{"v050-bench", "-unknown-flag"}
			main()
			return
		}
		t.Parallel()
		cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestRunMainDispatchAndFlags/main_entrypoint$")
		cmd.Env = append(os.Environ(), "V050_BENCH_MAIN_HELPER=1")
		err := cmd.Run()
		require.Error(t, err)
	})
}

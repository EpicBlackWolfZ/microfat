package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/vex"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	cmdGenerate  = "generate"
	cmdVerify    = "verify"
	flagBaseline = "--baseline"
	flagOutput   = "--output"
)

func TestGenerateAndVerifyEndToEnd(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1796256000")

	work := t.TempDir()
	reportDir := filepath.Join(work, "reports")
	require.NoError(t, os.MkdirAll(filepath.Join(reportDir, "subdir"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(reportDir, "notes.txt"), []byte("ignored"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(reportDir, "root.log"), []byte(strings.Join([]string{
		"Vulnerability #1: GO-2026-9001",
		"    Demo Go finding",
		"  Found in: example.com/demo@v1.0.0",
		"  Fixed in: example.com/demo@v1.0.1",
	}, "\n")), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(reportDir, "rust-source.log"), []byte(strings.Join([]string{
		"Crate:   examplecrate",
		"Version: 0.2.0",
		"Title:   Demo issue",
		"ID:      RUSTSEC-2026-1234",
		"Solution: Upgrade to >=0.2.1",
	}, "\n")), 0o644))

	amdHash := strings.Repeat("a", 64)
	armHash := strings.Repeat("b", 64)
	instHash := strings.Repeat("c", 64)
	checksumsPath := filepath.Join(work, "checksums.txt")
	checksumLines := strings.Join([]string{
		amdHash + "  microfat_0.5.0_linux_amd64.tar.gz",
		armHash + "  microfat_0.5.0_linux_arm64.tar.gz",
		instHash + "  microfat-install_0.5.0_linux_amd64",
		instHash + "  microfat-install_0.5.0_custom",
		amdHash + "  microfat_0.5.0_linux_amd64.tar.gz.spdx.json",
		amdHash + "  microfat-install_0.5.0_linux_amd64.cyclonedx.json",
		amdHash + "  microfat-install_0.5.0_linux_amd64.sig",
		"not-a-hash  microfat_0.5.0_linux_amd64.tar.gz",
		"malformed line",
	}, "\n")
	require.NoError(t, os.WriteFile(checksumsPath, []byte(checksumLines), 0o644))

	baselinePath := filepath.Join("..", "..", "..", ".config", "vex-baseline.json")
	outputPath := filepath.Join(work, "out", "microfat_0.5.0.openvex.json")

	var stderr bytes.Buffer
	code := run([]string{
		cmdGenerate,
		flagBaseline, baselinePath,
		"--report-dir", reportDir,
		"--checksums", checksumsPath,
		"--version", "v0.5.0",
		flagOutput, outputPath,
	}, &stderr)
	require.Equal(t, 0, code, stderr.String())

	code = run([]string{cmdVerify, outputPath}, &stderr)
	require.Equal(t, 0, code, stderr.String())

	data, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	doc, err := vex.ReadDocument(data)
	require.NoError(t, err)
	require.Len(t, doc.Statements, 3)
	assert.Equal(t, "GO-2026-6865", doc.Statements[0].Vulnerability.Name)
	assert.Equal(t, "GO-2026-9001", doc.Statements[1].Vulnerability.Name)
	assert.Equal(t, "RUSTSEC-2026-1234", doc.Statements[2].Vulnerability.Name)
	assert.Equal(t, vex.StatusAffected, doc.Statements[2].Status)
	assert.Len(t, doc.Statements[0].Products, 5)

	// Re-run with empty SOURCE_DATE_EPOCH -> fails clearly.
	t.Setenv("SOURCE_DATE_EPOCH", "")
	code = run([]string{cmdGenerate, flagOutput, outputPath}, &stderr)
	require.Equal(t, 1, code)
	require.Contains(t, stderr.String(), "SOURCE_DATE_EPOCH")
}

func TestCLIErrorPaths(t *testing.T) {
	work := t.TempDir()
	baselinePath := filepath.Join("..", "..", "..", ".config", "vex-baseline.json")

	oversized := filepath.Join(work, "huge.json")
	require.NoError(t, os.WriteFile(oversized, make([]byte, vex.MaxDocumentBytes+1), 0o644))

	badLogDir := filepath.Join(work, "badlogs")
	require.NoError(t, os.MkdirAll(badLogDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(badLogDir, "rust-source.log"), make([]byte, vex.MaxDocumentBytes+1), 0o644))

	emptyReports := filepath.Join(work, "empty")
	require.NoError(t, os.MkdirAll(emptyReports, 0o755))

	checksumsPath := filepath.Join(work, "checksums.txt")
	require.NoError(t, os.WriteFile(checksumsPath, []byte(strings.Repeat("d", 64)+"  microfat_0.5.0_linux_amd64.tar.gz\n"), 0o644))

	validNoVerOut := filepath.Join(work, "nover.openvex.json")
	var stderr bytes.Buffer
	t.Setenv("SOURCE_DATE_EPOCH", "1796256000")
	require.Equal(t, 0, run([]string{
		cmdGenerate, flagBaseline, baselinePath, "--checksums", checksumsPath, flagOutput, validNoVerOut,
	}, &stderr), stderr.String())

	cases := []struct {
		name string
		args []string
	}{
		{name: "no_args", args: nil},
		{name: "unknown_subcmd", args: []string{"bogus"}},
		{name: "bad_flag", args: []string{cmdGenerate, "--nope"}},
		{name: "extra_positional", args: []string{cmdGenerate, flagOutput, validNoVerOut, "extra"}},
		{name: "missing_output", args: []string{cmdGenerate, flagBaseline, baselinePath}},
		{name: "missing_baseline", args: []string{cmdGenerate, flagBaseline, filepath.Join(work, "missing.json"), flagOutput, validNoVerOut}},
		{
			name: "missing_reports",
			args: []string{cmdGenerate, flagBaseline, baselinePath, "--report-dir", filepath.Join(work, "missing"), flagOutput, validNoVerOut},
		},
		{
			name: "oversized_report",
			args: []string{cmdGenerate, flagBaseline, baselinePath, "--report-dir", badLogDir, flagOutput, validNoVerOut},
		},
		{
			name: "missing_checksums",
			args: []string{cmdGenerate, flagBaseline, baselinePath, "--checksums", filepath.Join(work, "nope.txt"), flagOutput, validNoVerOut},
		},
		{name: "empty_vex_doc", args: []string{cmdGenerate, flagBaseline, "", "--report-dir", emptyReports, flagOutput, validNoVerOut}},
		{
			name: "parent_is_file",
			args: []string{cmdGenerate, flagBaseline, baselinePath, flagOutput, filepath.Join(checksumsPath, "child.json")},
		},
		{name: "unwritable_output", args: []string{cmdGenerate, flagBaseline, baselinePath, flagOutput, work}},
		{name: "verify_no_paths", args: []string{cmdVerify}},
		{name: "verify_missing_file", args: []string{cmdVerify, filepath.Join(work, "absent.json")}},
		{name: "verify_oversized", args: []string{cmdVerify, oversized}},
		{name: "verify_invalid_json", args: []string{cmdVerify, checksumsPath}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var errBuf bytes.Buffer
			require.Equal(t, 1, run(tc.args, &errBuf))
			assert.NotEmpty(t, errBuf.String())
		})
	}

	// Non-numeric SOURCE_DATE_EPOCH
	t.Setenv("SOURCE_DATE_EPOCH", "abc")
	var errBuf bytes.Buffer
	require.Equal(t, 1, run([]string{cmdGenerate, flagBaseline, baselinePath, flagOutput, validNoVerOut}, &errBuf))
	require.Contains(t, errBuf.String(), "SOURCE_DATE_EPOCH")

	// Unset SOURCE_DATE_EPOCH fallback uses wall clock cleanly
	require.NoError(t, os.Unsetenv("SOURCE_DATE_EPOCH"))
	errBuf.Reset()
	require.Equal(t, 0, run([]string{cmdGenerate, flagBaseline, baselinePath, flagOutput, validNoVerOut}, &errBuf), errBuf.String())
}

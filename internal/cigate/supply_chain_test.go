package cigate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/vex"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScorecardWorkflowContract(t *testing.T) {
	t.Parallel()
	w := readWorkflow(t, "scorecard.yml")
	assert.Contains(t, w.On, "branch_protection_rule")
	assert.Contains(t, w.On, "schedule")
	assert.Contains(t, w.On, "push")
	assert.Contains(t, w.On, "workflow_dispatch")
	assert.NotContains(t, w.On, eventPullRequest)
	assert.NotContains(t, w.On, "pull_request_target")

	assert.Equal(t, map[string]string{permissionContents: permissionRead}, w.Permissions)
	job, ok := w.Jobs["analysis"]
	require.True(t, ok, "scorecard.yml must define analysis job")
	assert.Positive(t, job.Timeout)
	assert.Equal(t, map[string]string{
		"security-events":  permissionWrite,
		"id-token":         permissionWrite,
		permissionContents: permissionRead,
		"actions":          permissionRead,
	}, job.Permissions)

	var foundScorecard, foundSARIF bool
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "ossf/scorecard-action@") {
			foundScorecard = true
			assert.Equal(t, "sarif", step.With["results_format"])
			assert.Equal(t, "results.sarif", step.With["results_file"])
			assert.Equal(t, true, step.With["publish_results"])
		}
		if strings.HasPrefix(step.Uses, "github/codeql-action/upload-sarif@") {
			foundSARIF = true
			assert.Equal(t, "results.sarif", step.With["sarif_file"])
		}
	}
	assert.True(t, foundScorecard, "scorecard.yml must invoke SHA-pinned ossf/scorecard-action")
	assert.True(t, foundSARIF, "scorecard.yml must upload SARIF results to code scanning")
}

func TestReleaseSLSAProvenanceContract(t *testing.T) {
	t.Parallel()
	w := readWorkflow(t, "release.yml")
	job, ok := w.Jobs["goreleaser"]
	require.True(t, ok)
	assert.Equal(t, map[string]string{
		permissionContents: permissionWrite,
		"id-token":         permissionWrite,
		"attestations":     permissionWrite,
	}, job.Permissions)

	attestIdx, verifyIdx, acquireIdx := -1, -1, -1
	for i, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "actions/attest@") {
			attestIdx = i
			assert.Equal(t, ".work/slsa-subjects.txt", step.With["subject-checksums"])
			assert.Equal(t, false, step.With["create-storage-record"])
		}
		if step.ID == "slsa-verify" {
			verifyIdx = i
			assert.Contains(t, step.Run, "go run ./internal/cmd/release-audit verify-slsa")
			assert.Contains(t, step.Run, "dist/slsa-provenance.sigstore.json")
			assert.Contains(t, step.Run, "gh release upload")
		}
		if step.Name == "Acquire exact signed draft for read-only qualification" {
			acquireIdx = i
			assert.Contains(t, step.Run, "slsa-provenance.sigstore.json")
		}
	}
	require.NotEqual(t, -1, attestIdx, "release.yml must emit SLSA v1.0 attestation")
	require.NotEqual(t, -1, verifyIdx, "release.yml must verify and upload slsa-provenance.sigstore.json")
	require.NotEqual(t, -1, acquireIdx, "release.yml must acquire signed candidate draft")
	assert.Less(t, attestIdx, verifyIdx)
	assert.Less(t, verifyIdx, acquireIdx)
}

func TestReleaseAuditSLSAProvenanceContract(t *testing.T) {
	t.Parallel()
	w := readWorkflow(t, "release-audit.yml")
	job, ok := w.Jobs["audit"]
	require.True(t, ok)

	var foundDownload, foundToolLink bool
	for _, step := range job.Steps {
		if step.ID == "release" && strings.Contains(step.Run, "slsa-provenance.sigstore.json") {
			foundDownload = true
		}
		if strings.Contains(step.Run, "for audit_tool in") && strings.Contains(step.Run, " gh") {
			foundToolLink = true
		}
	}
	assert.True(t, foundDownload, "release-audit.yml must download slsa-provenance.sigstore.json when present")
	assert.True(t, foundToolLink, "release-audit.yml must stage gh for SLSA attestation verification")
}

func TestCIBuildReproducibilityAndLicenseGates(t *testing.T) {
	t.Parallel()
	ci := readWorkflow(t, "ci.yml")
	rel := readWorkflow(t, "release.yml")

	var ciLicense, relLicense, reproCapture, reproDiff bool
	for _, step := range ci.Jobs["lint"].Steps {
		if step.ID == "license-gate" && strings.Contains(step.Run, "task lint-licenses") {
			ciLicense = true
		}
	}
	for _, step := range rel.Jobs["gate"].Steps {
		if step.ID == "license-gate" && strings.Contains(step.Run, "task lint-licenses") {
			relLicense = true
		}
	}
	for _, step := range ci.Jobs["build"].Steps {
		if strings.Contains(step.Run, "concurrent-checksums.txt") && strings.Contains(step.Run, "rm -rf rust/target") {
			reproCapture = true
		}
		if step.ID == "reproducibility-check" && strings.Contains(step.Run, "diff -u .work/repro/concurrent-checksums.txt dist/checksums.txt") {
			reproDiff = true
		}
	}
	assert.True(t, ciLicense, "ci.yml lint job must run task lint-licenses")
	assert.True(t, relLicense, "release.yml gate job must run task lint-licenses")
	assert.True(t, reproCapture, "ci.yml build job must capture concurrent checksums and clear rust/target")
	assert.True(t, reproDiff, "ci.yml build job must diff concurrent vs serialized snapshot checksums")

	taskfile, err := os.ReadFile(filepath.Join("..", "..", "Taskfile.yml"))
	require.NoError(t, err)
	text := string(taskfile)
	assert.Contains(t, text, "lint-licenses:")
	assert.Contains(t, text, "- task: lint-licenses")
	assert.Contains(t, text, "verify-reproducible:")
	assert.Contains(t, text, "scripts/verify-reproducible.sh")
}

func TestOpenVEXWorkflowAndBaselineContract(t *testing.T) {
	t.Parallel()

	baselineRaw, err := os.ReadFile(filepath.Join("..", "..", ".config", "vex-baseline.json"))
	require.NoError(t, err)
	baselineDoc, err := vex.ReadDocument(baselineRaw)
	require.NoError(t, err)
	assert.NotEmpty(t, baselineDoc.Statements)

	rel := readWorkflow(t, "release.yml")
	goreleaserJob := rel.Jobs["goreleaser"]
	slsaAttestIdx, slsaVerifyIdx, vexIdx, acquireIdx := -1, -1, -1, -1
	for i, step := range goreleaserJob.Steps {
		if step.ID == "slsa-attest" {
			slsaAttestIdx = i
			assert.Equal(t, ".work/slsa-subjects.txt", step.With["subject-checksums"])
		}
		if step.ID == "slsa-verify" {
			slsaVerifyIdx = i
		}
		if step.ID == "vex-emit" {
			vexIdx = i
			assert.Contains(t, step.Run, "go run ./internal/cmd/advisory-vex generate")
			assert.Contains(t, step.Run, "go run ./internal/cmd/advisory-vex verify")
			assert.Contains(t, step.Run, "gh release upload")
			assert.Contains(t, step.Run, ".openvex.json")
			assert.Contains(t, step.Run, "dist/checksums.txt")
			assert.Contains(t, step.Run, ".work/slsa-subjects.txt")
		}
		if step.Name == "Acquire exact signed draft for read-only qualification" {
			acquireIdx = i
			assert.Equal(t, "${{ github.repository }}", step.Env["RELEASE_REPO"])
			assert.Contains(t, step.Run, `"$RELEASE_REPO"`)
			assert.NotContains(t, step.Run, "nodewright/microfat")
		}
	}
	require.NotEqual(t, -1, slsaAttestIdx, "release.yml must emit SLSA v1.0 attestation")
	require.NotEqual(t, -1, slsaVerifyIdx, "release.yml must verify SLSA v1.0 attestation")
	require.NotEqual(t, -1, vexIdx, "release.yml must emit, verify, and upload OpenVEX advisory")
	require.NotEqual(t, -1, acquireIdx, "release.yml must acquire signed candidate draft")
	assert.Less(t, vexIdx, slsaAttestIdx)
	assert.Less(t, slsaAttestIdx, slsaVerifyIdx)
	assert.Less(t, vexIdx, slsaVerifyIdx)
	assert.Less(t, slsaVerifyIdx, acquireIdx)

	advisory := readWorkflow(t, "advisory-scan.yml")
	scanJob := advisory.Jobs["scan"]
	var foundEmit, foundUpload bool
	for _, step := range scanJob.Steps {
		if step.ID == "emit-vex" {
			foundEmit = true
			assert.Contains(t, step.Run, "go run ./internal/cmd/advisory-vex generate")
			assert.Contains(t, step.Run, "advisory.openvex.json")
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			rawPath, _ := step.With["path"].(string)
			foundUpload = strings.Contains(rawPath, "advisory.openvex.json")
		}
	}
	assert.True(t, foundEmit, "advisory-scan.yml must emit and verify OpenVEX output")
	assert.True(t, foundUpload, "advisory-scan.yml must upload advisory.openvex.json evidence")

	audit := readWorkflow(t, "release-audit.yml")
	var foundAuditVEX bool
	for _, step := range audit.Jobs["audit"].Steps {
		if strings.Contains(step.Run, "go run ./internal/cmd/advisory-vex verify") && strings.Contains(step.Run, ".openvex.json") {
			foundAuditVEX = true
			assert.Contains(t, step.Run, "slsa-provenance.sigstore.json")
			assert.Contains(t, step.Run, "exit 1")
		}
	}
	assert.True(t, foundAuditVEX, "release-audit.yml must verify and require release OpenVEX advisory for v0.5.0+")
}

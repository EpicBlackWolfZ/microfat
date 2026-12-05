package releaseaudit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nodewright/microfat/internal/inputfile"
	"github.com/nodewright/microfat/internal/releasecheck"
)

const (
	// SLSAProvenanceAsset is the signed Sigstore bundle uploaded to v0.5.0+ releases.
	SLSAProvenanceAsset = "slsa-provenance.sigstore.json"
	// SLSAPredicateTypeV1 is the canonical SLSA Provenance v1.0 predicate URI.
	SLSAPredicateTypeV1 = "https://slsa.dev/provenance/v1"
	// SLSAStatementTypeV1 is the canonical in-toto Statement v1 type URI.
	SLSAStatementTypeV1 = "https://in-toto.io/Statement/v1"
	// SLSADSSESigPayloadType is the expected DSSE payload media type for in-toto statements.
	SLSADSSESigPayloadType = "application/vnd.in-toto+json"
	// SLSABuildTypeGitHubV1 is the GitHub Actions workflow SLSA buildType URI.
	SLSABuildTypeGitHubV1 = "https://actions.github.io/buildtypes/workflow/v1"
	// SLSAWorkflowPath is the repository workflow path authorized to emit release provenance.
	SLSAWorkflowPath = ".github/workflows/release.yml"

	slsaBundleMediaTypePrefix = "application/vnd.dev.sigstore.bundle"
	slsaRunnerEnvHosted       = "github-hosted"
	slsaOIDCIssuer            = "https://token.actions.githubusercontent.com"
	maxSLSABundleBytes        = 16 * 1024 * 1024
)

type sigstoreBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificate"`
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
		TlogEntries []json.RawMessage `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	DSSEEnvelope struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	} `json:"dsseEnvelope"`
}

type inTotoStatement struct {
	Type          string          `json:"_type"`
	Subject       []inTotoSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     slsaPredicateV1 `json:"predicate"`
}

type inTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type slsaPredicateV1 struct {
	BuildDefinition struct {
		BuildType          string `json:"buildType"`
		ExternalParameters struct {
			Workflow struct {
				Ref        string `json:"ref"`
				Repository string `json:"repository"`
				Path       string `json:"path"`
			} `json:"workflow"`
		} `json:"externalParameters"`
		InternalParameters struct {
			GitHub struct {
				RunnerEnvironment string `json:"runner_environment"`
			} `json:"github"`
		} `json:"internalParameters"`
		ResolvedDependencies []struct {
			URI    string            `json:"uri"`
			Digest map[string]string `json:"digest"`
		} `json:"resolvedDependencies"`
	} `json:"buildDefinition"`
	RunDetails struct {
		Builder struct {
			ID string `json:"id"`
		} `json:"builder"`
	} `json:"runDetails"`
}

func openVEXAsset(version string) string {
	return fmt.Sprintf("microfat_%s.openvex.json", strings.TrimPrefix(version, "v"))
}

func slsaExpectedSubjects(distDir, version string, verified map[string]string) (map[string]string, error) {
	expected := maps.Clone(verified)
	if !releasecheck.UsesTR03183SBOM(version) {
		return expected, nil
	}
	vexName := openVEXAsset(version)
	vexPath := filepath.Join(distDir, vexName)
	file, info, err := inputfile.OpenRegularNoFollow(vexPath)
	if err != nil {
		return nil, fmt.Errorf("opening OpenVEX advisory %s: %w", vexName, err)
	}
	defer func() { _ = file.Close() }()
	if info.Size() <= 0 || info.Size() > maxSLSABundleBytes {
		return nil, fmt.Errorf("invalid OpenVEX advisory size or mode: %s", vexName)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maxSLSABundleBytes)); err != nil {
		return nil, fmt.Errorf("hashing OpenVEX advisory %s: %w", vexName, err)
	}
	expected[vexName] = hex.EncodeToString(hash.Sum(nil))
	return expected, nil
}

// VerifySLSAProvenance structurally validates the SLSA v1.0 provenance bundle
// and invokes `gh attestation verify` against every checksum-verified asset
// plus the release OpenVEX advisory on v0.5.0+.
func VerifySLSAProvenance(options Options, runner Runner, verified map[string]string) error {
	if !versionPattern.MatchString(options.Version) || !sourcePattern.MatchString(options.Source) {
		return errors.New("invalid release version or source SHA")
	}
	if len(verified) == 0 {
		return errors.New("slsa verification requires verified checksum subjects")
	}
	expected, err := slsaExpectedSubjects(options.Dist, options.Version, verified)
	if err != nil {
		return err
	}
	bundlePath := filepath.Join(options.Dist, SLSAProvenanceAsset)
	if err := ValidateSLSABundle(bundlePath, expected, options.Version, options.Source); err != nil {
		return err
	}
	repo := RepositoryForVersion(options.Version)
	tagRef := "refs/tags/v" + options.Version
	signerWorkflow := repo + "/" + SLSAWorkflowPath
	for _, name := range slices.Sorted(maps.Keys(expected)) {
		args := []string{
			"gh", "attestation", "verify", filepath.Join(options.Dist, name),
			"--bundle", bundlePath,
			"--repo", repo,
			"--predicate-type", SLSAPredicateTypeV1,
			"--signer-workflow", signerWorkflow,
			"--source-ref", tagRef,
			"--source-digest", options.Source,
			"--cert-oidc-issuer", slsaOIDCIssuer,
			"--deny-self-hosted-runners",
			"--digest-alg", "sha256",
		}
		if _, err := runner.Run(args, nil, true); err != nil {
			return fmt.Errorf("verifying SLSA provenance for %s: %w", name, err)
		}
	}
	return nil
}

// VerifySLSADist verifies the dist directory's checksum inventory and SLSA v1.0 provenance bundle.
func VerifySLSADist(ctx context.Context, options Options, environment []string, execute Execute) error {
	if options.Dist == "" {
		return errors.New("missing dist directory for SLSA verification")
	}
	if !versionPattern.MatchString(options.Version) || !sourcePattern.MatchString(options.Source) {
		return errors.New("invalid release version or source SHA")
	}
	var err error
	options.Dist, err = filepath.Abs(options.Dist)
	if err != nil {
		return err
	}
	checksumsPath := filepath.Join(options.Dist, "checksums.txt")
	if err := lowercaseChecksums(checksumsPath); err != nil {
		return err
	}
	contract, err := releasecheck.NewReleaseContract(options.Version)
	if err != nil {
		return err
	}
	verified, err := releasecheck.ValidateChecksums(options.Dist, contract)
	if err != nil {
		return err
	}
	outDir := options.Output
	if outDir == "" {
		tmpDir, tmpErr := os.MkdirTemp("", "microfat-slsa-audit-*")
		if tmpErr != nil {
			return tmpErr
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		outDir = tmpDir
	} else {
		outDir, err = filepath.Abs(outDir)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(outDir, directoryMode); err != nil {
			return err
		}
	}
	runner := Runner{Context: ctx, Output: outDir, Environment: CleanEnvironment(environment), Execute: execute}
	return VerifySLSAProvenance(options, runner, verified)
}

// ValidateSLSABundle enforces Sigstore bundle structure, SLSA v1.0 workflow identity,
// and exact subject-digest coverage before invoking external cryptographic verification.
func ValidateSLSABundle(bundlePath string, expected map[string]string, version, source string) error {
	if !versionPattern.MatchString(version) || !sourcePattern.MatchString(source) {
		return errors.New("invalid release version or source SHA")
	}
	if len(expected) == 0 {
		return errors.New("expected SLSA subject map cannot be empty")
	}
	raw, err := readRegularBoundedFile(bundlePath, maxSLSABundleBytes)
	if err != nil {
		return err
	}
	var bundle sigstoreBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return fmt.Errorf("decoding SLSA Sigstore bundle: %w", err)
	}
	if !strings.HasPrefix(bundle.MediaType, slsaBundleMediaTypePrefix) {
		return fmt.Errorf("unexpected SLSA bundle mediaType %q", bundle.MediaType)
	}
	if !hasVerificationMaterial(&bundle) {
		return errors.New("SLSA bundle lacks certificate or transparency log evidence")
	}
	if bundle.DSSEEnvelope.PayloadType != SLSADSSESigPayloadType ||
		len(bundle.DSSEEnvelope.Signatures) == 0 || bundle.DSSEEnvelope.Signatures[0].Sig == "" {
		return errors.New("SLSA bundle has invalid DSSE envelope")
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(bundle.DSSEEnvelope.Payload)
	if err != nil {
		return fmt.Errorf("decoding DSSE payload: %w", err)
	}
	var stmt inTotoStatement
	if err := json.Unmarshal(payloadBytes, &stmt); err != nil {
		return fmt.Errorf("decoding in-toto statement: %w", err)
	}
	if stmt.Type != SLSAStatementTypeV1 || stmt.PredicateType != SLSAPredicateTypeV1 {
		return fmt.Errorf("unexpected in-toto statement %q / predicate %q", stmt.Type, stmt.PredicateType)
	}
	if err := validateSLSASubjects(stmt.Subject, expected); err != nil {
		return err
	}
	return validateSLSAPredicate(&stmt.Predicate, version, source)
}

func readRegularBoundedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBytes {
		return nil, fmt.Errorf("invalid regular file size or mode: %s", filepath.Base(path))
	}
	file, err := os.Open(path) // #nosec G304 -- caller provides verified release artifact bundle path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds size bound: %s", filepath.Base(path))
	}
	return data, nil
}

func hasVerificationMaterial(bundle *sigstoreBundle) bool {
	if len(bundle.VerificationMaterial.TlogEntries) == 0 {
		return false
	}
	if bundle.VerificationMaterial.Certificate != nil && bundle.VerificationMaterial.Certificate.RawBytes != "" {
		return true
	}
	if bundle.VerificationMaterial.X509CertificateChain != nil &&
		len(bundle.VerificationMaterial.X509CertificateChain.Certificates) > 0 &&
		bundle.VerificationMaterial.X509CertificateChain.Certificates[0].RawBytes != "" {
		return true
	}
	return false
}

func validateSLSASubjects(subjects []inTotoSubject, expected map[string]string) error {
	if len(subjects) == 0 {
		return errors.New("SLSA statement contains no subjects")
	}
	seen := make(map[string]bool, len(subjects))
	for _, sub := range subjects {
		name := sub.Name
		wantDigest, ok := expected[name]
		if !ok {
			return fmt.Errorf("unexpected SLSA subject %q", name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate SLSA subject %q", name)
		}
		gotDigest := sub.Digest["sha256"]
		if !checksumPattern.MatchString(gotDigest) || gotDigest != wantDigest {
			return fmt.Errorf("SLSA subject %q digest mismatch", name)
		}
		seen[name] = true
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("SLSA statement covers %d of %d expected release artifacts", len(seen), len(expected))
	}
	return nil
}

func validateSLSAPredicate(pred *slsaPredicateV1, version, source string) error {
	wantRepoURL := "https://github.com/" + RepositoryForVersion(version)
	wantRef := "refs/tags/v" + version
	wantBuilder := wantRepoURL + "/" + SLSAWorkflowPath + "@" + wantRef
	wantDepURI := "git+" + wantRepoURL + "@" + wantRef

	bd := &pred.BuildDefinition
	if bd.BuildType != SLSABuildTypeGitHubV1 {
		return fmt.Errorf("unexpected SLSA buildType %q", bd.BuildType)
	}
	wf := &bd.ExternalParameters.Workflow
	if wf.Repository != wantRepoURL || wf.Path != SLSAWorkflowPath || wf.Ref != wantRef {
		return fmt.Errorf("unexpected SLSA workflow identity (%s, %s, %s)", wf.Repository, wf.Path, wf.Ref)
	}
	if bd.InternalParameters.GitHub.RunnerEnvironment != slsaRunnerEnvHosted {
		return fmt.Errorf("untrusted SLSA runner_environment %q", bd.InternalParameters.GitHub.RunnerEnvironment)
	}
	if pred.RunDetails.Builder.ID != wantBuilder {
		return fmt.Errorf("unexpected SLSA builder ID %q", pred.RunDetails.Builder.ID)
	}
	for _, dep := range bd.ResolvedDependencies {
		if dep.URI == wantDepURI && dep.Digest["gitCommit"] == source {
			return nil
		}
	}
	return fmt.Errorf("SLSA provenance missing resolved source dependency %s@%s", wantDepURI, source)
}

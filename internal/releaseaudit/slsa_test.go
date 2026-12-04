package releaseaudit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nodewright/microfat/benchmarks/process"
	"github.com/nodewright/microfat/internal/releasecheck"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildValidStatement(subjects []inTotoSubject, version, source string) inTotoStatement {
	var stmt inTotoStatement
	stmt.Type = SLSAStatementTypeV1
	stmt.PredicateType = SLSAPredicateTypeV1
	stmt.Subject = subjects
	stmt.Predicate.BuildDefinition.BuildType = SLSABuildTypeGitHubV1
	stmt.Predicate.BuildDefinition.ExternalParameters.Workflow.Repository = "https://github.com/" + Repository
	stmt.Predicate.BuildDefinition.ExternalParameters.Workflow.Path = SLSAWorkflowPath
	stmt.Predicate.BuildDefinition.ExternalParameters.Workflow.Ref = "refs/tags/v" + version
	stmt.Predicate.BuildDefinition.InternalParameters.GitHub.RunnerEnvironment = slsaRunnerEnvHosted
	stmt.Predicate.BuildDefinition.ResolvedDependencies = []struct {
		URI    string            `json:"uri"`
		Digest map[string]string `json:"digest"`
	}{
		{
			URI:    "git+https://github.com/" + Repository + "@refs/tags/v" + version,
			Digest: map[string]string{"gitCommit": source},
		},
	}
	stmt.Predicate.RunDetails.Builder.ID = "https://github.com/" + Repository + "/" + SLSAWorkflowPath + "@refs/tags/v" + version
	return stmt
}

func buildValidSigstoreBundle(t *testing.T, stmt inTotoStatement, useChain bool) []byte {
	t.Helper()
	stmtBytes, err := json.Marshal(stmt)
	require.NoError(t, err)

	var bundle sigstoreBundle
	bundle.MediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	if useChain {
		bundle.VerificationMaterial.X509CertificateChain = &struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		}{
			Certificates: []struct {
				RawBytes string `json:"rawBytes"`
			}{{RawBytes: "Y2VydA=="}},
		}
	} else {
		bundle.VerificationMaterial.Certificate = &struct {
			RawBytes string `json:"rawBytes"`
		}{RawBytes: "Y2VydA=="}
	}
	bundle.VerificationMaterial.TlogEntries = []json.RawMessage{json.RawMessage(`{"logIndex":"1"}`)}
	bundle.DSSEEnvelope.PayloadType = SLSADSSESigPayloadType
	bundle.DSSEEnvelope.Payload = base64.StdEncoding.EncodeToString(stmtBytes)
	bundle.DSSEEnvelope.Signatures = []struct {
		Sig string `json:"sig"`
	}{{Sig: "c2ln"}}

	raw, err := json.Marshal(bundle)
	require.NoError(t, err)
	return raw
}

func slsaFixtureDist(t *testing.T, version, source string) (string, map[string]string) {
	t.Helper()
	dist := t.TempDir()
	contract, err := releasecheck.NewReleaseContract(version)
	require.NoError(t, err)
	spdx, err := os.ReadFile("../sbom/testdata/archive.spdx.json")
	require.NoError(t, err)
	cdx, err := os.ReadFile("../sbom/testdata/archive.cdx.json")
	require.NoError(t, err)
	expected := make(map[string]string, len(contract.ExpectedPayloadNames)+1)
	var rows []string
	var subjects []inTotoSubject
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range contract.ExpectedPayloadNames {
			if !yield(k) {
				return
			}
		}
	}) {
		content := []byte("fixture-" + name)
		switch {
		case strings.HasSuffix(name, ".spdx.json"):
			content = spdx
		case strings.HasSuffix(name, ".cyclonedx.json"):
			content = cdx
		}
		fullPath := filepath.Join(dist, name)
		require.NoError(t, os.WriteFile(fullPath, content, fileMode))
		sum := sha256.Sum256(content)
		digest := hex.EncodeToString(sum[:])
		expected[name] = digest
		rows = append(rows, digest+"  "+name)
		subjects = append(subjects, inTotoSubject{Name: name, Digest: map[string]string{"sha256": digest}})
	}
	if releasecheck.UsesTR03183SBOM(version) {
		vexName := "microfat_" + strings.TrimPrefix(version, "v") + ".openvex.json"
		vexContent := []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"nodewright","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[]}`)
		require.NoError(t, os.WriteFile(filepath.Join(dist, vexName), vexContent, fileMode))
		sum := sha256.Sum256(vexContent)
		digest := hex.EncodeToString(sum[:])
		expected[vexName] = digest
		subjects = append(subjects, inTotoSubject{Name: vexName, Digest: map[string]string{"sha256": digest}})
	}
	require.NoError(t, os.WriteFile(filepath.Join(dist, "checksums.txt"), []byte(strings.Join(rows, "\n")+"\n"), fileMode))
	require.NoError(t, os.WriteFile(filepath.Join(dist, "checksums.txt.sig"), []byte(`{"sig":"fixture"}`), fileMode))
	stmt := buildValidStatement(subjects, version, source)
	bundleBytes := buildValidSigstoreBundle(t, stmt, false)
	require.NoError(t, os.WriteFile(filepath.Join(dist, SLSAProvenanceAsset), bundleBytes, fileMode))
	return dist, expected
}

func TestValidateSLSABundleVariants(t *testing.T) {
	t.Parallel()
	const version = "0.5.0"
	source := strings.Repeat("a", 40)
	dist, expected := slsaFixtureDist(t, version, source)
	bundlePath := filepath.Join(dist, SLSAProvenanceAsset)

	require.NoError(t, ValidateSLSABundle(bundlePath, expected, version, source))

	var baseSubjects []inTotoSubject
	for name, digest := range expected {
		baseSubjects = append(baseSubjects, inTotoSubject{Name: name, Digest: map[string]string{"sha256": digest}})
	}
	chainPath := filepath.Join(t.TempDir(), SLSAProvenanceAsset)
	chainBundle := buildValidSigstoreBundle(t, buildValidStatement(baseSubjects, version, source), true)
	require.NoError(t, os.WriteFile(chainPath, chainBundle, fileMode))
	require.NoError(t, ValidateSLSABundle(chainPath, expected, version, source))

	require.Error(t, ValidateSLSABundle(bundlePath, expected, "v0.5.0", source))
	require.Error(t, ValidateSLSABundle(bundlePath, expected, version, "invalid-source"))
	require.Error(t, ValidateSLSABundle(bundlePath, nil, version, source))
	require.Error(t, ValidateSLSABundle(filepath.Join(dist, "missing.json"), expected, version, source))

	symlinkPath := filepath.Join(t.TempDir(), SLSAProvenanceAsset)
	require.NoError(t, os.Symlink(bundlePath, symlinkPath))
	require.Error(t, ValidateSLSABundle(symlinkPath, expected, version, source))

	emptyPath := filepath.Join(t.TempDir(), SLSAProvenanceAsset)
	require.NoError(t, os.WriteFile(emptyPath, nil, fileMode))
	require.Error(t, ValidateSLSABundle(emptyPath, expected, version, source))

	badJSONPath := filepath.Join(t.TempDir(), SLSAProvenanceAsset)
	require.NoError(t, os.WriteFile(badJSONPath, []byte("{"), fileMode))
	require.Error(t, ValidateSLSABundle(badJSONPath, expected, version, source))

	mutatedCases := map[string]func(b *sigstoreBundle, s *inTotoStatement){
		"wrong_media_type": func(b *sigstoreBundle, _ *inTotoStatement) { b.MediaType = "application/json" },
		"missing_cert": func(b *sigstoreBundle, _ *inTotoStatement) {
			b.VerificationMaterial.Certificate = nil
			b.VerificationMaterial.X509CertificateChain = nil
		},
		"missing_tlog":       func(b *sigstoreBundle, _ *inTotoStatement) { b.VerificationMaterial.TlogEntries = nil },
		"wrong_payload_type": func(b *sigstoreBundle, _ *inTotoStatement) { b.DSSEEnvelope.PayloadType = "text/plain" },
		"missing_signature":  func(b *sigstoreBundle, _ *inTotoStatement) { b.DSSEEnvelope.Signatures = nil },
		"bad_base64":         func(b *sigstoreBundle, _ *inTotoStatement) { b.DSSEEnvelope.Payload = "!!!not-base64!!!" },
		"wrong_stmt_type":    func(_ *sigstoreBundle, s *inTotoStatement) { s.Type = "https://example.com/bad" },
		"wrong_pred_type":    func(_ *sigstoreBundle, s *inTotoStatement) { s.PredicateType = "https://slsa.dev/provenance/v0.2" },
		"empty_subjects":     func(_ *sigstoreBundle, s *inTotoStatement) { s.Subject = nil },
		"extra_subject": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Subject = append(s.Subject, inTotoSubject{Name: "extra.bin", Digest: map[string]string{"sha256": strings.Repeat("b", 64)}})
		},
		"duplicate_subject": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Subject[1].Name = s.Subject[0].Name
		},
		"digest_mismatch": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Subject[0].Digest["sha256"] = strings.Repeat("f", 64)
		},
		"missing_subject": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Subject = s.Subject[:len(s.Subject)-1]
		},
		"wrong_build_type": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Predicate.BuildDefinition.BuildType = "https://example.com/custom"
		},
		"wrong_repo": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Predicate.BuildDefinition.ExternalParameters.Workflow.Repository = "https://github.com/evil/fork"
		},
		"wrong_workflow_path": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Predicate.BuildDefinition.ExternalParameters.Workflow.Path = ".github/workflows/ci.yml"
		},
		"wrong_workflow_ref": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Predicate.BuildDefinition.ExternalParameters.Workflow.Ref = "refs/heads/main"
		},
		"self_hosted_runner": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Predicate.BuildDefinition.InternalParameters.GitHub.RunnerEnvironment = "self-hosted"
		},
		"wrong_builder_id": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Predicate.RunDetails.Builder.ID = "https://github.com/evil/builder"
		},
		"wrong_commit": func(_ *sigstoreBundle, s *inTotoStatement) {
			s.Predicate.BuildDefinition.ResolvedDependencies[0].Digest["gitCommit"] = strings.Repeat("b", 40)
		},
		"bad_stmt_json": func(b *sigstoreBundle, _ *inTotoStatement) {
			b.DSSEEnvelope.Payload = base64.StdEncoding.EncodeToString([]byte("{"))
		},
	}

	for name, mutate := range mutatedCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			subjects := make([]inTotoSubject, len(baseSubjects))
			for i, s := range baseSubjects {
				subjects[i] = inTotoSubject{Name: s.Name, Digest: maps.Clone(s.Digest)}
			}
			stmt := buildValidStatement(subjects, version, source)
			raw := buildValidSigstoreBundle(t, stmt, false)
			var bundle sigstoreBundle
			require.NoError(t, json.Unmarshal(raw, &bundle))
			mutate(&bundle, &stmt)
			if name != "bad_base64" && name != "bad_stmt_json" {
				stmtBytes, mErr := json.Marshal(stmt)
				require.NoError(t, mErr)
				bundle.DSSEEnvelope.Payload = base64.StdEncoding.EncodeToString(stmtBytes)
			}
			encoded, err := json.Marshal(bundle)
			require.NoError(t, err)
			p := filepath.Join(t.TempDir(), SLSAProvenanceAsset)
			require.NoError(t, os.WriteFile(p, encoded, fileMode))
			require.Error(t, ValidateSLSABundle(p, expected, version, source))
		})
	}
}

func TestVerifySLSAProvenanceAndDist(t *testing.T) {
	t.Parallel()
	const version = "0.5.0"
	source := strings.Repeat("c", 40)
	dist, expected := slsaFixtureDist(t, version, source)

	var seenSubjects []string
	outDir := filepath.Join(t.TempDir(), "audit-out")
	err := VerifySLSADist(t.Context(), Options{Dist: dist, Output: outDir, Version: version, Source: source},
		[]string{"PATH=/usr/bin"}, func(_ context.Context, spec process.Spec) (Result, error) {
			require.Equal(t, "gh", spec.Path)
			require.GreaterOrEqual(t, len(spec.Args), 3)
			require.Equal(t, "attestation", spec.Args[0])
			require.Equal(t, "verify", spec.Args[1])
			seenSubjects = append(seenSubjects, filepath.Base(spec.Args[2]))
			require.Contains(t, spec.Args, filepath.Join(dist, SLSAProvenanceAsset))
			require.Contains(t, spec.Args, "--repo")
			require.Contains(t, spec.Args, Repository)
			require.Contains(t, spec.Args, SLSAPredicateTypeV1)
			require.Contains(t, spec.Args, Repository+"/"+SLSAWorkflowPath)
			require.Contains(t, spec.Args, "refs/tags/v"+version)
			require.Contains(t, spec.Args, source)
			require.Contains(t, spec.Args, "--deny-self-hosted-runners")
			return Result{}, nil
		})
	require.NoError(t, err)
	assert.Len(t, seenSubjects, len(expected))
	require.FileExists(t, filepath.Join(outDir, "commands.jsonl"))

	// Without --output, VerifySLSADist creates and cleans a temporary runner directory.
	require.NoError(t, VerifySLSADist(t.Context(), Options{Dist: dist, Version: version, Source: source},
		nil, func(context.Context, process.Spec) (Result, error) { return Result{}, nil }))

	// Runner failure fails closed.
	err = VerifySLSADist(t.Context(), Options{Dist: dist, Version: version, Source: source},
		nil, func(context.Context, process.Spec) (Result, error) { return Result{}, errors.New("gh rejected") })
	require.ErrorContains(t, err, "gh rejected")

	// Missing dist / invalid version / invalid source / broken checksums / unwritable output / invalid VerifySLSAProvenance inputs.
	require.Error(t, VerifySLSADist(t.Context(), Options{Version: version, Source: source}, nil, nil))
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: dist, Version: "v0.5.0", Source: source}, nil, nil))
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: dist, Version: version, Source: "invalid-source"}, nil, nil))
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: t.TempDir(), Version: version, Source: source}, nil, nil))

	badChecksumDist, _ := slsaFixtureDist(t, version, source)
	write(t, filepath.Join(badChecksumDist, "checksums.txt"), "deadbeef  microfat_0.5.0_linux_amd64.tar.gz\n")
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: badChecksumDist, Version: version, Source: source}, nil, nil))

	wrongDigestDist, _ := slsaFixtureDist(t, version, source)
	write(t, filepath.Join(wrongDigestDist, "checksums.txt"),
		strings.Repeat("0", 64)+"  microfat_0.5.0_linux_amd64.tar.gz\n")
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: wrongDigestDist, Version: version, Source: source}, nil, nil))

	if os.Geteuid() != 0 {
		unreadableBundle := filepath.Join(t.TempDir(), SLSAProvenanceAsset)
		require.NoError(t, os.WriteFile(unreadableBundle, []byte("{}"), 0o000))
		_, err := readRegularBoundedFile(unreadableBundle, maxSLSABundleBytes)
		require.Error(t, err)
	}

	fileOut := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(fileOut, []byte("x"), fileMode))
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: dist, Output: fileOut, Version: version, Source: source}, nil, nil))

	require.Error(t, VerifySLSAProvenance(Options{Dist: dist, Version: "invalid-ver", Source: source}, Runner{}, expected))
	require.Error(t, VerifySLSAProvenance(Options{Dist: dist, Version: version, Source: source}, Runner{}, nil))

	// OpenVEX advisory is required in SLSA subjects for v0.5.0+ and verified against the bundle.
	vexName := "microfat_" + version + ".openvex.json"
	verifiedWithoutVEX := maps.Clone(expected)
	delete(verifiedWithoutVEX, vexName)
	var attestSubjects []string
	require.NoError(t, VerifySLSAProvenance(Options{Dist: dist, Output: t.TempDir(), Version: version, Source: source},
		Runner{Output: t.TempDir(), Execute: func(_ context.Context, spec process.Spec) (Result, error) {
			attestSubjects = append(attestSubjects, filepath.Base(spec.Args[2]))
			return Result{}, nil
		}}, verifiedWithoutVEX))
	assert.Contains(t, attestSubjects, vexName)
	assert.NotContains(t, verifiedWithoutVEX, vexName)

	// Missing, symlinked, empty, or post-signing-modified OpenVEX advisory must fail closed.
	missingVEXDist, _ := slsaFixtureDist(t, version, source)
	require.NoError(t, os.Remove(filepath.Join(missingVEXDist, vexName)))
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: missingVEXDist, Version: version, Source: source}, nil, nil))

	symlinkVEXDist, _ := slsaFixtureDist(t, version, source)
	vexPath := filepath.Join(symlinkVEXDist, vexName)
	targetPath := filepath.Join(symlinkVEXDist, "vex-target.json")
	require.NoError(t, os.Rename(vexPath, targetPath))
	require.NoError(t, os.Symlink(targetPath, vexPath))
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: symlinkVEXDist, Version: version, Source: source}, nil, nil))

	emptyVEXDist, _ := slsaFixtureDist(t, version, source)
	require.NoError(t, os.WriteFile(filepath.Join(emptyVEXDist, vexName), nil, fileMode))
	require.Error(t, VerifySLSADist(t.Context(), Options{Dist: emptyVEXDist, Version: version, Source: source}, nil, nil))

	tamperedVEXDist, _ := slsaFixtureDist(t, version, source)
	require.NoError(t, os.WriteFile(filepath.Join(tamperedVEXDist, vexName), []byte(`{"tampered":true}`), fileMode))
	require.ErrorContains(t, VerifySLSADist(t.Context(), Options{Dist: tamperedVEXDist, Version: version, Source: source}, nil, nil),
		"digest mismatch")

	// Pre-v0.5.0 subject lists do not require an OpenVEX file.
	legacySubjects, err := slsaExpectedSubjects(t.TempDir(), "0.4.1", map[string]string{"a": strings.Repeat("1", 64)})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"a": strings.Repeat("1", 64)}, legacySubjects)
}

func TestRepositoryForVersion(t *testing.T) {
	t.Parallel()
	assert.Equal(t, LegacyRepository, RepositoryForVersion("0.2.4"))
	assert.Equal(t, LegacyRepository, RepositoryForVersion("0.4.1"))
	assert.Equal(t, Repository, RepositoryForVersion("0.5.0"))
	assert.Equal(t, Repository, RepositoryForVersion("0.5.0-SNAPSHOT-123"))
}

func TestRunRequiresSLSAProvenanceForV050(t *testing.T) {
	t.Parallel()
	const version = "0.5.0"
	source := strings.Repeat("d", 40)
	dist, _ := slsaFixtureDist(t, version, source)
	require.NoError(t, os.Remove(filepath.Join(dist, SLSAProvenanceAsset)))

	// Missing SLSA bundle fails closed in Run after Cosign authentication and before extraction.
	outMissing := filepath.Join(t.TempDir(), "out-missing")
	opts := Options{Dist: dist, Output: outMissing, Version: version, Source: source, Arch: runtime.GOARCH}
	cosignCalled := false
	err := Run(t.Context(), opts, os.Stdout, nil, func(_ context.Context, spec process.Spec) (Result, error) {
		require.Equal(t, "cosign", spec.Path)
		cosignCalled = true
		return Result{}, nil
	})
	require.Error(t, err)
	require.True(t, cosignCalled)
	assert.NoDirExists(t, filepath.Join(outMissing, "products"))

	// With a valid bundle, Run reaches gh attestation verify before archive extraction.
	distValid, _ := slsaFixtureDist(t, version, source)
	outValid := filepath.Join(t.TempDir(), "out-valid")
	optsValid := Options{Dist: distValid, Output: outValid, Version: version, Source: source, Arch: runtime.GOARCH}
	ghCalls := 0
	err = Run(t.Context(), optsValid, os.Stdout, nil, func(_ context.Context, spec process.Spec) (Result, error) {
		if spec.Path == "gh" {
			ghCalls++
		}
		return Result{}, nil
	})
	require.Error(t, err)
	assert.Positive(t, ghCalls)
}

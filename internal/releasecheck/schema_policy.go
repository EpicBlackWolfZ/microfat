package releasecheck

import (
	"strconv"
	"strings"
)

// UsesModernSBOM selects the v0.2.5 schema contract, including its snapshots.
// Unrecognized release versions fail closed to the modern contract.
func UsesModernSBOM(version string) bool {
	const firstModernMinor, firstModernPatch = 2, 5
	return versionAtLeast(version, firstModernMinor, firstModernPatch)
}

// UsesInstallerHelper selects the v0.3.0 inventory, including its snapshots.
// Unknown versions require the expanded contract rather than omitting helpers.
func UsesInstallerHelper(version string) bool {
	const firstInstallerMinor = 3
	return versionAtLeast(version, firstInstallerMinor, 0)
}

// UsesRustStubs selects v0.5.0+ archives, where outer launcher stubs are Rust musl binaries.
// Unknown versions fail closed to the Rust stub contract.
func UsesRustStubs(version string) bool {
	const firstRustStubMinor = 5
	return versionAtLeast(version, firstRustStubMinor, 0)
}

// UsesFormatV3 selects v0.5.0+ release audit matrices supporting Format v3 containers.
func UsesFormatV3(version string) bool {
	return UsesRustStubs(version)
}

// UsesSLSAProvenance selects v0.5.0+ releases that emit and require signed SLSA v1.0 provenance.
func UsesSLSAProvenance(version string) bool {
	return UsesRustStubs(version)
}

// UsesTR03183SBOM selects v0.5.0+ releases enforcing BSI TR-03183-2 and NTIA SBOM completeness.
func UsesTR03183SBOM(version string) bool {
	return UsesRustStubs(version)
}

func versionAtLeast(version string, minor, patch int) bool {
	const versionParts = 3
	base, _, _ := strings.Cut(strings.TrimPrefix(version, "v"), "-")
	base, _, _ = strings.Cut(base, "+")
	parts := strings.Split(base, ".")
	if len(parts) != versionParts {
		return true
	}
	numbers := make([]int, versionParts)
	for index, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 {
			return true
		}
		numbers[index] = value
	}
	return numbers[0] > 0 || numbers[1] > minor || (numbers[1] == minor && numbers[2] >= patch)
}

func modernArchive(facts *ArchiveFacts) bool {
	identity, err := ParseReleaseArtifactName(facts.ArchiveName)
	return err != nil || UsesModernSBOM(identity.Version)
}

package builder

import (
	"path/filepath"
	"testing"

	"github.com/EpicBlackWolfZ/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManifestFormatVersionParsingAndValidation(t *testing.T) {
	t.Parallel()

	mV3YAML, err := ParseManifest([]byte("name: app\nformat_version: 3\nvariants:\n  - level: v1\n"), ".yaml")
	require.NoError(t, err)
	assert.Equal(t, format.FormatVersion3, mV3YAML.FormatVersion)
	require.NoError(t, ValidateManifest(mV3YAML))

	mV1, err := ParseManifest([]byte("{\"format_version\": 1, \"variants\": [{\"level\": \"v1\"}]}"), ".json")
	require.NoError(t, err)
	err = ValidateManifest(mV1)
	require.ErrorIs(t, err, ErrInvalidManifest)
	require.ErrorIs(t, err, format.ErrUnsupportedVersion)

	mInvalid, err := ParseManifest([]byte("format_version: 99\nvariants:\n  - level: v1\n"), ".yaml")
	require.NoError(t, err)
	err = ValidateManifest(mInvalid)
	require.ErrorIs(t, err, format.ErrUnsupportedVersion)
}

func TestAssemblePackOptionsFormatVersionPrecedence(t *testing.T) {
	t.Parallel()

	m := &Manifest{TargetOS: testOSLinux, TargetArch: testArchAMD64, FormatVersion: format.FormatVersion3}
	compiled := map[string]string{"v1": filepath.Join(t.TempDir(), "v1")}

	// Omitted CLI FormatVersion honors manifest format_version: 3.
	packOpts := assemblePackOptions(m, "stub", "out", "app", compiled, BuildOptions{})
	assert.Equal(t, format.FormatVersion3, packOpts.FormatVersion)

	// Explicit CLI FormatVersion overrides manifest format_version.
	packOptsOverride := assemblePackOptions(m, "stub", "out", "app", compiled, BuildOptions{FormatVersion: format.FormatVersion2})
	assert.Equal(t, format.FormatVersion2, packOptsOverride.FormatVersion)

	// Valid BuildOptions check accepts both FormatVersion2 and FormatVersion3 cleanly.
	require.NoError(t, validateBuildOptions(m, BuildOptions{FormatVersion: format.FormatVersion3}))
	require.NoError(t, validateBuildOptions(m, BuildOptions{FormatVersion: format.FormatVersion2}))
}

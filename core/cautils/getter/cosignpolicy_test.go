package getter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyCosignPolicy(t *testing.T) {
	inputs := map[string][]string{
		"cosignRekorURL":               {"https://cluster.invalid"},
		"cosignRequireTransparencyLog": {"false"},
		"trustedCosignIdentities":      {"cluster signer"},
		"other":                        {"keep"},
	}
	t.Setenv(cosignPolicyFile, "")
	require.NoError(t, os.Unsetenv(cosignPolicyFile))
	got, err := ApplyCosignPolicy(inputs)
	require.NoError(t, err)
	require.Equal(t, inputs, got)
	assert.Empty(t, CosignPolicyInputs())

	path := filepath.Join(t.TempDir(), "operator.json")
	t.Setenv(cosignPolicyFile, path)
	write := func(contents string) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	}
	write(`{"trustedCosignPublicKeys":["operator"],"cosignRequireTransparencyLog":["false"]}`)
	got, err = ApplyCosignPolicy(inputs)
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{
		"trustedCosignPublicKeys": {"operator"}, "cosignRequireTransparencyLog": {"false"}, "other": {"keep"},
	}, got)
	assert.Equal(t, []string{"https://cluster.invalid"}, inputs["cosignRekorURL"])
	assert.NotContains(t, inputs, "trustedCosignPublicKeys")
	// The policy owns all four, also the two it does not set.
	assert.ElementsMatch(t, []string{"trustedCosignPublicKeys", "trustedCosignIdentities", "cosignRequireTransparencyLog", "cosignRekorURL"}, CosignPolicyInputs())

	// A later scan must read the new policy even if the input source was cached.
	write(`{"trustedCosignIdentities":["issuer subject"],"cosignRekorURL":["https://rekor.internal:8443/log"]}`)
	got, err = ApplyCosignPolicy(inputs)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://rekor.internal:8443/log"}, got["cosignRekorURL"])
	assert.NotContains(t, got, "cosignRequireTransparencyLog")
}

func TestApplyCosignPolicyRejectsInvalidConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operator.json")
	t.Setenv(cosignPolicyFile, path)
	for _, body := range []string{
		`{`, `{}`, `null`, `{"trustedCosignIdentities":[" "]}`,
		`{"trustedCosignPublicKeys":["key"],"unknown":[]}`,
		`{"trustedCosignPublicKeys":["key"],"cosignRequireTransparencyLog":["false","true"]}`,
		`{"trustedCosignPublicKeys":["key"],"cosignRequireTransparencyLog":["typo"]}`,
		`{"trustedCosignPublicKeys":["key"],"cosignRekorURL":[]}`,
		`{"trustedCosignPublicKeys":["key"],"cosignRekorURL":["http://rekor.invalid"]}`,
		`{"trustedCosignPublicKeys":["key"],"cosignRekorURL":["https://user@rekor.invalid"]}`,
	} {
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		got, err := ApplyCosignPolicy(map[string][]string{"trustedCosignPublicKeys": {"cluster"}})
		require.ErrorContains(t, err, cosignPolicyFile, body)
		assert.Nil(t, got)
	}
	t.Setenv(cosignPolicyFile, "relative.json")
	_, err := ApplyCosignPolicy(nil)
	require.ErrorContains(t, err, "absolute path")
}

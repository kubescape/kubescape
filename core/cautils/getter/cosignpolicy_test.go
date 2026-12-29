package getter

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func expectedPolicyDigest(t *testing.T, contents string) string {
	t.Helper()
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(contents)))
}

func TestApplyCosignPolicy(t *testing.T) {
	inputs := map[string][]string{
		"cosignRekorURL":               {"https://cluster.invalid"},
		"cosignRequireTransparencyLog": {"false"},
		"trustedCosignIdentities":      {"cluster signer"},
		"other":                        {"keep"},
	}
	t.Setenv(cosignPolicyFile, "")
	require.NoError(t, os.Unsetenv(cosignPolicyFile))
	got, digest, err := ApplyCosignPolicy(inputs)
	require.NoError(t, err)
	require.Equal(t, inputs, got)
	assert.Empty(t, digest, "no policy is configured")
	assert.Empty(t, CosignPolicyInputs())

	path := filepath.Join(t.TempDir(), "operator.json")
	t.Setenv(cosignPolicyFile, path)
	write := func(contents string) string {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
		return contents
	}
	first := write(`{"trustedCosignPublicKeys":["operator"],"cosignRequireTransparencyLog":["false"]}`)
	got, digest, err = ApplyCosignPolicy(inputs)
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{
		"trustedCosignPublicKeys": {"operator"}, "cosignRequireTransparencyLog": {"false"}, "other": {"keep"},
	}, got)
	assert.Equal(t, []string{"https://cluster.invalid"}, inputs["cosignRekorURL"])
	assert.NotContains(t, inputs, "trustedCosignPublicKeys")
	// The policy owns all four, also the two it does not set.
	assert.ElementsMatch(t, []string{"trustedCosignPublicKeys", "trustedCosignIdentities", "cosignRequireTransparencyLog", "cosignRekorURL"}, CosignPolicyInputs())
	// The digest describes the exact bytes consumed.
	assert.Equal(t, expectedPolicyDigest(t, first), digest)

	// A later scan must read the new policy even if the input source was
	// cached, and its digest follows the new bytes.
	second := write(`{"trustedCosignIdentities":["issuer subject"],"cosignRekorURL":["https://rekor.internal:8443/log"]}`)
	got, digest, err = ApplyCosignPolicy(inputs)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://rekor.internal:8443/log"}, got["cosignRekorURL"])
	assert.NotContains(t, got, "cosignRequireTransparencyLog")
	assert.Equal(t, expectedPolicyDigest(t, second), digest)
	assert.NotEqual(t, expectedPolicyDigest(t, first), digest, "different consumed policies give different digests")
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
		got, digest, err := ApplyCosignPolicy(map[string][]string{"trustedCosignPublicKeys": {"cluster"}})
		require.ErrorContains(t, err, cosignPolicyFile, body)
		assert.Nil(t, got)
		assert.Empty(t, digest)
	}
	t.Setenv(cosignPolicyFile, "relative.json")
	_, digest, err := ApplyCosignPolicy(nil)
	require.ErrorContains(t, err, "absolute path")
	assert.Empty(t, digest)
}

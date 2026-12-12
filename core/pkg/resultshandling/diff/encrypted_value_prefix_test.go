package diff

import (
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The check looks for the envelope reportcrypto encrypts report values with,
// and must not match the different envelope of the wrapped data key.
func TestEncryptedValuePrefixMatchesReportCrypto(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	key, err := reportcrypto.NewReportKey(dek)
	require.NoError(t, err)
	ciphertext, err := key.EncryptString("value")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(ciphertext, encryptedValuePrefix), ciphertext)

	wrappedDEK, err := reportcrypto.WrapReportKey(key, []byte("12345678901234567890123456789012"))
	require.NoError(t, err)
	assert.NotContains(t, wrappedDEK, encryptedValuePrefix)
}

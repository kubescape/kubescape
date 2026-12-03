package anonymizer

import (
	"regexp"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/stretchr/testify/require"
)

func TestReplaceKnownIdentitiesPreservesEncryptedEnvelopes(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	encryptor := NewEncryptionTransformer(
		reportcrypto.UnboundReportKey(dek),
	)

	ciphertext, err := encryptor.Transform("res", "sensitive-resource")
	require.NoError(t, err)
	require.Contains(t, ciphertext, "ENC[AES256_GCM,")

	// Pick a complete alphanumeric token from the Base64 payload. Such a
	// token can also be a legitimate resource identity and can therefore
	// collide with the recording transformer's identity map.
	const envelopePrefix = "ENC[AES256_GCM,"
	require.True(t, strings.HasPrefix(ciphertext, envelopePrefix))

	payload := ciphertext[len(envelopePrefix):]
	token := regexp.MustCompile(`[A-Za-z0-9]+`).FindString(payload)
	require.NotEmpty(t, token, "expected an alphanumeric token in the Base64 payload")

	const replacement = "anonymized-token"

	transformer := newRecordingTransformer(encryptor)
	transformer.byPrefix["res"] = map[string]string{
		token: replacement,
	}

	input := "before /" + token + "/ " +
		ciphertext +
		" /" + token + "/ after"

	got := transformer.replaceKnownIdentities(input)

	// Plaintext identities on both sides of the envelope must still change.
	expected := "before /" + replacement + "/ " +
		ciphertext +
		" /" + replacement + "/ after"

	require.Equal(t, expected, got)

	// The encrypted envelope itself must remain byte-for-byte unchanged.
	require.Contains(t, got, ciphertext)
}

func TestReplaceKnownIdentitiesPreservesUnterminatedEncryptedRemainder(t *testing.T) {
	transformer := newRecordingTransformer(
		NewMappingTransformer(),
	)

	transformer.byPrefix["res"] = map[string]string{
		"secret": "anonymized-secret",
	}

	input := "plaintext /secret/ ENC[AES256_GCM,incomplete-secret"

	got := transformer.replaceKnownIdentities(input)

	// The valid plaintext prefix is transformed, but the incomplete
	// envelope and everything after it are preserved unchanged.
	expected := "plaintext /anonymized-secret/ ENC[AES256_GCM,incomplete-secret"
	require.Equal(t, expected, got)
}

package attestation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pemKeyPair(t *testing.T, key any) (privPEM, pubPEM []byte) {
	t.Helper()
	signer, ok := key.(crypto.Signer)
	require.True(t, ok)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
}

func TestSignVerifyRoundTrip(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for name, key := range map[string]any{"ed25519": edPriv, "ecdsa": ecPriv, "rsa": rsaPriv} {
		t.Run(name, func(t *testing.T) {
			privPEM, pubPEM := pemKeyPair(t, key)
			signer, err := NewSignerFromPEM(privPEM)
			require.NoError(t, err)
			verifier, err := NewVerifierFromPEM(pubPEM)
			require.NoError(t, err)
			assert.Equal(t, signer.KeyID(), verifier.KeyID(), "a key pair must share one identifier")

			payload := []byte(`{"_type":"test"}`)
			env, err := signer.Sign(payload)
			require.NoError(t, err)
			require.Len(t, env.Signatures, 1)
			assert.Equal(t, PayloadType, env.PayloadType)
			assert.Equal(t, signer.KeyID(), env.Signatures[0].KeyID)

			got, err := verifier.Verify(env)
			require.NoError(t, err)
			assert.Equal(t, payload, got)
		})
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	privPEM, pubPEM := pemKeyPair(t, priv)
	signer, err := NewSignerFromPEM(privPEM)
	require.NoError(t, err)
	verifier, err := NewVerifierFromPEM(pubPEM)
	require.NoError(t, err)

	env, err := signer.Sign([]byte("original"))
	require.NoError(t, err)
	env.Payload = "b3RoZXI=" // "other"
	_, err = verifier.Verify(env)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match")
}

func TestVerifyRejectsPayloadTypeSwap(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	privPEM, pubPEM := pemKeyPair(t, priv)
	signer, err := NewSignerFromPEM(privPEM)
	require.NoError(t, err)
	verifier, err := NewVerifierFromPEM(pubPEM)
	require.NoError(t, err)

	env, err := signer.Sign([]byte("payload"))
	require.NoError(t, err)
	env.PayloadType = "application/json"
	_, err = verifier.Verify(env)
	require.Error(t, err)
}

func TestVerifyRejectsOtherKey(t *testing.T) {
	_, first, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, second, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	privPEM, _ := pemKeyPair(t, first)
	_, secondPubPEM := pemKeyPair(t, second)
	signer, err := NewSignerFromPEM(privPEM)
	require.NoError(t, err)
	verifier, err := NewVerifierFromPEM(secondPubPEM)
	require.NoError(t, err)

	env, err := signer.Sign([]byte("payload"))
	require.NoError(t, err)
	_, err = verifier.Verify(env)
	assert.ErrorIs(t, err, ErrUnknownKeyID)
}

func TestVerifyRejectsEnvelopeWithoutSignatures(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, pubPEM := pemKeyPair(t, priv)
	verifier, err := NewVerifierFromPEM(pubPEM)
	require.NoError(t, err)

	_, err = verifier.Verify(&Envelope{PayloadType: PayloadType, Payload: "cGF5bG9hZA=="})
	assert.ErrorIs(t, err, ErrNoSignatures)
}

func TestNewSignerRejectsPEMWithoutKey(t *testing.T) {
	_, err := NewSignerFromPEM([]byte("not a key"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no PEM block")
}

// TestEd25519SignsTheRawPreAuthenticationEncoding pins the DSSE rule that
// Ed25519, unlike ECDSA and RSA, signs the message itself.
func TestEd25519SignsTheRawPreAuthenticationEncoding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	privPEM, _ := pemKeyPair(t, priv)
	signer, err := NewSignerFromPEM(privPEM)
	require.NoError(t, err)

	payload := []byte(`{"_type":"test"}`)
	env, err := signer.Sign(payload)
	require.NoError(t, err)
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	require.NoError(t, err)

	pae := PreAuthenticationEncoding(PayloadType, payload)
	assert.True(t, ed25519.Verify(pub, pae, sig), "the signature must cover the raw pre-authentication encoding")
	assert.False(t, ed25519.Verify(pub, digest(pae), sig), "the signature must not cover only the digest")
}

func TestSignerAcceptsTraditionalKeyLabels(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalECPrivateKey(ecPriv)
	require.NoError(t, err)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	cases := []struct {
		name  string
		block pem.Block
	}{
		{"ec", pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}},
		{"rsa", pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaPriv)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := NewSignerFromPEM(pem.EncodeToMemory(&tc.block))
			require.NoError(t, err)
			_, err = signer.Sign([]byte(`{"_type":"test"}`))
			require.NoError(t, err)
		})
	}
}

func signForTest(t *testing.T) (*Signer, *Verifier, *Envelope) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	privPEM, pubPEM := pemKeyPair(t, priv)
	signer, err := NewSignerFromPEM(privPEM)
	require.NoError(t, err)
	verifier, err := NewVerifierFromPEM(pubPEM)
	require.NoError(t, err)
	env, err := signer.Sign([]byte(`{"_type":"test"}`))
	require.NoError(t, err)
	return signer, verifier, env
}

func TestVerifierAcceptsURLSafeBase64(t *testing.T) {
	_, verifier, env := signForTest(t)
	env.Payload = base64.RawURLEncoding.EncodeToString([]byte(`{"_type":"test"}`))
	env.Signatures[0].Sig = base64.RawURLEncoding.EncodeToString(mustDecode(t, env.Signatures[0].Sig))

	payload, err := verifier.Verify(env)
	require.NoError(t, err)
	assert.Equal(t, `{"_type":"test"}`, string(payload))
}

func TestVerifierTriesKeyWhenKeyIDIsMissing(t *testing.T) {
	_, verifier, env := signForTest(t)
	env.Signatures[0].KeyID = ""

	_, err := verifier.Verify(env)
	require.NoError(t, err)
}

func TestVerifierAcceptsOneValidSignatureAmongInvalid(t *testing.T) {
	_, verifier, env := signForTest(t)
	env.Signatures = append(env.Signatures, Signature{
		KeyID: verifier.KeyID(),
		Sig:   base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
	})

	_, err := verifier.Verify(env)
	require.NoError(t, err)
}

func TestVerifierRejectsUnsupportedPayloadType(t *testing.T) {
	_, verifier, env := signForTest(t)
	env.PayloadType = "text/plain"

	_, err := verifier.Verify(env)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported attestation payload type")
}

func mustDecode(t *testing.T, value string) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(value)
	require.NoError(t, err)
	return data
}

func TestVerifierFindsAValidSignatureAfterManyCandidates(t *testing.T) {
	_, verifier, env := signForTest(t)
	valid := env.Signatures[0]
	for _, tc := range []struct {
		name      string
		invalid   int
		wantError bool
	}{
		{name: "valid at attempt eight", invalid: 7},
		{name: "valid after attempt limit", invalid: 8, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidates := make([]Signature, 0, tc.invalid+1)
			for i := 0; i < tc.invalid; i++ {
				candidates = append(candidates, Signature{
					KeyID: verifier.KeyID(),
					Sig:   base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
				})
			}
			env.Signatures = append(candidates, valid)

			_, err := verifier.Verify(env)
			if tc.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

package attestation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// PayloadType is the DSSE payload type of an in-toto statement.
const PayloadType = "application/vnd.in-toto+json"

// maxSignatureAttempts bounds cryptographic work on an untrusted envelope.
// The valid signature may occupy the final of these attempts.
const maxSignatureAttempts = 8

// Envelope is a DSSE envelope: the signed payload plus one or more signatures
// over it. It is the artifact written next to a scan report.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one signer's signature over the envelope's payload.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// ErrNoSignatures reports an envelope that carries nothing to verify.
var ErrNoSignatures = errors.New("attestation envelope has no signatures")

// ErrUnknownKeyID reports an envelope signed by a key other than the one given
// to the verifier, so the verifier has nothing it can check.
var ErrUnknownKeyID = errors.New("attestation was not signed by the given key")

// PreAuthenticationEncoding is the DSSE pre-authentication encoding: the
// signature covers both the payload type and the payload, so a type cannot be
// swapped without invalidating it.
func PreAuthenticationEncoding(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

// Signer signs DSSE envelopes with one private key.
type Signer struct {
	key   crypto.Signer
	keyID string
}

// Verifier checks DSSE envelopes with one public key.
type Verifier struct {
	key   crypto.PublicKey
	keyID string
}

// NewSignerFromPEM reads a private key from PEM: PKCS#8, SEC 1 or PKCS#1.
// Supported key types are Ed25519, ECDSA (P-256, P-384, P-521) and RSA.
func NewSignerFromPEM(data []byte) (*Signer, error) {
	// Traditional SEC 1 EC keys say "EC PRIVATE KEY" and traditional PKCS#1
	// RSA keys say "RSA PRIVATE KEY"; only PKCS#8 says "PRIVATE KEY".
	block, err := firstPEMBlock(data, "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	key, err := parsePrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	keyID, err := keyIDFor(key.Public())
	if err != nil {
		return nil, err
	}
	return &Signer{key: key, keyID: keyID}, nil
}

// NewVerifierFromPEM reads a public key from PEM: a PKIX public key, a PKCS#1
// RSA public key, or a certificate.
func NewVerifierFromPEM(data []byte) (*Verifier, error) {
	block, err := firstPEMBlock(data, "PUBLIC KEY", "RSA PUBLIC KEY", "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	pub, err := parsePublicKey(block)
	if err != nil {
		return nil, err
	}
	keyID, err := keyIDFor(pub)
	if err != nil {
		return nil, err
	}
	return &Verifier{key: pub, keyID: keyID}, nil
}

// KeyID is the identifier this signer or verifier writes to, and matches, an
// envelope signature.
func (s *Signer) KeyID() string { return s.keyID }

// KeyID is the identifier this verifier accepts.
func (v *Verifier) KeyID() string { return v.keyID }

// Sign wraps payload in a DSSE envelope signed by the signer's key.
func (s *Signer) Sign(payload []byte) (*Envelope, error) {
	sig, err := signMessage(s.key, PreAuthenticationEncoding(PayloadType, payload))
	if err != nil {
		return nil, err
	}
	return &Envelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: s.keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// Verify checks the envelope signature made by this key's identifier and
// returns the payload it covers.
//
// DSSE treats the payload type before checking any signature, accepts both
// base64 alphabets, treats keyid as an optional hint, and accepts the envelope
// when one signature by the trusted key verifies, whatever the other entries
// are.
func (v *Verifier) Verify(env *Envelope) ([]byte, error) {
	if env == nil {
		return nil, errors.New("attestation envelope is missing")
	}
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("unsupported attestation payload type %q, expected %q", env.PayloadType, PayloadType)
	}
	if len(env.Signatures) == 0 {
		return nil, ErrNoSignatures
	}
	payload, err := decodeBase64(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode attestation payload: %w", err)
	}
	encoded := PreAuthenticationEncoding(env.PayloadType, payload)
	// Hash once: every signature covers the same bytes, and an untrusted
	// envelope can carry many entries. Hashing per attempt would let one
	// envelope cost one hash per entry.
	hash := digest(encoded)

	var attempted, signed bool
	cryptographicAttempts := 0
	for _, sig := range env.Signatures {
		// keyid is an unauthenticated hint: an entry without one may still be
		// this key's, so it is tried rather than skipped.
		if sig.KeyID != "" && sig.KeyID != v.keyID {
			continue
		}
		if sig.Sig == "" {
			continue
		}
		raw, err := decodeBase64(sig.Sig)
		if err != nil {
			// Another signer's undecodable entry must not reject a signature
			// this key can check.
			continue
		}
		if cryptographicAttempts >= maxSignatureAttempts {
			continue
		}
		cryptographicAttempts++
		attempted = true
		if err := verifyHashed(v.key, encoded, hash, raw); err != nil {
			// DSSE accepts the envelope when one trusted signature verifies, so
			// an entry that does not match is not a rejection on its own.
			continue
		}
		signed = true
		break
	}
	if signed {
		return payload, nil
	}
	if attempted {
		return nil, errors.New("attestation signature does not match the report: the file was changed or was signed by another key")
	}
	return nil, ErrUnknownKeyID
}

// decodeBase64 accepts the standard and the URL-safe alphabet, padded or not,
// as the DSSE protocol requires of verifiers.
func decodeBase64(value string) ([]byte, error) {
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if data, err := encoding.DecodeString(value); err == nil {
			return data, nil
		}
	}
	return nil, errors.New("value is not standard or URL-safe base64")
}

func firstPEMBlock(data []byte, want ...string) (*pem.Block, error) {
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("no PEM block found, expected one of: %v", want)
		}
		for _, w := range want {
			if block.Type == w {
				return block, nil
			}
		}
	}
}

func parsePrivateKey(der []byte) (crypto.Signer, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("unsupported private key type %T: use Ed25519, ECDSA or RSA", key)
		}
		return signer, nil
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("cannot parse private key: expected PKCS#8, SEC 1 or PKCS#1 PEM")
}

func parsePublicKey(block *pem.Block) (crypto.PublicKey, error) {
	if block.Type == "CERTIFICATE" {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		return cert.PublicKey, nil
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		return pub, nil
	}
	if pub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return pub, nil
	}
	return nil, errors.New("cannot parse public key: expected PKIX, PKCS#1 or certificate PEM")
}

func keyIDFor(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("encode public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func digest(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// signMessage signs msg. Ed25519 signs the message itself, as DSSE requires and
// as go-securesystemslib does; ECDSA and RSA sign its SHA-256 digest.
func signMessage(key crypto.Signer, msg []byte) ([]byte, error) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return k.Sign(rand.Reader, msg, crypto.Hash(0))
	case *ecdsa.PrivateKey:
		return k.Sign(rand.Reader, digest(msg), crypto.SHA256)
	case *rsa.PrivateKey:
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest(msg))
	default:
		return nil, fmt.Errorf("unsupported signing key type %T: use Ed25519, ECDSA or RSA", key)
	}
}

// verifyHashed checks sig over msg with hash already computed from it. Ed25519
// verifies the message itself; ECDSA and RSA verify its SHA-256 digest, which
// the caller computed once for all signatures.
func verifyHashed(pub crypto.PublicKey, msg, hash, sig []byte) error {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("attestation signature does not match the report: the file was changed or was signed by another key")
		}
		return nil
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, hash, sig) {
			return errors.New("attestation signature does not match the report: the file was changed or was signed by another key")
		}
		return nil
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, hash, sig); err != nil {
			return errors.New("attestation signature does not match the report: the file was changed or was signed by another key")
		}
		return nil
	default:
		return fmt.Errorf("unsupported verification key type %T: use Ed25519, ECDSA or RSA", pub)
	}
}

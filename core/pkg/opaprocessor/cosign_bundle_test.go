package opaprocessor

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/resources"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/types"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// trustedRoot returns a Sigstore trusted root holding f's CA and CT log.
func (f *fakeFulcio) trustedRoot(t *testing.T) root.TrustedMaterial {
	t.Helper()
	pubDER, err := x509.MarshalPKIXPublicKey(&f.ctKey.PublicKey)
	require.NoError(t, err)
	logID := sha256.Sum256(pubDER)
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01,
		[]root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: f.root}},
		map[string]*root.TransparencyLog{hex.EncodeToString(logID[:]): {
			ID:                logID[:],
			PublicKey:         &f.ctKey.PublicKey,
			HashFunc:          crypto.SHA256,
			SignatureHashFunc: crypto.SHA256,
		}},
		nil, nil)
	require.NoError(t, err)
	return tr
}

func useTrustedRoot(t *testing.T, tm root.TrustedMaterial) {
	t.Helper()
	previous := cosignTrustedRoot
	cosignTrustedRoot = func() (root.TrustedMaterial, error) { return tm, nil }
	t.Cleanup(func() { cosignTrustedRoot = previous })
}

// attachBundle signs an in-toto statement about subject with signer and
// attaches it to img as a Sigstore bundle, as `cosign sign` does by default
// since v3 with --tlog-upload=false. A nil cert makes it a key-signed bundle.
func attachBundle(t *testing.T, img, subject name.Digest, signer *ecdsa.PrivateKey, cert *x509.Certificate, predicateType string) {
	t.Helper()
	writeBundle(t, img, newSignedBundle(t, subject, signer, cert, predicateType))
}

func newSignedBundle(t *testing.T, subject name.Digest, signer *ecdsa.PrivateKey, cert *x509.Certificate, predicateType string) *protobundle.Bundle {
	t.Helper()
	statement := []byte(fmt.Sprintf(
		`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":%q,"digest":{"sha256":%q}}],"predicateType":%q,"predicate":{}}`,
		subject.Context().String(), strings.TrimPrefix(subject.DigestStr(), "sha256:"), predicateType))
	pae := sha256.Sum256(dsse.PAE("application/vnd.in-toto+json", statement))
	sig, err := ecdsa.SignASN1(rand.Reader, signer, pae[:])
	require.NoError(t, err)

	material := &protobundle.VerificationMaterial{}
	if cert != nil {
		material.Content = &protobundle.VerificationMaterial_Certificate{Certificate: &protocommon.X509Certificate{RawBytes: cert.Raw}}
	} else {
		material.Content = &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{}}
	}
	return &protobundle.Bundle{
		MediaType:            "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: material,
		Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
			Payload:     statement,
			PayloadType: "application/vnd.in-toto+json",
			Signatures:  []*protodsse.Signature{{Sig: sig}},
		}},
	}
}

func writeBundle(t *testing.T, img name.Digest, bundle *protobundle.Bundle) {
	t.Helper()
	data, err := protojson.MarshalOptions{EmitDefaultValues: true}.Marshal(bundle)
	require.NoError(t, err)
	require.NoError(t, ociremote.WriteAttestationNewBundleFormat(img, data, types.CosignSignPredicateType))
}

func TestVerify_SigstoreBundleRekor(t *testing.T) {
	const rekorKeyEnv = "SIGSTORE_REKOR_PUBLIC_KEY"
	fulcio := trustedFakeFulcio(t)
	defaultLog, err := ca.NewVirtualSigstore()
	require.NoError(t, err)
	privateLog, err := ca.NewVirtualSigstore()
	require.NoError(t, err)
	defaultRoot, err := root.NewTrustedRoot(root.TrustedRootMediaType01, nil, nil, nil, defaultLog.RekorLogs())
	require.NoError(t, err)
	useTrustedRoot(t, root.TrustedMaterialCollection{fulcio.trustedRoot(t), defaultRoot})

	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	repo := strings.TrimPrefix(server.URL, "http://") + "/test/rekor"
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := fulcio.issue(t, signer, testIdentity, testIssuer, true)
	makeLoggedBundle := func(log *ca.VirtualSigstore, subject name.Digest) *protobundle.Bundle {
		t.Helper()
		bundle := newSignedBundle(t, subject, signer, cert, types.CosignSignPredicateType)
		signed := bundle.GetDsseEnvelope()
		sig := signed.Signatures[0].Sig
		envelope := &dsse.Envelope{
			PayloadType: signed.PayloadType,
			Payload:     base64.StdEncoding.EncodeToString(signed.Payload),
			Signatures:  []dsse.Signature{{Sig: base64.StdEncoding.EncodeToString(sig)}},
		}
		entry, err := log.GenerateTlogEntry(cert, envelope, sig, time.Now().Unix(), true)
		require.NoError(t, err)
		record := entry.TransparencyLogEntry()
		// GenerateTlogEntry returns an in-memory Rekor entry. Populate the
		// fields required to serialize its proof and signed timestamp.
		record.KindVersion = &protorekor.KindVersion{Kind: "dsse", Version: "0.0.1"}
		set, err := log.RekorSignPayload(tlog.RekorPayload{
			Body:           entry.Body(),
			IntegratedTime: record.IntegratedTime,
			LogIndex:       record.LogIndex,
			LogID:          hex.EncodeToString(record.LogId.KeyId),
		})
		require.NoError(t, err)
		record.InclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: set}
		bundle.VerificationMaterial.TlogEntries = []*protorekor.TransparencyLogEntry{record}
		return bundle
	}
	writeLogKey := func(log *ca.VirtualSigstore) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "rekor.pub")
		for _, entry := range log.RekorLogs() {
			pub, ok := entry.PublicKey.(*ecdsa.PublicKey)
			require.True(t, ok)
			require.NoError(t, os.WriteFile(path, publicKeyPEM(t, pub), 0o600))
		}
		return path
	}
	publicImage := pushRandomImage(t, repo)
	writeBundle(t, publicImage, makeLoggedBundle(defaultLog, publicImage))
	privateImage := pushRandomImage(t, repo)
	writeBundle(t, privateImage, makeLoggedBundle(privateLog, privateImage))
	wrongDigest := pushRandomImage(t, repo)
	writeBundle(t, wrongDigest, makeLoggedBundle(privateLog, privateImage))
	badProof := pushRandomImage(t, repo)
	bundle := makeLoggedBundle(privateLog, badProof)
	bundle.VerificationMaterial.TlogEntries[0].InclusionProof.RootHash[0] ^= 1
	writeBundle(t, badProof, bundle)
	publicKey, privateKey := writeLogKey(defaultLog), writeLogKey(privateLog)
	missingKey := filepath.Join(t.TempDir(), "missing.pub")
	rekor, requests, _ := fakeRekor(t, nil)
	trustedIdentity := testIssuer + " " + testIdentity

	tests := []struct {
		name, key, url, identity, wantErr string
		image                             name.Digest
	}{
		{name: "default trust", image: publicImage, identity: trustedIdentity},
		{name: "private log with configured key", image: privateImage, key: privateKey, url: rekor.URL, identity: trustedIdentity},
		{name: "private log with URL only", image: privateImage, url: rekor.URL, identity: trustedIdentity, wantErr: "not enough verified log entries"},
		{name: "private log with wrong key", image: privateImage, key: publicKey, url: rekor.URL, identity: trustedIdentity, wantErr: "not enough verified log entries"},
		{name: "private log with unreadable key", image: privateImage, key: missingKey, url: rekor.URL, identity: trustedIdentity, wantErr: rekorKeyEnv},
		{name: "private log with damaged inclusion proof", image: badProof, key: privateKey, url: rekor.URL, identity: trustedIdentity, wantErr: "failed to verify log inclusion"},
		{name: "private log with wrong digest", image: wrongDigest, key: privateKey, url: rekor.URL, identity: trustedIdentity, wantErr: "provided artifact digest does not match"},
		{name: "private log with wrong identity", image: privateImage, key: privateKey, url: rekor.URL, identity: testIssuer + " ^someone-else$", wantErr: "expected SAN value to match regex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(rekorKeyEnv, tt.key)
			ctx := withCosignPolicy(context.Background(), map[string][]string{
				cosignRekorURLInput:          {tt.url},
				trustedCosignIdentitiesInput: {tt.identity},
			})
			var ok bool
			var err error
			if tt.key == "" {
				// Exercise the bundle path directly so the legacy fallback does
				// not fetch TUF keys while testing the default root.
				ok, err = verifySigstoreBundles(ctx, tt.image, &cosign.CheckOpts{Identities: cosignPolicyFrom(ctx).identities})
			} else {
				ok, err = verifyKeyless(ctx, tt.image.String())
			}
			t.Logf("verified=%t, error=%v", ok, err)
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.True(t, ok)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.False(t, ok)
		})
	}
	t.Run("C-0236 with private Rekor", func(t *testing.T) {
		t.Setenv(rekorKeyEnv, privateKey)
		rule := verifyImageSignatureRule(t, trustedKeysInput, requireTlogInput, rekorURLInput, trustedIdentitiesInput)
		rule.Rule = verifyImageSignatureKeylessRego
		session := cautils.NewOPASessionObjMock()
		session.RegoInputData.PostureControlInputs = map[string][]string{
			"trustedCosignPublicKeys":    {},
			cosignRekorURLInput:          {rekor.URL},
			trustedCosignIdentitiesInput: {trustedIdentity},
		}
		proc := NewOPAProcessor(session, &resources.RegoDependenciesData{}, "", "", "", false, nil)
		findings, err := proc.EvaluateRule(context.Background(), rule, []workloadinterface.IMetadata{podWithImage(privateImage)}, "C-0236")
		require.NoError(t, err)
		t.Logf("C-0236 findings=%d", len(findings))
		assert.Empty(t, findings)
	})
	assert.Empty(t, *requests, "bundle verification must not query the configured Rekor endpoint")
}

// TestVerify_SigstoreBundle covers images signed in the Sigstore bundle
// format, the `cosign sign` default since v3, for both cosign.verify and
// cosign.verify_keyless.
func TestVerify_SigstoreBundle(t *testing.T) {
	fulcio := trustedFakeFulcio(t)
	useTrustedRoot(t, fulcio.trustedRoot(t))
	// Failed bundles fall back to the legacy path, which must not reach the
	// public Rekor.
	logKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rekorPub := filepath.Join(t.TempDir(), "rekor.pub")
	require.NoError(t, os.WriteFile(rekorPub, publicKeyPEM(t, &logKey.PublicKey), 0o600))
	t.Setenv("SIGSTORE_REKOR_PUBLIC_KEY", rekorPub)
	untrusted := newFakeFulcio(t, t.TempDir())
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	repo := strings.TrimPrefix(server.URL, "http://")

	keyless := func(f *fakeFulcio, identity, issuer, predicateType string, otherSubject bool) string {
		img := pushRandomImage(t, repo+"/test/bundle")
		subject := img
		if otherSubject {
			subject = pushRandomImage(t, repo+"/test/other")
		}
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		attachBundle(t, img, subject, signer, f.issue(t, signer, identity, issuer, true), predicateType)
		return img.String()
	}
	keySigner, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keySigned := pushRandomImage(t, repo+"/test/bundle")
	attachBundle(t, keySigned, keySigned, keySigner, nil, types.CosignSignPredicateType)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	noTlog := []string{"false"}
	trusted := []string{"^" + testIssuer + "$ ^https://github\\.com/acme/"}
	tests := []struct {
		name       string
		img        string
		key        *ecdsa.PrivateKey
		identities []string
		tlog       []string
		wantErr    string
	}{
		{name: "keyless, trusted identity", img: keyless(fulcio, testIdentity, testIssuer, types.CosignSignPredicateType, false), identities: trusted, tlog: noTlog},
		{
			name:       "keyless, trusted identity second in the list",
			img:        keyless(fulcio, testIdentity, testIssuer, types.CosignSignPredicateType, false),
			identities: append([]string{testIssuer + " ^https://github\\.com/other/"}, trusted...),
			tlog:       noTlog,
		},
		{
			name:       "keyless, untrusted identity",
			img:        keyless(fulcio, "https://github.com/mallory/app/.github/workflows/release.yml@refs/heads/main", testIssuer, types.CosignSignPredicateType, false),
			identities: trusted,
			tlog:       noTlog,
			wantErr:    "expected SAN value to match regex",
		},
		{
			name:       "keyless, certificate from another CA",
			img:        keyless(untrusted, testIdentity, testIssuer, types.CosignSignPredicateType, false),
			identities: trusted,
			tlog:       noTlog,
			wantErr:    "leaf certificate verification failed",
		},
		{
			name:       "keyless, statement about another image",
			img:        keyless(fulcio, testIdentity, testIssuer, types.CosignSignPredicateType, true),
			identities: trusted,
			tlog:       noTlog,
			wantErr:    "provided artifact digest does not match any digest in statement",
		},
		{
			name:       "keyless, attestation is not a signature",
			img:        keyless(fulcio, testIdentity, testIssuer, "https://slsa.dev/provenance/v1", false),
			identities: trusted,
			tlog:       noTlog,
			wantErr:    "is not a cosign signature",
		},
		{
			name:       "keyless, no transparency log entry while required",
			img:        keyless(fulcio, testIdentity, testIssuer, types.CosignSignPredicateType, false),
			identities: trusted,
			wantErr:    "not enough verified log entries from transparency log",
		},
		{name: "key, trusted key", img: keySigned.String(), key: keySigner, tlog: noTlog},
		{name: "key, another key", img: keySigned.String(), key: otherKey, tlog: noTlog, wantErr: "could not verify envelope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inputs := map[string][]string{}
			if tt.identities != nil {
				inputs[trustedCosignIdentitiesInput] = tt.identities
			}
			if tt.tlog != nil {
				inputs[cosignRequireTransparencyLogInput] = tt.tlog
			}
			ctx := withCosignPolicy(context.Background(), inputs)
			var ok bool
			var err error
			if tt.key != nil {
				ok, err = verify(ctx, tt.img, string(publicKeyPEM(t, &tt.key.PublicKey)))
			} else {
				ok, err = verifyKeyless(ctx, tt.img)
			}
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.True(t, ok)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.False(t, ok)
		})
	}
}

// TestVerify_SigstoreBundleKeyWithoutTlogNeedsNoTrustedRoot checks a
// key-signed bundle verifies without fetching the Sigstore trusted root when
// the transparency log is not required, as in an air-gapped cluster.
func TestVerify_SigstoreBundleKeyWithoutTlogNeedsNoTrustedRoot(t *testing.T) {
	previous := cosignTrustedRoot
	cosignTrustedRoot = func() (root.TrustedMaterial, error) {
		t.Error("the trusted root must not be fetched")
		return nil, fmt.Errorf("offline")
	}
	t.Cleanup(func() { cosignTrustedRoot = previous })
	t.Setenv("SIGSTORE_REKOR_PUBLIC_KEY", filepath.Join(t.TempDir(), "missing.pub"))

	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	img := pushRandomImage(t, strings.TrimPrefix(server.URL, "http://")+"/test/bundle")
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	attachBundle(t, img, img, signer, nil, types.CosignSignPredicateType)

	ctx := withCosignPolicy(context.Background(), map[string][]string{cosignRequireTransparencyLogInput: {"false"}})
	ok, err := verify(ctx, img.String(), string(publicKeyPEM(t, &signer.PublicKey)))
	require.NoError(t, err)
	assert.True(t, ok)
}

// TestTrustedRootCache_RetriesFailedLoad checks a failed trusted root load,
// such as a TUF fetch during a network outage, is not kept for the life of
// the process, while a loaded root is reused.
func TestTrustedRootCache_RetriesFailedLoad(t *testing.T) {
	tm := &root.BaseTrustedMaterial{}
	loads := 0
	cache := &trustedRootCache{load: func() (root.TrustedMaterial, error) {
		loads++
		if loads == 1 {
			return nil, fmt.Errorf("tuf: connection refused")
		}
		return tm, nil
	}}

	_, err := cache.get()
	require.ErrorContains(t, err, "connection refused")

	got, err := cache.get()
	require.NoError(t, err)
	assert.Same(t, tm, got)

	got, err = cache.get()
	require.NoError(t, err)
	assert.Same(t, tm, got)
	assert.Equal(t, 2, loads)
}

// TestVerify_LegacySignatureBesideBundle covers images that have a legacy
// signature and Sigstore bundles: when no bundle verifies, the legacy
// signature must still be checked, with its own trust and digest checks.
func TestVerify_LegacySignatureBesideBundle(t *testing.T) {
	fulcio := trustedFakeFulcio(t)
	useTrustedRoot(t, fulcio.trustedRoot(t))
	untrusted := newFakeFulcio(t, t.TempDir())
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	repo := strings.TrimPrefix(server.URL, "http://")
	noTlog := map[string][]string{cosignRequireTransparencyLogInput: {"false"}}

	t.Run("key signature beside a provenance bundle", func(t *testing.T) {
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		img := pushRandomImage(t, repo+"/test/mixed")
		attachSignature(t, img, signImageDigestWithoutBundle(t, signer, img))
		attachBundle(t, img, img, signer, nil, "https://slsa.dev/provenance/v1")

		ok, err := verify(withCosignPolicy(context.Background(), noTlog), img.String(), string(publicKeyPEM(t, &signer.PublicKey)))
		require.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("keyless signature beside an untrusted bundle", func(t *testing.T) {
		img := pushRandomImage(t, repo+"/test/mixed")
		attachSignature(t, img, fulcio.signKeyless(t, img, testIdentity, testIssuer, true))
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		attachBundle(t, img, img, signer, untrusted.issue(t, signer, testIdentity, testIssuer, true), types.CosignSignPredicateType)

		ctx := withCosignPolicy(context.Background(), map[string][]string{
			trustedCosignIdentitiesInput:      {testIssuer + " " + testIdentity},
			cosignRequireTransparencyLogInput: {"false"},
		})
		ok, err := verifyKeyless(ctx, img.String())
		require.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("legacy signature for another image beside an untrusted bundle", func(t *testing.T) {
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		img := pushRandomImage(t, repo+"/test/mixed")
		other := pushRandomImage(t, repo+"/test/other")
		attachSignature(t, img, signImageDigestWithoutBundle(t, signer, other))
		otherSigner, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		attachBundle(t, img, img, otherSigner, nil, types.CosignSignPredicateType)

		ok, err := verify(withCosignPolicy(context.Background(), noTlog), img.String(), string(publicKeyPEM(t, &signer.PublicKey)))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not verify envelope", "the bundle failure is reported")
		assert.Contains(t, err.Error(), "invalid or missing digest in claim", "the legacy failure is reported")
		assert.False(t, ok)
	})
}

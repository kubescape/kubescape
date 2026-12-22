package imagescan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/cosign/v3/pkg/oci/mutate"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/oci/signed"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
	"github.com/stretchr/testify/require"
)

func TestScanVerifiedVEX(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	creds := RegistryCredentials{Username: "alice", Password: "test-only"}
	handler, _, _ := newBasicAuthOCIRegistryHandler(t, creds.Username, creds.Password)
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	prev := registryBaseTransport
	registryBaseTransport = func() *http.Transport { return srv.Client().Transport.(*http.Transport).Clone() }
	t.Cleanup(func() { registryBaseTransport = prev })
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "https://") + "/ns/app:v1")
	require.NoError(t, err)
	img := buildAlpineMuslTestImage(t)
	creds.Authority = tag.Context().RegistryStr()
	opts := []remote.Option{remote.WithTransport(srv.Client().Transport), remote.WithAuth(&authn.Basic{Username: creds.Username, Password: creds.Password})}
	require.NoError(t, remote.Write(tag, img, opts...))
	digest, err := img.Digest()
	require.NoError(t, err)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&signer.PublicKey)
	require.NoError(t, err)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	publish := func(subject string, sk *ecdsa.PrivateKey, bundle bool) {
		t.Helper()
		stmt := []byte(fmt.Sprintf(`{
        "_type":"https://in-toto.io/Statement/v1",
        "subject":[{"name":%q,"digest":{"sha256":%q}}],
        "predicateType":%q,
        "predicate":{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{
          "vulnerability":{"name":"CVE-2026-0001"},"products":[{"@id":%q}],
          "status":"not_affected","justification":"component_not_present"
        }]}
    }`, tag.Context().String(), subject, vex.TypeURI, tag.Context().Digest(digest.String()).String()))
		const mediaType = "application/vnd.in-toto+json"
		hash := sha256.Sum256(dsse.PAE(mediaType, stmt))
		sig, err := ecdsa.SignASN1(rand.Reader, sk, hash[:])
		require.NoError(t, err)
		envelope, err := json.Marshal(map[string]any{"payloadType": mediaType, "payload": stmt, "signatures": []any{map[string]any{"sig": sig}}})
		require.NoError(t, err)
		if bundle {
			raw := []byte(fmt.Sprintf(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial":{"publicKey":{"hint":""}},"dsseEnvelope":%s}`, envelope))
			require.NoError(t, ociremote.WriteAttestationNewBundleFormat(tag.Context().Digest(digest.String()), raw, vex.TypeURI, ociremote.WithRemoteOptions(opts...)))
			return
		}
		att, err := static.NewAttestation(envelope)
		require.NoError(t, err)
		si, err := mutate.AttachAttestationToImage(signed.Image(img), att)
		require.NoError(t, err)
		require.NoError(t, ociremote.WriteAttestations(tag.Context(), si, ociremote.WithRemoteOptions(opts...)))
	}
	scan := func(key string) map[string]cautils.VexStatus {
		t.Helper()
		t.Setenv("KUBESCAPE_VEX_PUBLIC_KEY", key)
		svc := &Service{vp: stubVulnerabilityProvider{}, sources: []string{"registry"}}
		result, err := svc.ScanWithOptions(context.Background(), tag.String(), creds, nil, nil, ScanOptions{})
		require.NoError(t, err)
		require.NotEmpty(t, result.Packages)
		return result.VexStatuses
	}
	t.Setenv("KUBESCAPE_VEX_PUBLIC_KEY", key)
	client := newVexClient(opts)
	ref := tag.Context().Digest(digest.String()).String()
	checkRejected := func() {
		t.Helper()
		got, err := client.GetVexStatuses(context.Background(), ref)
		require.Error(t, err)
		require.Empty(t, got)
	}
	checkRejected() // No attestation.
	publish(digest.Hex, other, false)
	checkRejected()
	publish(strings.Repeat("a", 64), signer, false)
	checkRejected()
	require.Empty(t, scan(key)) // Verification failure preserves the scan.
	publish(digest.Hex, signer, false)
	got, err := client.GetVexStatuses(context.Background(), ref)
	require.NoError(t, err)
	want := map[string]cautils.VexStatus{"CVE-2026-0001": {Status: "not_affected", Justification: "component_not_present"}}
	require.Equal(t, want, got)

	// Replace the valid legacy attestation so only the bundle can pass.
	publish(strings.Repeat("a", 64), signer, false)
	publish(digest.Hex, signer, true)
	require.Equal(t, want, scan(key))
	require.Empty(t, scan(""))
}

func TestReadVEX(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	ref, err := name.NewDigest("example.com/team/app@" + digest)
	require.NoError(t, err)
	parse := func(kind, predicate string) (map[string]cautils.VexStatus, error) {
		t.Helper()
		raw, err := json.Marshal(map[string][]byte{"payload": []byte(fmt.Sprintf(`{"predicateType":%q,"predicate":%s}`, kind, predicate))})
		require.NoError(t, err)
		statuses := map[string]cautils.VexStatus{}
		err = readVEX(raw, ref, statuses)
		return statuses, err
	}
	open := `{"@context":"https://openvex.dev/ns","statements":[
 {"vulnerability":{"name":"CVE-1"},"products":[{"@id":"pkg:oci/app@` + digest + `"}],"status":"fixed"},
 {"vulnerability":{"name":"CVE-2"},"products":[{"@id":"example.com/team/app:latest"}],"status":"fixed"},
 {"vulnerability":{"name":"CVE-3"},"products":[{"@id":"` + digest + `","subcomponents":[{"@id":"pkg:npm/foo"}]}],"status":"fixed"}]}`
	got, err := parse(vex.TypeURI, open)
	require.NoError(t, err)
	require.Equal(t, map[string]cautils.VexStatus{"CVE-1": {Status: "fixed"}}, got)
	got, err = parse("https://example.com/unrelated", open)
	require.NoError(t, err)
	require.Empty(t, got)
	for _, invalid := range []string{`null`, `{}`, strings.Replace(open, "fixed", "unknown", 1), strings.Replace(open, "fixed", "not_affected", 1)} {
		_, err = parse(vex.TypeURI, invalid)
		require.Error(t, err)
	}
	csaf := `{"document":{"category":"csaf_vex"},"product_tree":{"branches":[
 {"product":{"product_id":"app","product_identification_helper":{"purl":"pkg:oci/app@` + digest + `"}}}]},
 "vulnerabilities":[{"cve":"CVE-1","product_status":{"known_affected":["app"],"fixed":["other"]}},
 {"cve":"CVE-2","product_status":{"known_not_affected":["other"],"under_investigation":["app"]}}]}`
	got, err = parse("https://docs.oasis-open.org/csaf/csaf/v2.0", csaf)
	require.NoError(t, err)
	require.Equal(t, map[string]cautils.VexStatus{"CVE-1": {Status: "affected"}, "CVE-2": {Status: "under_investigation"}}, got)
	_, err = parse("https://docs.oasis-open.org/csaf/csaf/v2.0", strings.ReplaceAll(csaf, "other", "app"))
	require.ErrorContains(t, err, "conflicting")
}

func TestVEXClientErrors(t *testing.T) {
	t.Setenv("KUBESCAPE_VEX_PUBLIC_KEY", "invalid")
	client := NewVexClient()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.GetVexStatuses(ctx, "example.com/team/app:v1")
	require.ErrorIs(t, err, context.Canceled)
	_, err = client.GetVexStatuses(context.Background(), "example.com/team/app:v1")
	require.ErrorContains(t, err, "digest")
	_, err = client.GetVexStatuses(context.Background(), "example.com/team/app@sha256:"+strings.Repeat("b", 64))
	require.ErrorContains(t, err, "public key")
}

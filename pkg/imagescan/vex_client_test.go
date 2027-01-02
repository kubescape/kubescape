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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	v1mutate "github.com/google/go-containerregistry/pkg/v1/mutate"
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
	var rejectLegacy, rejectBundles, paginated, redirectListing, redirectFragmentListing, redirectComplete, redirectDowngrade, redirectNonIndex atomic.Bool
	var redirects, pageReads, page2Reads, redirectStatus atomic.Int32
	var deniedBlob, redirectContentType atomic.Value
	var reads atomic.Int32
	var redirectBody atomic.Value
	redirectBody.Store(`{"schemaVersion":2,"manifests":[]}`)
	redirectContentType.Store("text/html; charset=utf-8")
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path, _ := deniedBlob.Load().(string); path != "" && strings.HasSuffix(r.URL.Path, path) {
			reads.Add(1)
			http.Error(w, "unreadable layer", http.StatusForbidden)
			return
		}
		if (rejectLegacy.Load() && strings.HasSuffix(r.URL.Path, ".att")) ||
			(rejectBundles.Load() && strings.Contains(r.URL.Path, "/referrers/")) {
			http.Error(w, "attestations unavailable", http.StatusForbidden)
			return
		}
		if redirectDowngrade.Load() && strings.Contains(r.URL.Path, "/referrers/") {
			redirects.Add(1)
			downgradeURL := strings.Replace(srv.URL, "https://", "http://", 1) + "/pages/complete"
			w.Header().Set("Location", downgradeURL)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		if redirectComplete.Load() && strings.Contains(r.URL.Path, "/referrers/") {
			redirects.Add(1)
			http.Redirect(w, r, "/pages/complete#section", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/pages/complete" {
			pageReads.Add(1)
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			body, _ := redirectBody.Load().(string)
			_, _ = w.Write([]byte(body))
			return
		}
		if redirectNonIndex.Load() && strings.Contains(r.URL.Path, "/referrers/") {
			redirects.Add(1)
			http.Redirect(w, r, "/pages/non-index", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/pages/non-index" {
			pageReads.Add(1)
			if ct, _ := redirectContentType.Load().(string); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			status := int(redirectStatus.Load())
			if status == 0 {
				status = http.StatusOK
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte("<html><body>login required</body></html>"))
			return
		}
		if redirectFragmentListing.Load() && strings.Contains(r.URL.Path, "/referrers/") {
			redirects.Add(1)
			http.Redirect(w, r, "/pages/vex#fragment-section", http.StatusTemporaryRedirect)
			return
		}
		if redirectListing.Load() && strings.Contains(r.URL.Path, "/referrers/") {
			redirects.Add(1)
			http.Redirect(w, r, "/pages/vex", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/pages/vex" {
			if r.URL.Query().Get("page") == "2" {
				page2Reads.Add(1)
				http.Error(w, "second page unavailable", http.StatusServiceUnavailable)
				return
			}
			pageReads.Add(1)
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			w.Header().Set("Link", `</pages/vex?page=2>; rel="next"`)
			_, _ = w.Write([]byte(`{"schemaVersion":2,"manifests":[]}`))
			return
		}
		if paginated.Load() && strings.Contains(r.URL.Path, "/referrers/") {
			w.Header().Set("Link", "<"+r.URL.Path+"?last=page1>; rel=\"next\"")
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			_, _ = w.Write([]byte(`{"schemaVersion":2,"manifests":[]}`))
			return
		}
		handler.ServeHTTP(w, r)
	}))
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

	publish := func(subject string, sk *ecdsa.PrivateKey, bundle bool) string {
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
			return fmt.Sprintf("/blobs/sha256:%x", sha256.Sum256(raw))
		}
		att, err := static.NewAttestation(envelope)
		require.NoError(t, err)
		si, err := mutate.AttachAttestationToImage(signed.Image(img), att)
		require.NoError(t, err)
		require.NoError(t, ociremote.WriteAttestations(tag.Context(), si, ociremote.WithRemoteOptions(opts...)))
		return fmt.Sprintf("/blobs/sha256:%x", sha256.Sum256(envelope))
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
	legacyBlob := publish(digest.Hex, signer, false)
	got, err := client.GetVexStatuses(context.Background(), ref)
	require.NoError(t, err)
	want := map[string]cautils.VexStatus{"CVE-2026-0001": {Status: "not_affected", Justification: "component_not_present"}}
	require.Equal(t, want, got)

	t.Run("partial referrers invalidate a valid legacy result", func(t *testing.T) {
		paginated.Store(true)
		defer paginated.Store(false)
		require.Empty(t, scan(key))
	})

	t.Run("redirected complete single-page listing preserves valid legacy status", func(t *testing.T) {
		redirects.Store(0)
		pageReads.Store(0)
		redirectBody.Store(`{"schemaVersion":2,"manifests":[]}`)
		redirectComplete.Store(true)
		defer redirectComplete.Store(false)
		statuses := scan(key)
		require.Positive(t, redirects.Load())
		require.Positive(t, pageReads.Load(), "allowed redirect to a complete single-page index must be followed")
		require.Equal(t, want, statuses)
	})

	t.Run("redirected listing with a second page invalidates the legacy status", func(t *testing.T) {
		redirects.Store(0)
		pageReads.Store(0)
		page2Reads.Store(0)
		redirectListing.Store(true)
		defer redirectListing.Store(false)
		statuses := scan(key)
		require.Positive(t, redirects.Load())
		require.Positive(t, pageReads.Load(), "follow allowed redirect before checking final completeness")
		require.Zero(t, page2Reads.Load(), "do not fetch subsequent pages after rejecting Link header")
		require.Empty(t, statuses)
	})

	t.Run("fragment-bearing redirect to listing with Link header invalidates the legacy status", func(t *testing.T) {
		redirects.Store(0)
		pageReads.Store(0)
		page2Reads.Store(0)
		redirectFragmentListing.Store(true)
		defer redirectFragmentListing.Store(false)
		statuses := scan(key)
		require.Positive(t, redirects.Load())
		require.Positive(t, pageReads.Load(), "follow fragment-bearing redirect and check Link completeness")
		require.Zero(t, page2Reads.Load(), "do not fetch subsequent pages after rejecting Link header")
		require.Empty(t, statuses)
	})

	t.Run("redirected HTTPS to HTTP downgrade invalidates the legacy status", func(t *testing.T) {
		redirects.Store(0)
		redirectDowngrade.Store(true)
		defer redirectDowngrade.Store(false)
		statuses := scan(key)
		require.Positive(t, redirects.Load())
		require.Empty(t, statuses)
	})

	for _, tc := range []struct {
		name        string
		status      int
		contentType string
	}{
		{name: "400", status: http.StatusBadRequest, contentType: "application/json"},
		{name: "404", status: http.StatusNotFound, contentType: "application/json"},
		{name: "406", status: http.StatusNotAcceptable, contentType: "application/json"},
		{name: "200 text/html", status: http.StatusOK, contentType: "text/html; charset=utf-8"},
	} {
		t.Run("redirected "+tc.name+" response invalidates the legacy status", func(t *testing.T) {
			redirects.Store(0)
			pageReads.Store(0)
			redirectStatus.Store(int32(tc.status))
			redirectContentType.Store(tc.contentType)
			redirectNonIndex.Store(true)
			defer redirectNonIndex.Store(false)

			statuses := scan(key)
			require.Positive(t, redirects.Load())
			require.Positive(t, pageReads.Load(), "follow redirect before rejecting non-index target response")
			require.Empty(t, statuses)
		})
	}

	t.Run("bundle lookup fails with a valid legacy attestation", func(t *testing.T) {
		rejectBundles.Store(true)
		defer rejectBundles.Store(false)
		got, err := client.GetVexStatuses(t.Context(), ref)
		require.ErrorContains(t, err, "bundles")
		require.Empty(t, got)
	})

	// An unrelated referrer is not a failed bundle lookup.
	unrelated := v1mutate.Subject(img, v1.Descriptor{Digest: digest}).(v1.Image)
	require.NoError(t, remote.Write(tag.Context().Tag("unrelated"), unrelated, opts...))
	got, err = client.GetVexStatuses(t.Context(), ref)
	require.NoError(t, err)
	require.Equal(t, want, got)

	bundleBlob := publish(digest.Hex, signer, true)
	for format, blob := range map[string]string{"bundle": bundleBlob, "legacy": legacyBlob} {
		t.Run("unreadable "+format+" layer", func(t *testing.T) {
			reads.Store(0)
			deniedBlob.Store(blob)
			defer deniedBlob.Store("")
			got, err := client.GetVexStatuses(t.Context(), ref)
			require.Positive(t, reads.Load())
			require.Error(t, err)
			require.Empty(t, got)
		})
	}
	// Replace the valid legacy attestation so only the bundle can pass.
	publish(strings.Repeat("a", 64), signer, false)
	require.Equal(t, want, scan(key))
	t.Run("redirected complete single-page listing delivers verified bundle status", func(t *testing.T) {
		index, err := ociremote.Referrers(tag.Context().Digest(digest.String()), "", ociremote.WithRemoteOptions(opts...))
		require.NoError(t, err)
		rawIndex, err := json.Marshal(index)
		require.NoError(t, err)
		redirects.Store(0)
		pageReads.Store(0)
		redirectBody.Store(string(rawIndex))
		redirectComplete.Store(true)
		defer redirectComplete.Store(false)
		statuses := scan(key)
		require.Positive(t, redirects.Load())
		require.Positive(t, pageReads.Load())
		require.Equal(t, want, statuses)
	})
	require.Empty(t, scan(""))
	t.Run("legacy lookup fails with a valid bundle", func(t *testing.T) {
		rejectLegacy.Store(true)
		got, err := client.GetVexStatuses(t.Context(), ref)
		require.ErrorContains(t, err, "legacy")
		require.Empty(t, got)
	})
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
	got, err = parse(vex.TypeURI, strings.Replace(open, "CVE-1", " cve-2024-1 ", 1))
	require.NoError(t, err)
	require.Equal(t, "fixed", got["CVE-2024-1"].Status)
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
	got, err = parse("https://docs.oasis-open.org/csaf/csaf/v2.0", strings.Replace(csaf, "CVE-1", "cve-2024-1234", 1))
	require.NoError(t, err)
	require.Equal(t, "affected", got["CVE-2024-1234"].Status)
	_, err = parse("https://docs.oasis-open.org/csaf/csaf/v2.0", strings.ReplaceAll(csaf, "other", "app"))
	require.ErrorContains(t, err, "conflicting")
}

func TestVEXConflictCoverage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	ref, err := name.NewDigest("example.com/team/app@" + digest)
	require.NoError(t, err)
	t.Run("equivalent CVEs cannot override conflicting statuses", func(t *testing.T) {
		for _, ids := range [][2]string{{"CVE-2024-1", " cVe-2024-1 "}, {" cVe-2024-1 ", "CVE-2024-1"}} {
			statuses := map[string]cautils.VexStatus{}
			require.NoError(t, addVEXStatus(statuses, ids[0], vex.StatusFixed, ""))
			require.ErrorContains(t, addVEXStatus(statuses, ids[1], vex.StatusAffected, ""), "conflicting")
			require.Equal(t, "fixed", statuses["CVE-2024-1"].Status)
			require.NoError(t, addVEXStatus(statuses, ids[1], vex.StatusFixed, ""))
			require.Len(t, statuses, 1)
		}
	})
	t.Run("opaque IDs remain case sensitive", func(t *testing.T) {
		statuses := map[string]cautils.VexStatus{}
		require.NoError(t, addVEXStatus(statuses, "https://example.org/Advisory", vex.StatusFixed, ""))
		require.NoError(t, addVEXStatus(statuses, "https://example.org/advisory", vex.StatusAffected, ""))
		require.Len(t, statuses, 2)
	})
	t.Run("Grype related IDs use the same CVE keys", func(t *testing.T) {
		statuses := map[string]cautils.VexStatus{"CVE-2024-1": {Status: "fixed"}, "CVE-2024-2": {Status: "affected"}}
		m := testIgnoreMatch("cve-2024-1", "cve-2024-2")
		require.ErrorContains(t, checkVEXMatches(match.NewMatches(m), statuses), "conflicting")
		m = testIgnoreMatch("CVE-2024-1")
		m.Vulnerability.Metadata = &vulnerability.Metadata{ID: "cve-2024-2"}
		require.ErrorContains(t, checkVEXMatches(match.NewMatches(m), statuses), "conflicting")
	})
	t.Run("keep the first nonempty justification", func(t *testing.T) {
		statuses := map[string]cautils.VexStatus{}
		for _, reason := range []string{"", "component_not_present", "vulnerable_code_not_present"} {
			require.NoError(t, addVEXStatus(statuses, "CVE-1", vex.StatusNotAffected, reason))
		}
		require.Equal(t, "component_not_present", statuses["CVE-1"].Justification)
	})
	t.Run("Grype links separately reported IDs", func(t *testing.T) {
		statuses := map[string]cautils.VexStatus{
			"GHSA-1": {Status: "not_affected"},
			"CVE-1":  {Status: "affected"},
		}
		related := testIgnoreMatch("GHSA-1", "CVE-1")
		require.ErrorContains(t, checkVEXMatches(match.NewMatches(related), statuses), "conflicting")
		metadata := testIgnoreMatch("GHSA-1")
		metadata.Vulnerability.Metadata = &vulnerability.Metadata{ID: "CVE-1"}
		require.ErrorContains(t, checkVEXMatches(match.NewMatches(metadata), statuses), "conflicting")
		require.NoError(t, checkVEXMatches(match.NewMatches(testIgnoreMatch("GHSA-1", "CVE-2")), statuses))
		statuses["CVE-1"] = statuses["GHSA-1"]
		require.NoError(t, checkVEXMatches(match.NewMatches(related), statuses))
	})
	t.Run("OpenVEX alias", func(t *testing.T) {
		doc := fmt.Sprintf(`{"@context":"https://openvex.dev/ns","statements":[
			{"vulnerability":{"name":"CVE-1"},"products":[{"@id":%[1]q}],"status":"fixed"},
			{"vulnerability":{"name":"GHSA-1","aliases":["CVE-1"]},"products":[{"@id":%[1]q}],"status":"affected","action_statement":"upgrade"}
		]}`, digest)
		require.ErrorContains(t, readOpenVEX([]byte(doc), ref, map[string]cautils.VexStatus{}), "conflicting")
	})
	t.Run("CSAF first affected", func(t *testing.T) {
		doc := fmt.Sprintf(`{"document":{"category":"csaf_vex"},
			"product_tree":{"full_product_names":[{"product_id":%[1]q}]},
			"vulnerabilities":[{"cve":"CVE-1","product_status":{"known_not_affected":[%[1]q],"first_affected":[%[1]q]}}]}`, digest)
		require.ErrorContains(t, readCSAF([]byte(doc), ref, map[string]cautils.VexStatus{}), "conflicting")
	})
	t.Run("CSAF relationship and group flag", func(t *testing.T) {
		doc := fmt.Sprintf(`{"document":{"category":"csaf_vex"},"product_tree":{
			"full_product_names":[{"product_id":"also-app","product_identification_helper":{"purl":"pkg:oci/app@%[1]s"}}],
			"relationships":[{"full_product_name":{"product_id":"app","product_identification_helper":{
				"purl":"pkg:oci/app@%[1]s","sbom_urls":["https://example.com/sbom"]}}}],
			"product_groups":[{"group_id":"group","product_ids":["app","other"]}]},
			"vulnerabilities":[{"cve":"CVE-1","product_status":{"known_not_affected":["app","also-app"]},
				"flags":[{"label":"unrelated","group_ids":["elsewhere"]},{"label":"component_not_present","group_ids":["group"]}]}]}`, digest)
		got := map[string]cautils.VexStatus{}
		require.NoError(t, readCSAF([]byte(doc), ref, got))
		require.Equal(t, cautils.VexStatus{Status: "not_affected", Justification: "component_not_present"}, got["CVE-1"])
	})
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

type deadlineTriggerContext struct {
	context.Context
	mu   sync.Mutex
	done chan struct{}
	err  error
}

func newDeadlineTriggerContext() *deadlineTriggerContext {
	return &deadlineTriggerContext{
		Context: context.Background(),
		done:    make(chan struct{}),
	}
}

func (c *deadlineTriggerContext) Done() <-chan struct{} { return c.done }

func (c *deadlineTriggerContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *deadlineTriggerContext) trigger(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
		close(c.done)
	}
	c.mu.Unlock()
}

func TestScanVerifiedVEX_DeadlinePreservesCompletedFindings(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	creds := RegistryCredentials{Username: "alice", Password: "test-only"}
	handler, _, _ := newBasicAuthOCIRegistryHandler(t, creds.Username, creds.Password)

	vexStarted := make(chan struct{}, 2)
	vexUnblock := make(chan struct{})
	t.Cleanup(func() { close(vexUnblock) })

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/referrers/") {
			select {
			case vexStarted <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				return
			case <-vexUnblock:
			}
		}
		handler.ServeHTTP(w, r)
	}))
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

	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&signer.PublicKey)
	require.NoError(t, err)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	t.Setenv("KUBESCAPE_VEX_PUBLIC_KEY", key)

	t.Run("caller deadline during slow VEX preserves completed scan results", func(t *testing.T) {
		for len(vexStarted) > 0 {
			<-vexStarted
		}
		svc := &Service{vp: stubVulnerabilityProvider{}, sources: []string{"registry"}}
		ctx := newDeadlineTriggerContext()
		go func() {
			<-vexStarted
			ctx.trigger(context.DeadlineExceeded)
		}()

		result, err := svc.ScanWithOptions(ctx, tag.String(), creds, nil, nil, ScanOptions{})
		require.NoError(t, err, "optional VEX deadline expiry must not discard completed vulnerability scan results")
		require.NotNil(t, result)
		require.NotEmpty(t, result.Packages)
		require.Empty(t, result.VexStatuses)
	})

	t.Run("explicit caller cancellation during VEX still returns context.Canceled", func(t *testing.T) {
		for len(vexStarted) > 0 {
			<-vexStarted
		}
		svc := &Service{vp: stubVulnerabilityProvider{}, sources: []string{"registry"}}
		ctx := newDeadlineTriggerContext()
		go func() {
			<-vexStarted
			ctx.trigger(context.Canceled)
		}()

		_, err := svc.ScanWithOptions(ctx, tag.String(), creds, nil, nil, ScanOptions{})
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("explicit caller cancellation right as matching finishes returns context.Canceled", func(t *testing.T) {
		svc := &Service{vp: stubVulnerabilityProvider{}, sources: []string{"registry"}}
		ctx := newDeadlineTriggerContext()
		_, err := svc.ScanWithOptions(ctx, tag.String(), creds, nil, nil, ScanOptions{
			OnMatchesReady: func() {
				ctx.trigger(context.Canceled)
			},
			// Force vexEnrichmentContext to return !ok if reached while canceled.
			VEXDeadline: time.Now().Add(-time.Second),
		})
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestHttpsOnlyAuthTransport_AllowsOrdinaryResponsesWithLinkOrRedirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `</next>; rel="next"`)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	tr := &httpsOnlyAuthTransport{base: srv.Client().Transport}
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/v2/ns/app/referrers/sha256:"+strings.Repeat("a", 64), nil)
	require.NoError(t, err)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err, "ordinary transport must not enforce VEX-specific referrers rules")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
}

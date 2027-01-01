package opaprocessor

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/resources"
	"github.com/sigstore/cosign/v3/pkg/types"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_has_signature(t *testing.T) {

	tests := []struct {
		name string
		img  string
		want bool
	}{
		{
			name: "valid signature",
			img:  "quay.io/kubescape/gateway",
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, has_signature(context.Background(), tt.img), tt.name)
		})
	}
}

func Test_has_signature_SigstoreBundle(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	repo := strings.TrimPrefix(server.URL, "http://") + "/test/signed"
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	unsigned := pushRandomImage(t, repo)

	legacy := pushRandomImage(t, repo)
	attachSignature(t, legacy, signImageDigestWithoutBundle(t, signer, legacy))

	bundled := pushRandomImage(t, repo)
	attachBundle(t, bundled, bundled, signer, nil, types.CosignSignPredicateType)

	provenanceOnly := pushRandomImage(t, repo)
	attachBundle(t, provenanceOnly, provenanceOnly, signer, nil, "https://slsa.dev/provenance/v1")

	otherSubject := pushRandomImage(t, repo)
	attachBundle(t, otherSubject, pushRandomImage(t, repo), signer, nil, types.CosignSignPredicateType)

	taggedRepo := strings.TrimPrefix(server.URL, "http://") + "/test/tagged"
	tagged := pushRandomImage(t, taggedRepo)
	attachBundle(t, tagged, tagged, signer, nil, types.CosignSignPredicateType)

	tests := []struct {
		name string
		img  string
		want bool
	}{
		{name: "unsigned image", img: unsigned.String(), want: false},
		{name: "legacy signature", img: legacy.String(), want: true},
		{name: "sigstore bundle signature", img: bundled.String(), want: true},
		{name: "sigstore bundle signature by tag", img: taggedRepo + ":latest", want: true},
		{name: "attestation bundle is not a signature", img: provenanceOnly.String(), want: false},
		{name: "bundle signs another image", img: otherSubject.String(), want: false},
		{name: "missing image", img: repo + ":missing", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, has_signature(context.Background(), tt.img))
		})
	}
}

func Test_has_signature_BundleEnvelopeSignatures(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	repo := strings.TrimPrefix(server.URL, "http://") + "/test/envelope"
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, tt := range []struct {
		name       string
		signatures []*protodsse.Signature
		want       bool
	}{
		{name: "empty signature list"},
		{name: "empty sig", signatures: []*protodsse.Signature{{}}},
		{name: "second sig has bytes", signatures: []*protodsse.Signature{{}, {Sig: []byte{1}}}, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			img := pushRandomImage(t, repo)
			bundle := newSignedBundle(t, img, signer, nil, types.CosignSignPredicateType)
			bundle.GetDsseEnvelope().Signatures = tt.signatures
			writeBundle(t, img, bundle)

			assert.Equal(t, tt.want, has_signature(context.Background(), img.String()))
		})
	}
}

func Test_has_signature_MissingImageFetchesManifestOnce(t *testing.T) {
	var manifestRequests atomic.Int32
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/manifests/") {
			manifestRequests.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	assert.False(t, has_signature(context.Background(), strings.TrimPrefix(server.URL, "http://")+"/test/absent:1.0"))
	assert.Equal(t, int32(1), manifestRequests.Load())
}

func Test_has_signature_CancelledContext(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	img := pushRandomImage(t, strings.TrimPrefix(server.URL, "http://")+"/test/signed")
	attachBundle(t, img, img, signer, nil, types.CosignSignPredicateType)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.False(t, has_signature(ctx, img.String()))
}

func Test_has_signature_CancelledDuringBundleLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/referrers/") {
			cancel()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	img := pushRandomImage(t, strings.TrimPrefix(server.URL, "http://")+"/test/stalled")

	start := time.Now()
	assert.False(t, has_signature(ctx, img.String()))
	assert.Less(t, time.Since(start), 5*time.Second)
}

const hasSignatureRule = `package armo_builtins

import rego.v1

deny contains msga if {
	pod := input[_]
	image := pod.spec.containers[_].image
	not cosign.has_signature(image)
	msga := {
		"alertMessage": image,
		"packagename": "armo_builtins",
		"alertScore": 7,
		"alertObject": {"k8sApiObjects": [pod]},
	}
}
`

func Test_has_signature_InvalidReferrerEntry(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, tt := range []struct {
		name, old, new string
		want           bool
	}{
		{name: "none", want: true},
		{name: "before the bundle", old: `"manifests":[{`, new: `"manifests":[{},{`},
		{name: "after the bundle", old: `}]`, new: `},{}]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)), registry.WithReferrersSupport(true))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.URL.Path, "/referrers/") {
					handler.ServeHTTP(w, r)
					return
				}
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, r)
				index := recorder.Body.String()
				if tt.old != "" {
					assert.Equal(t, 1, strings.Count(index, tt.old), index)
					index = strings.Replace(index, tt.old, tt.new, 1)
				}
				w.Header().Set("Content-Type", recorder.Header().Get("Content-Type"))
				_, _ = io.WriteString(w, index)
			}))
			t.Cleanup(server.Close)
			img := pushRandomImage(t, strings.TrimPrefix(server.URL, "http://")+"/test/signed")
			attachBundle(t, img, img, signer, nil, types.CosignSignPredicateType)

			assert.Equal(t, tt.want, has_signature(context.Background(), img.String()))
		})
	}
}

func Test_has_signature_MovedTagIsLookedUpAgain(t *testing.T) {
	var manifestGets atomic.Int32
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/manifests/") {
			manifestGets.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	repo := strings.TrimPrefix(server.URL, "http://") + "/test/moved"
	signed := pushRandomImage(t, repo) // pushed as :latest
	attachBundle(t, signed, signed, signer, nil, types.CosignSignPredicateType)

	opap := NewOPAProcessor(nil, nil, "test", "", "", false, nil)
	rule := testMakeRule("has-image-signature", hasSignatureRule)
	eval := func() []reporthandling.RuleResponse {
		input := []map[string]any{signaturePod("pod", "default", repo+":latest").GetObject()}
		responses, err := opap.runRegoOnK8s(context.Background(), rule, input, func(r *reporthandling.PolicyRule) string { return r.Rule }, resources.RegoDependenciesData{}, "C-0237")
		require.NoError(t, err)
		return responses
	}

	assert.Empty(t, eval())
	manifestGets.Store(0)
	assert.Empty(t, eval())
	assert.Zero(t, manifestGets.Load(), "an unmoved tag only needs its digest")
	pushRandomImage(t, repo) // moves :latest to an unsigned image
	assert.Len(t, eval(), 1, "the tag now names an unsigned image")
}

func Test_has_signature_UnresolvedTagIsNotCached(t *testing.T) {
	var headDenied atomic.Bool
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if headDenied.Load() && r.Method == http.MethodHead && strings.Contains(r.URL.Path, "/manifests/") {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	repo := strings.TrimPrefix(server.URL, "http://") + "/test/nohead"
	signed := pushRandomImage(t, repo)
	attachBundle(t, signed, signed, signer, nil, types.CosignSignPredicateType)
	headDenied.Store(true)

	cache := &signatureCache{}
	assert.True(t, has_signature(withSignatureCache(context.Background(), cache), repo+":latest"))
	cache.results.Range(func(key, _ any) bool {
		t.Errorf("cached %v without a resolved digest", key)
		return true
	})
}

func Test_has_signature_WaiterOutlivesCancelledLookup(t *testing.T) {
	started := make(chan struct{})
	var armed atomic.Bool
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/referrers/") && armed.CompareAndSwap(true, false) {
			close(started)
			<-r.Context().Done()
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	img := pushRandomImage(t, strings.TrimPrefix(server.URL, "http://")+"/test/waiter")
	attachBundle(t, img, img, signer, nil, types.CosignSignPredicateType)

	armed.Store(true)

	cache := &signatureCache{}
	leaderCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	leader := make(chan bool)
	go func() { leader <- has_signature(withSignatureCache(leaderCtx, cache), img.String()) }()
	<-started
	waiter := make(chan bool)
	go func() { waiter <- has_signature(withSignatureCache(context.Background(), cache), img.String()) }()
	time.Sleep(100 * time.Millisecond) // let the waiter join the stalled lookup
	cancel()

	assert.False(t, <-leader)
	assert.True(t, <-waiter)
}

func Test_has_signature_WaiterStopsAtItsOwnDeadline(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var armed atomic.Bool
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && armed.CompareAndSwap(true, false) {
			close(started)
			<-release
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	img := pushRandomImage(t, strings.TrimPrefix(server.URL, "http://")+"/test/deadline").String()
	armed.Store(true)

	cache := &signatureCache{}
	leader := make(chan bool, 1)
	go func() { leader <- has_signature(withSignatureCache(context.Background(), cache), img) }()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	waiter := make(chan bool, 1)
	go func() { waiter <- has_signature(withSignatureCache(ctx, cache), img) }()

	select {
	case signed := <-waiter:
		assert.False(t, signed)
	case <-time.After(5 * time.Second):
		t.Error("the waiter is still blocked after its deadline")
	}
	close(release)
	<-leader
}

func Test_has_signature_PrivateTagIsCached(t *testing.T) {
	var private atomic.Bool
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, password, _ := r.BasicAuth(); private.Load() && (user != "user" || password != "password") {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	host := strings.TrimPrefix(server.URL, "http://")
	signed := pushRandomImage(t, host+"/test/private")
	attachBundle(t, signed, signed, signer, nil, types.CosignSignPredicateType)
	private.Store(true)

	config := t.TempDir()
	t.Setenv("DOCKER_CONFIG", config)
	auth := fmt.Sprintf(`{"auths":{%q:{"username":"user","password":"password"}}}`, host)
	require.NoError(t, os.WriteFile(filepath.Join(config, "config.json"), []byte(auth), 0o600))

	cache := &signatureCache{}
	assert.True(t, has_signature(withSignatureCache(context.Background(), cache), host+"/test/private:latest"))
	cached, _ := cache.results.Load(signed.String())
	assert.Equal(t, true, cached)
}

func Test_has_signature_ConcurrentLookupsAreShared(t *testing.T) {
	var manifestGets atomic.Int32
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/manifests/") {
			manifestGets.Add(1)
			time.Sleep(200 * time.Millisecond) // keep the first lookup in flight
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	img := pushRandomImage(t, strings.TrimPrefix(server.URL, "http://")+"/test/shared").String()

	lookups := func(callers int) int32 {
		ctx := withSignatureCache(context.Background(), &signatureCache{})
		manifestGets.Store(0)
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() { assert.False(t, has_signature(ctx, img)) })
		}
		wg.Wait()
		return manifestGets.Load()
	}

	one := lookups(1)
	assert.Positive(t, one)
	assert.Equal(t, one, lookups(8))
}

func TestProcess_SharesSignatureLookupsAcrossNamespaces(t *testing.T) {
	t.Setenv("LARGE_CLUSTER_SIZE", "1") // force one scope per namespace

	var manifestRequests atomic.Int32
	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/manifests/") {
			manifestRequests.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	repo := strings.TrimPrefix(server.URL, "http://") + "/test/"
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	unsigned := pushRandomImage(t, repo+"unsigned")
	legacy := pushRandomImage(t, repo+"legacy")
	attachSignature(t, legacy, signImageDigestWithoutBundle(t, signer, legacy))
	bundled := pushRandomImage(t, repo+"bundled")
	attachBundle(t, bundled, bundled, signer, nil, types.CosignSignPredicateType)

	rule := testMakeRule("has-image-signature", hasSignatureRule)
	rule.Match = []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}}}
	policies := &cautils.Policies{Controls: map[string]reporthandling.Control{
		"C-0237": {ControlID: "C-0237", Rules: []reporthandling.PolicyRule{*rule}},
	}}

	// scan runs a new scan of the same images in each namespace and returns its
	// manifest requests.
	scan := func(namespaces ...string) int32 {
		opap := newParityProcessor(policies)
		opap.AllResources = map[string]workloadinterface.IMetadata{}
		opap.K8SResources = cautils.K8SResources{}
		want := map[string]apis.ScanningStatus{}
		for _, namespace := range namespaces {
			for img, status := range map[string]apis.ScanningStatus{
				unsigned.String(): apis.StatusFailed,
				legacy.String():   apis.StatusPassed,
				bundled.String():  apis.StatusPassed,
			} {
				pod := signaturePod(fmt.Sprintf("pod-%d", len(want)), namespace, img)
				opap.AllResources[pod.GetID()] = pod
				opap.K8SResources["/v1/pods"] = append(opap.K8SResources["/v1/pods"], pod.GetID())
				want[pod.GetID()] = status
			}
		}
		opap.SetInitialResourceCount(len(want))

		manifestRequests.Store(0)
		require.NoError(t, opap.Process(context.Background(), policies, nil))
		got := map[string]apis.ScanningStatus{}
		for id, result := range opap.ResourcesResult {
			got[id] = result.GetStatus(nil).Status()
		}
		assert.Equal(t, want, got)
		return manifestRequests.Load()
	}

	one := scan("ns-a")
	assert.Positive(t, one)
	assert.Equal(t, one, scan("ns-a", "ns-b"), "a second namespace must not repeat the lookups, and a new scan must not reuse them")
}

func TestRunRegoOnK8s_InconclusiveSignatureLookupIsRetried(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, tt := range []struct {
		name string
		// breaks reports whether the request, the nth manifest or referrers
		// request of the first lookup, is the one that goes wrong.
		breaks func(path string, n int32) bool
		status int // answer of the broken request, 403 by default
		legacy bool
		cancel bool
	}{
		{name: "image manifest denied", breaks: func(_ string, n int32) bool { return n == 1 }},
		{name: "image manifest not found", breaks: func(_ string, n int32) bool { return n == 1 }, status: http.StatusNotFound},
		{name: "signature manifest denied", breaks: func(path string, _ int32) bool { return strings.HasSuffix(path, ".sig") }, legacy: true},
		{name: "referrers denied", breaks: func(path string, _ int32) bool { return strings.Contains(path, "/referrers/") }},
		{name: "bundle manifest denied", breaks: func(_ string, n int32) bool { return n == 4 }},
		{name: "context cancelled", breaks: func(path string, _ int32) bool { return strings.Contains(path, "/referrers/") }, cancel: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var armed, broke atomic.Bool
			var requests atomic.Int32
			handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)), registry.WithReferrersSupport(true))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				lookup := strings.Contains(r.URL.Path, "/manifests/") || strings.Contains(r.URL.Path, "/referrers/")
				if armed.Load() && lookup && tt.breaks(r.URL.Path, requests.Add(1)) {
					broke.Store(true)
					if tt.cancel {
						cancel()
						<-r.Context().Done()
						return
					}
					w.WriteHeader(cmp.Or(tt.status, http.StatusForbidden))
					return
				}
				handler.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			img := pushRandomImage(t, strings.TrimPrefix(server.URL, "http://")+"/test/signed")
			if tt.legacy {
				attachSignature(t, img, signImageDigestWithoutBundle(t, signer, img))
			} else {
				attachBundle(t, img, img, signer, nil, types.CosignSignPredicateType)
			}

			opap := NewOPAProcessor(nil, nil, "test", "", "", false, nil)
			rule := testMakeRule("has-image-signature", hasSignatureRule)
			eval := func(ctx context.Context) ([]reporthandling.RuleResponse, error) {
				input := []map[string]any{signaturePod("pod", "default", img.String()).GetObject()}
				return opap.runRegoOnK8s(ctx, rule, input, func(r *reporthandling.PolicyRule) string { return r.Rule }, resources.RegoDependenciesData{}, "C-0237")
			}

			armed.Store(true)
			responses, err := eval(ctx)
			require.True(t, broke.Load())
			if !tt.cancel {
				require.NoError(t, err)
				assert.Len(t, responses, 1)
			}

			armed.Store(false)
			responses, err = eval(context.Background())
			require.NoError(t, err)
			assert.Empty(t, responses, "the image is signed, the first answer must not be reused")
		})
	}
}

func signaturePod(podName, namespace, img string) workloadinterface.IMetadata {
	return workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": podName, "namespace": namespace},
		"spec":       map[string]any{"containers": []any{map[string]any{"name": "app", "image": img}}},
	})
}

package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockScanImageKubescape struct {
	meta.IKubescape
	gotInfo *metav1.ImageScanInfo
}

func (m *mockScanImageKubescape) Context() context.Context {
	return context.Background()
}

func (m *mockScanImageKubescape) ScanImageContext(_ context.Context, imgScanInfo *metav1.ImageScanInfo, _ *cautils.ScanInfo) (bool, error) {
	m.gotInfo = imgScanInfo
	return false, nil
}

func TestValidateImageCmdInputs(t *testing.T) {
	require.NoError(t, validateImageCmdInputs([]string{"nginx:latest"}, "", "", "", ""))
	require.Error(t, validateImageCmdInputs(nil, "", "", "", ""))
	require.ErrorContains(t, validateImageCmdInputs([]string{"nginx:latest"}, "", "my-org", "", ""), "--org and --user require --registry")
	require.ErrorContains(t, validateImageCmdInputs(nil, "ghcr", "", "", ""), "--registry requires --org or --user")
	require.ErrorContains(t, validateImageCmdInputs(nil, "ghcr", "my-org", "alice", ""), "--org and --user cannot be used together")
	require.NoError(t, validateImageCmdInputs(nil, "ghcr", "my-org", "", ""))
	require.NoError(t, validateImageCmdInputs(nil, "ghcr", "", "alice", ""))
}

func TestValidateImageCmdInputs_Harbor(t *testing.T) {
	tests := []struct {
		name                        string
		registry, org, user, regURL string
		wantErr                     string
	}{
		{name: "ok", registry: "harbor", org: "proj", regURL: "harbor.example.com"},
		{name: "missing registry url", registry: "harbor", org: "proj", wantErr: "--registry harbor requires --registry-url"},
		{name: "missing org", registry: "harbor", regURL: "harbor.example.com", wantErr: "--registry requires --org or --user"},
		{name: "user rejected", registry: "harbor", user: "alice", regURL: "harbor.example.com", wantErr: "--user is not supported for --registry harbor (use --org)"},
		{name: "registry url with ghcr", registry: "ghcr", org: "acme", regURL: "harbor.example.com", wantErr: "--registry-url is not supported for --registry ghcr"},
		{name: "registry url with quay", registry: "quay", org: "acme", regURL: "harbor.example.com", wantErr: "--registry-url is not supported for --registry quay"},
		{name: "registry url without registry", regURL: "harbor.example.com", wantErr: "--registry-url requires --registry"},
		{name: "unsupported provider lists harbor", registry: "docker", org: "acme", wantErr: "(supported: ghcr, quay, harbor)"},
		{name: "http public hostname rejected", registry: "harbor", org: "proj", regURL: "http://harbor.example.com:8080", wantErr: "image scans of harbor.example.com:8080 use HTTPS, so --registry-url with http:// only works for localhost, loopback and private network addresses; use https://"},
		{name: "uppercase http public hostname rejected", registry: "harbor", org: "proj", regURL: "HTTP://harbor.example.com:8080/", wantErr: "image scans of harbor.example.com:8080 use HTTPS"},
		{name: "https single label rejected", registry: "harbor", org: "proj", regURL: "https://harbor", wantErr: `--registry-url "https://harbor" has no dot or port, so image names built from it would point to Docker Hub; add the port, for example harbor:443`},
		{name: "bare single label rejected", registry: "harbor", org: "proj", regURL: "harbor", wantErr: "add the port, for example harbor:443"},
		{name: "single label with port", registry: "harbor", org: "proj", regURL: "harbor:443"},
		{name: "https single label with port", registry: "harbor", org: "proj", regURL: "https://harbor:443"},
		{name: "localhost with port", registry: "harbor", org: "proj", regURL: "localhost:8080"},
		{name: "http localhost", registry: "harbor", org: "proj", regURL: "http://localhost:8080"},
		{name: "http loopback", registry: "harbor", org: "proj", regURL: "http://127.0.0.1:8080"},
		{name: "http private network", registry: "harbor", org: "proj", regURL: "http://10.0.0.5:8080"},
		{name: "https hostname with port", registry: "harbor", org: "proj", regURL: "https://harbor.example.com:8443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateImageCmdInputs([]string{"nginx:latest"}, tt.registry, tt.org, tt.user, tt.regURL)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestEnumerateRegistryImages_UnsupportedProvider(t *testing.T) {
	_, err := enumerateRegistryImages(context.Background(), "unknown", "my-org", "", "", shared.ImageCredentials{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported --registry provider")
}

func TestScanImageCmd_EnumeratesAndMergesWithPositionalImages(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/packages":
			_ = json.NewEncoder(w).Encode([]imagescan.GHCRPackage{
				{ID: 1, Name: "app", Visibility: "public"},
			})
		case "/orgs/acme/packages/container/app/versions":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 10, "name": "sha256:aaa", "metadata": map[string]any{"package_type": "container", "container": map[string]any{"tags": []string{"v1"}}}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origFactory := ghcrAdaptorFactory
	ghcrAdaptorFactory = func(opts ...imagescan.GHCRAdaptorOption) *imagescan.GHCRAdaptor {
		allOpts := append([]imagescan.GHCRAdaptorOption{
			imagescan.WithGHCRAPIBaseURL(srv.URL),
			imagescan.WithGHCRInsecureHTTPCredentials(),
			imagescan.WithGHCRMaxRetries(0),
		}, opts...)
		return origFactory(allOpts...)
	}
	defer func() { ghcrAdaptorFactory = origFactory }()

	token := "test-token-" + t.Name()
	scanInfo := &cautils.ScanInfo{
		RegistryAuthority: "ghcr.io",
		RegistryToken:     token,
	}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"nginx:1.27", "--registry", "ghcr", "--org", "acme"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	assert.Equal(t, "Bearer "+token, gotAuth)
	assert.Equal(t, "ghcr.io", mockKS.gotInfo.Authority)
	assert.Equal(t, "oauth2", mockKS.gotInfo.Username)
	assert.Equal(t, token, mockKS.gotInfo.Password)
	assert.Empty(t, mockKS.gotInfo.Token)
	assert.Equal(t, []string{"nginx:1.27", "ghcr.io/acme/app:v1"}, mockKS.gotInfo.Images)
	assert.Equal(t, []string{"nginx:1.27", "ghcr.io/acme/app:v1"}, scanInfo.InputPatterns)
}

func TestScanImageCmd_QuayEnumeration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/discovery":
			_ = json.NewEncoder(w).Encode(map[string]any{"routes": []any{}})
		case "/api/v1/repository":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"repositories": []map[string]string{{"name": "kubescape"}},
			})
		case "/api/v1/repository/kubescape/kubescape/tag/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tags":           []map[string]string{{"name": "v3.0.0"}, {"name": "latest"}},
				"has_additional": false,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origFactory := quayAdaptorFactory
	quayAdaptorFactory = func(opts ...imagescan.QuayAdaptorOption) *imagescan.QuayAdaptor {
		srvClient := srv.Client()
		transport := srvClient.Transport
		routingClient := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				cloned := req.Clone(req.Context())
				cloned.URL.Scheme = "http"
				cloned.URL.Host = strings.TrimPrefix(srv.URL, "http://")
				return transport.RoundTrip(cloned)
			}),
		}
		allOpts := append([]imagescan.QuayAdaptorOption{imagescan.WithHTTPClient(routingClient)}, opts...)
		return origFactory(allOpts...)
	}
	defer func() { quayAdaptorFactory = origFactory }()

	scanInfo := &cautils.ScanInfo{}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"--registry", "quay", "--org", "kubescape"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	want := []string{
		"quay.io/kubescape/kubescape:latest",
		"quay.io/kubescape/kubescape:v3.0.0",
	}
	assert.Equal(t, want, mockKS.gotInfo.Images)
	assert.Equal(t, want, scanInfo.InputPatterns)
}

func newFakeHarborServer(t *testing.T, artifactsStatus int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.EscapedPath() {
		case "/api/v2.0/systeminfo":
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case "/api/v2.0/projects/hxia/repositories":
			_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "hxia/test-image"}})
		case "/api/v2.0/projects/hxia/repositories/test-image/artifacts":
			if artifactsStatus != http.StatusOK {
				w.WriteHeader(artifactsStatus)
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"type": "IMAGE", "tags": []map[string]string{{"name": "v1.0.0"}, {"name": "latest"}}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestScanImageCmd_HarborEnumeration(t *testing.T) {
	srv := newFakeHarborServer(t, http.StatusOK)
	host := strings.TrimPrefix(srv.URL, "http://")

	scanInfo := &cautils.ScanInfo{}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", srv.URL, "--org", "hxia"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	want := []string{
		host + "/hxia/test-image:latest",
		host + "/hxia/test-image:v1.0.0",
	}
	assert.Equal(t, want, mockKS.gotInfo.Images)
	assert.Equal(t, want, scanInfo.InputPatterns)
}

func TestScanImageCmd_HarborTokenIsNotRewritten(t *testing.T) {
	srv := newFakeHarborServer(t, http.StatusOK)

	origFactory := harborAdaptorFactory
	harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
		return origFactory(append([]imagescan.HarborAdaptorOption{imagescan.WithHarborInsecureHTTPCredentials()}, opts...)...)
	}
	defer func() { harborAdaptorFactory = origFactory }()

	scanInfo := &cautils.ScanInfo{RegistryToken: "harbor-token"}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", srv.URL, "--org", "hxia"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	assert.Equal(t, "harbor-token", mockKS.gotInfo.Token)
	assert.Empty(t, mockKS.gotInfo.Username)
	assert.Empty(t, mockKS.gotInfo.Password)
}

func TestScanImageCmd_HarborEnumerationErrorSkipsScanner(t *testing.T) {
	srv := newFakeHarborServer(t, http.StatusInternalServerError)

	scanInfo := &cautils.ScanInfo{}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"nginx:1.27", "--registry", "harbor", "--registry-url", srv.URL, "--org", "hxia"})

	err := cmd.Execute()
	require.ErrorContains(t, err, "harbor api returned status 500")
	assert.Nil(t, mockKS.gotInfo)
	assert.Empty(t, scanInfo.InputPatterns)
}

func TestScanImageCmd_HarborRejectsUnscannableRegistryURL(t *testing.T) {
	tests := []struct {
		name, regURL, wantErr string
	}{
		{name: "http public hostname", regURL: "http://harbor.example.com:8080", wantErr: "image scans of harbor.example.com:8080 use HTTPS, so --registry-url with http:// only works for localhost, loopback and private network addresses; use https://"},
		{name: "single label host", regURL: "https://harbor", wantErr: `--registry-url "https://harbor" has no dot or port, so image names built from it would point to Docker Hub; add the port, for example harbor:443`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factoryCalls := 0
			origFactory := harborAdaptorFactory
			harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
				factoryCalls++
				return origFactory(opts...)
			}
			defer func() { harborAdaptorFactory = origFactory }()

			scanInfo := &cautils.ScanInfo{}
			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, scanInfo)
			cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", tt.regURL, "--org", "rockers"})

			err := cmd.Execute()
			assert.Equal(t, 0, factoryCalls)
			assert.Nil(t, mockKS.gotInfo)
			assert.Empty(t, scanInfo.InputPatterns)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

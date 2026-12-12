package scan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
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
	srv := httptest.NewServer(fakeHarborHandler(artifactsStatus))
	t.Cleanup(srv.Close)
	return srv
}

func fakeHarborHandler(artifactsStatus int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
	}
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
	// Credentials are rejected for loopback hosts, so route a public hostname to a local TLS Harbor.
	srv := httptest.NewTLSServer(fakeHarborHandler(http.StatusOK))
	defer srv.Close()
	origFactory := harborAdaptorFactory
	harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
		transport := srv.Client().Transport
		routingClient := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				cloned := req.Clone(req.Context())
				cloned.URL.Host = strings.TrimPrefix(srv.URL, "https://")
				return transport.RoundTrip(cloned)
			}),
		}
		return origFactory(append([]imagescan.HarborAdaptorOption{imagescan.WithHarborHTTPClient(routingClient)}, opts...)...)
	}
	defer func() { harborAdaptorFactory = origFactory }()

	scanInfo := &cautils.ScanInfo{RegistryToken: "harbor-token"}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", "https://harbor.example.com", "--org", "hxia"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	assert.Equal(t, []string{"harbor.example.com/hxia/test-image:latest", "harbor.example.com/hxia/test-image:v1.0.0"}, mockKS.gotInfo.Images)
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

func TestValidateHarborCredentialTransport(t *testing.T) {
	password := shared.ImageCredentials{Username: "alice", Password: "secret"}
	token := shared.ImageCredentials{Token: "harbor-token"}
	tests := []struct {
		name        string
		regURL      string
		credentials shared.ImageCredentials
		wantErr     string
	}{
		{name: "https private network with password", regURL: "https://10.0.0.5:443", credentials: password, wantErr: "registry credentials can't be used with --registry-url 10.0.0.5:443: scans of localhost, loopback and private IP addresses can fall back to plain http and send them unencrypted; use a DNS name for this Harbor"},
		{name: "https localhost with token", regURL: "https://localhost:8443", credentials: token, wantErr: "registry credentials can't be used with --registry-url localhost:8443"},
		{name: "http loopback with password", regURL: "http://127.0.0.1:8080", credentials: password, wantErr: "registry credentials can't be used with --registry-url 127.0.0.1:8080"},
		{name: "https private network anonymous", regURL: "https://10.0.0.5:443"},
		{name: "username without password is anonymous", regURL: "https://10.0.0.5:443", credentials: shared.ImageCredentials{Username: "alice"}},
		{name: "https public hostname with password", regURL: "https://harbor.example.com", credentials: password},
		{name: "single label with port and password", regURL: "harbor:443", credentials: password},
		{name: "local suffix with password", regURL: "harbor.local:443", credentials: password},
		{name: "ipv6 unique local with password", regURL: "[fd00::1]:443", credentials: password},
		{name: "loopback other than 127.0.0.1 with password", regURL: "127.0.0.2:443", credentials: password},
		{name: "localhost subdomain with password", regURL: "foo.localhost:443", credentials: password, wantErr: "registry credentials can't be used with --registry-url foo.localhost:443"},
		{name: "private network with token", regURL: "192.168.1.1:443", credentials: token, wantErr: "registry credentials can't be used with --registry-url 192.168.1.1:443"},
	}
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateHarborCredentialTransport(context.Background(), tt.regURL, tt.credentials)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestScanImageCmd_HarborRejectsCredentialsForFallbackHosts(t *testing.T) {
	tests := []struct {
		name     string
		scanInfo cautils.ScanInfo
		args     []string
	}{
		{name: "username and password", args: []string{"-u", "alice", "-p", "secret"}},
		{name: "token", scanInfo: cautils.ScanInfo{RegistryToken: "harbor-token"}},
	}
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				fakeHarborHandler(http.StatusOK)(w, r)
			}))
			defer srv.Close()

			factoryCalls := 0
			origFactory := harborAdaptorFactory
			harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
				factoryCalls++
				return origFactory(opts...)
			}
			defer func() { harborAdaptorFactory = origFactory }()

			scanInfo := tt.scanInfo
			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, &scanInfo)
			cmd.SetArgs(append([]string{"--registry", "harbor", "--registry-url", srv.URL, "--org", "hxia"}, tt.args...))

			err := cmd.Execute()
			require.ErrorContains(t, err, "registry credentials can't be used with --registry-url "+strings.TrimPrefix(srv.URL, "https://")+": scans of localhost, loopback and private IP addresses can fall back to plain http and send them unencrypted; use a DNS name for this Harbor")
			assert.Equal(t, 0, factoryCalls)
			assert.Equal(t, int32(0), requests.Load())
			assert.Nil(t, mockKS.gotInfo)
		})
	}
}

func writeDockerConfig(t *testing.T, host string) {
	t.Helper()
	dir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	cfg := `{"auths":{"` + host + `":{"auth":"` + auth + `"}}}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600))
	t.Setenv("DOCKER_CONFIG", dir)
}

func TestScanImageCmd_HarborRejectsDockerConfigCredentialsForFallbackHosts(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fakeHarborHandler(http.StatusOK)(w, r)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	writeDockerConfig(t, host)

	factoryCalls := 0
	origFactory := harborAdaptorFactory
	harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
		factoryCalls++
		return origFactory(opts...)
	}
	defer func() { harborAdaptorFactory = origFactory }()

	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, &cautils.ScanInfo{})
	cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", srv.URL, "--org", "hxia"})

	err := cmd.Execute()
	require.EqualError(t, err, "--registry-url "+host+" has saved credentials in your docker config, and scans of localhost, loopback and private IP addresses can fall back to plain http and send them unencrypted; use a DNS name for this Harbor")
	assert.Equal(t, 0, factoryCalls)
	assert.Equal(t, int32(0), requests.Load())
	assert.Nil(t, mockKS.gotInfo)
}

func TestValidateHarborCredentialTransportIgnoresDockerConfigForOtherHosts(t *testing.T) {
	writeDockerConfig(t, "10.0.0.6:443")
	require.NoError(t, validateHarborCredentialTransport(context.Background(), "https://10.0.0.5:443", shared.ImageCredentials{}))
}

func TestScanImageCmd_HarborCredentialLookupHonorsScanTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the docker credential helper")
	}
	// A docker credential helper that never answers.
	helperDir := t.TempDir()
	helper := filepath.Join(helperDir, "docker-credential-hang")
	require.NoError(t, os.WriteFile(helper, []byte("#!/bin/sh\nsleep 30\n"), 0o700)) //nolint:gosec // G306: the fake credential helper must be executable
	t.Setenv("PATH", helperDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	configDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "config.json"), []byte(`{"credHelpers":{"127.0.0.1:5000":"hang"}}`), 0o600))
	t.Setenv("DOCKER_CONFIG", configDir)

	factoryCalls := 0
	origFactory := harborAdaptorFactory
	harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
		factoryCalls++
		return origFactory(opts...)
	}
	defer func() { harborAdaptorFactory = origFactory }()

	scanInfo := &cautils.ScanInfo{ScanTimeout: 500 * time.Millisecond}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", "https://127.0.0.1:5000", "--org", "proj"})

	start := time.Now()
	err := cmd.Execute()
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 10*time.Second)
	assert.Equal(t, 0, factoryCalls)
	assert.Nil(t, mockKS.gotInfo)
}

func TestScanImageCmd_HarborAllowsAnonymousFallbackHosts(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	srv := httptest.NewTLSServer(fakeHarborHandler(http.StatusOK))
	defer srv.Close()
	origFactory := harborAdaptorFactory
	harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
		return origFactory(append([]imagescan.HarborAdaptorOption{imagescan.WithHarborHTTPClient(srv.Client())}, opts...)...)
	}
	defer func() { harborAdaptorFactory = origFactory }()

	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, &cautils.ScanInfo{})
	cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", srv.URL, "--org", "hxia"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	host := strings.TrimPrefix(srv.URL, "https://")
	assert.Equal(t, []string{host + "/hxia/test-image:latest", host + "/hxia/test-image:v1.0.0"}, mockKS.gotInfo.Images)
}

// Pins the go-containerregistry behaviour validateHarborCredentialTransport relies on: loopback hosts fall back to http and still send credentials.
func TestRegistryClientFallsBackToHTTPWithCredentialsForLoopback(t *testing.T) {
	var mu sync.Mutex
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/":
			if r.Header.Get("Authorization") == "" {
				w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/v2/proj/app/manifests/"):
			mu.Lock()
			gotAuth = append(gotAuth, r.Header.Get("Authorization"))
			mu.Unlock()
			w.Header().Set("Content-Type", string(types.OCIManifestSchema1))
			w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("0", 64))
			w.Header().Set("Content-Length", "2")
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ref, err := name.ParseReference(strings.TrimPrefix(srv.URL, "http://") + "/proj/app:v1")
	require.NoError(t, err)
	_, err = remote.Head(ref, remote.WithAuth(&authn.Basic{Username: "u", Password: "p"}))
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, gotAuth)
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("u:p")), gotAuth[0])
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestScanImageCmd_QuayEnumerationFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/api/v1/discovery":
			_, _ = w.Write([]byte(`{"routes":[]}`))

		case "/api/v1/repository":
			_, _ = w.Write([]byte(`{
				"repositories":[{"name":"kubescape"}]
			}`))

		case "/api/v1/repository/kubescape/kubescape/tag/":
			switch r.URL.Query().Get("page") {
			case "1":
				_, _ = w.Write([]byte(`{
					"tags":[{"name":"latest"}],
					"has_additional":true
				}`))

			case "2":
				http.Error(w, "tag enumeration failed",
					http.StatusInternalServerError)

			default:
				http.Error(w, "unexpected page",
					http.StatusBadRequest)
			}

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origFactory := quayAdaptorFactory
	quayAdaptorFactory = func(opts ...imagescan.QuayAdaptorOption) *imagescan.QuayAdaptor {
		transport := srv.Client().Transport

		routingClient := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				cloned := req.Clone(req.Context())
				cloned.URL.Scheme = "http"
				cloned.URL.Host = strings.TrimPrefix(srv.URL, "http://")
				return transport.RoundTrip(cloned)
			}),
		}

		allOpts := append([]imagescan.QuayAdaptorOption{
			imagescan.WithHTTPClient(routingClient),
			imagescan.WithMaxRetries(0),
		}, opts...)

		return origFactory(allOpts...)
	}
	defer func() { quayAdaptorFactory = origFactory }()

	scanInfo := &cautils.ScanInfo{}
	mockKS := &mockScanImageKubescape{}

	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"--registry", "quay", "--org", "kubescape"})

	require.Error(t, cmd.Execute())
	assert.Nil(t, mockKS.gotInfo)
	assert.Empty(t, scanInfo.InputPatterns)
}

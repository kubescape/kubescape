package scan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/spf13/cobra"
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
	require.NoError(t, validateImageCmdInputs([]string{"nginx:latest"}, "", "", "", "", false))
	require.Error(t, validateImageCmdInputs(nil, "", "", "", "", false))
	require.ErrorContains(t, validateImageCmdInputs([]string{"nginx:latest"}, "", "my-org", "", "", false), "--org and --user require --registry")
	require.ErrorContains(t, validateImageCmdInputs(nil, "ghcr", "", "", "", false), "--registry requires --org or --user")
	require.ErrorContains(t, validateImageCmdInputs(nil, "ghcr", "my-org", "alice", "", false), "--org and --user cannot be used together")
	require.NoError(t, validateImageCmdInputs(nil, "ghcr", "my-org", "", "", false))
	require.NoError(t, validateImageCmdInputs(nil, "ghcr", "", "alice", "", false))
}

func TestValidateImageCmdInputs_Harbor(t *testing.T) {
	tests := []struct {
		name                        string
		registry, org, user, regURL string
		allowHTTP                   bool
		wantErr                     string
	}{
		{name: "ok", registry: "harbor", org: "proj", regURL: "harbor.example.com"},
		{name: "missing registry url", registry: "harbor", org: "proj", wantErr: "--registry harbor requires --registry-url"},
		{name: "missing org", registry: "harbor", regURL: "harbor.example.com", wantErr: "--registry requires --org or --user"},
		{name: "user rejected", registry: "harbor", user: "alice", regURL: "harbor.example.com", wantErr: "--user is not supported for --registry harbor (use --org)"},
		{name: "registry url with ghcr", registry: "ghcr", org: "acme", regURL: "harbor.example.com", wantErr: "--registry-url is not supported for --registry ghcr"},
		{name: "registry url with quay", registry: "quay", org: "acme", regURL: "harbor.example.com", wantErr: "--registry-url is not supported for --registry quay"},
		{name: "registry url without registry", regURL: "harbor.example.com", wantErr: "--registry-url requires --registry"},
		{name: "unsupported provider lists harbor", registry: "docker", org: "acme", wantErr: "(supported: ghcr, quay, harbor, docker-v2)"},
		{name: "http public hostname rejected", registry: "harbor", org: "proj", regURL: "http://harbor.example.com:8080", wantErr: "image scans of harbor.example.com:8080 use HTTPS, so use https:// in --registry-url"},
		{name: "uppercase http public hostname rejected", registry: "harbor", org: "proj", regURL: "HTTP://harbor.example.com:8080/", wantErr: "image scans of harbor.example.com:8080 use HTTPS"},
		{name: "https single label rejected", registry: "harbor", org: "proj", regURL: "https://harbor", wantErr: `--registry-url "https://harbor" has no dot or port, so image names built from it would point to Docker Hub; add the port, for example harbor:443`},
		{name: "bare single label rejected", registry: "harbor", org: "proj", regURL: "harbor", wantErr: "add the port, for example harbor:443"},
		{name: "single label with port", registry: "harbor", org: "proj", regURL: "harbor:443"},
		{name: "https single label with port", registry: "harbor", org: "proj", regURL: "https://harbor:443"},
		{name: "https private network rejected", registry: "harbor", org: "proj", regURL: "https://10.0.0.5:443", wantErr: "--registry-url 10.0.0.5:443 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "bare private network rejected", registry: "harbor", org: "proj", regURL: "10.0.0.5:443", wantErr: "--registry-url 10.0.0.5:443 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "http private network rejected", registry: "harbor", org: "proj", regURL: "http://10.0.0.5:8080", wantErr: "--registry-url 10.0.0.5:8080 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "https private 172.16 rejected", registry: "harbor", org: "proj", regURL: "https://172.16.1.1", wantErr: "--registry-url 172.16.1.1 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "private 192.168 rejected", registry: "harbor", org: "proj", regURL: "192.168.1.1:443", wantErr: "--registry-url 192.168.1.1:443 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "https loopback rejected", registry: "harbor", org: "proj", regURL: "https://127.0.0.1:8443", wantErr: "--registry-url 127.0.0.1:8443 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "http localhost rejected", registry: "harbor", org: "proj", regURL: "http://localhost:8080", wantErr: "--registry-url localhost:8080 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "localhost with port rejected", registry: "harbor", org: "proj", regURL: "localhost:8443", wantErr: "--registry-url localhost:8443 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "https localhost subdomain rejected", registry: "harbor", org: "proj", regURL: "https://foo.localhost:443", wantErr: "--registry-url foo.localhost:443 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "ipv6 loopback rejected", registry: "harbor", org: "proj", regURL: "[::1]:8443", wantErr: "--registry-url [::1]:8443 is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor"},
		{name: "loopback other than 127.0.0.1 rejected", registry: "harbor", org: "proj", regURL: "127.0.0.2:5000", wantErr: "--registry-url 127.0.0.2:5000 is a localhost, loopback, private or numeric IP address"},
		{name: "uppercase localhost rejected", registry: "harbor", org: "proj", regURL: "LOCALHOST:5000", wantErr: "--registry-url localhost:5000 is a localhost, loopback, private or numeric IP address"},
		{name: "https mixed case localhost rejected", registry: "harbor", org: "proj", regURL: "https://Localhost:443", wantErr: "--registry-url localhost:443 is a localhost, loopback, private or numeric IP address"},
		{name: "http uppercase localhost rejected", registry: "harbor", org: "proj", regURL: "http://LOCALHOST:5000", wantErr: "--registry-url localhost:5000 is a localhost, loopback, private or numeric IP address"},
		{name: "http mixed case localhost subdomain rejected", registry: "harbor", org: "proj", regURL: "HTTP://Foo.LocalHost:443", wantErr: "--registry-url foo.localhost:443 is a localhost, loopback, private or numeric IP address"},
		{name: "bare localhost rejected", registry: "harbor", org: "proj", regURL: "localhost", wantErr: "--registry-url localhost is a localhost, loopback, private or numeric IP address"},
		{name: "localhost trailing dot rejected", registry: "harbor", org: "proj", regURL: "localhost.:443", wantErr: "--registry-url localhost:443 is a localhost, loopback, private or numeric IP address"},
		{name: "hostname trailing dot", registry: "harbor", org: "proj", regURL: "harbor.example.com."},
		{name: "hostname trailing dot with port", registry: "harbor", org: "proj", regURL: "https://harbor.example.com.:8443"},
		{name: "hostname with invalid characters rejected", registry: "harbor", org: "proj", regURL: "harbor_1.example.com", wantErr: `invalid --registry-url "harbor_1.example.com": not a valid registry host`},
		{name: "ipv6 loopback long form rejected", registry: "harbor", org: "proj", regURL: "[0:0:0:0:0:0:0:1]:5000", wantErr: "--registry-url [0:0:0:0:0:0:0:1]:5000 is a localhost, loopback, private or numeric IP address"},
		{name: "ipv4 mapped loopback rejected", registry: "harbor", org: "proj", regURL: "[::ffff:127.0.0.1]:443", wantErr: "--registry-url [::ffff:127.0.0.1]:443 is a localhost, loopback, private or numeric IP address"},
		{name: "ipv4 mapped private rejected", registry: "harbor", org: "proj", regURL: "[::ffff:10.0.0.5]:443", wantErr: "--registry-url [::ffff:10.0.0.5]:443 is a localhost, loopback, private or numeric IP address"},
		{name: "ipv6 unique local rejected", registry: "harbor", org: "proj", regURL: "[fd00::1]:443", wantErr: "--registry-url [fd00::1]:443 is a localhost, loopback, private or numeric IP address"},
		{name: "ipv6 link local rejected", registry: "harbor", org: "proj", regURL: "[fe80::1]:443", wantErr: "--registry-url [fe80::1]:443 is a localhost, loopback, private or numeric IP address"},
		{name: "ipv4 link local rejected", registry: "harbor", org: "proj", regURL: "169.254.1.1:443", wantErr: "--registry-url 169.254.1.1:443 is a localhost, loopback, private or numeric IP address"},
		{name: "unspecified rejected", registry: "harbor", org: "proj", regURL: "0.0.0.0:443", wantErr: "--registry-url 0.0.0.0:443 is a localhost, loopback, private or numeric IP address"},
		{name: "short numeric loopback rejected", registry: "harbor", org: "proj", regURL: "127.1:443", wantErr: "--registry-url 127.1:443 is a localhost, loopback, private or numeric IP address"},
		{name: "decimal loopback rejected", registry: "harbor", org: "proj", regURL: "2130706433:443", wantErr: "--registry-url 2130706433:443 is a localhost, loopback, private or numeric IP address"},
		{name: "hex loopback rejected", registry: "harbor", org: "proj", regURL: "0x7f000001:443", wantErr: "--registry-url 0x7f000001:443 is a localhost, loopback, private or numeric IP address"},
		{name: "octal private rejected", registry: "harbor", org: "proj", regURL: "010.0.0.5:443", wantErr: "--registry-url 010.0.0.5:443 is a localhost, loopback, private or numeric IP address"},
		{name: "uppercase localhost subdomain rejected", registry: "harbor", org: "proj", regURL: "FOO.LOCALHOST:443", wantErr: "--registry-url foo.localhost:443 is a localhost, loopback, private or numeric IP address"},
		{name: "local suffix with port", registry: "harbor", org: "proj", regURL: "harbor.local:443"},
		{name: "registry local suffix with port", registry: "harbor", org: "proj", regURL: "registry.local:443"},
		{name: "shared address space", registry: "harbor", org: "proj", regURL: "100.64.0.1:443"},
		{name: "https hostname with port", registry: "harbor", org: "proj", regURL: "https://harbor.example.com:8443"},
		{name: "public ip", registry: "harbor", org: "proj", regURL: "https://8.8.8.8:443"},
		{name: "path rejected", registry: "harbor", org: "proj", regURL: "https://harbor.example.com/sub", wantErr: `--registry-url "https://harbor.example.com/sub" must be only a host and optional port, without a path, query or user`},
		{name: "userinfo rejected", registry: "harbor", org: "proj", regURL: "https://alice@harbor.example.com", wantErr: "must be only a host and optional port"},
		{name: "port zero rejected", registry: "harbor", org: "proj", regURL: "harbor.example.com:0", wantErr: `port "0" must be a number from 1 to 65535`},
		{name: "port too large rejected", registry: "harbor", org: "proj", regURL: "harbor.example.com:99999", wantErr: `port "99999" must be a number from 1 to 65535`},
		{name: "public numeric form rejected", registry: "harbor", org: "proj", regURL: "1.2.3:443", wantErr: "--registry-url 1.2.3:443 is a localhost, loopback, private or numeric IP address"},
		{name: "unspecified ipv6 rejected", registry: "harbor", org: "proj", regURL: "[::]:443", wantErr: "is a localhost, loopback, private or numeric IP address"},
		{name: "allow http localhost", registry: "harbor", org: "proj", regURL: "localhost:8080", allowHTTP: true},
		{name: "allow http http localhost", registry: "harbor", org: "proj", regURL: "http://localhost:8080", allowHTTP: true},
		{name: "allow http http loopback", registry: "harbor", org: "proj", regURL: "http://127.0.0.1:8080", allowHTTP: true},
		{name: "allow http https private", registry: "harbor", org: "proj", regURL: "https://10.0.0.5:443", allowHTTP: true},
		{name: "allow http http private", registry: "harbor", org: "proj", regURL: "http://10.0.0.5:8080", allowHTTP: true},
		{name: "allow http ipv6 loopback", registry: "harbor", org: "proj", regURL: "[::1]:8443", allowHTTP: true},
		{name: "allow http http uppercase localhost", registry: "harbor", org: "proj", regURL: "http://LOCALHOST:5000", allowHTTP: true},
		{name: "allow http http mixed case localhost subdomain", registry: "harbor", org: "proj", regURL: "HTTP://Foo.LocalHost:443", allowHTTP: true},
		{name: "allow http http loopback the registry client reaches over https", registry: "harbor", org: "proj", regURL: "http://127.0.0.2:5000", allowHTTP: true, wantErr: "image scans of 127.0.0.2:5000 use HTTPS, so use https:// in --registry-url"},
		{name: "allow http http public hostname still rejected", registry: "harbor", org: "proj", regURL: "http://harbor.example.com", allowHTTP: true, wantErr: "image scans of harbor.example.com use HTTPS, so use https:// in --registry-url"},
		{name: "allow http single label still rejected", registry: "harbor", org: "proj", regURL: "https://harbor", allowHTTP: true, wantErr: `--registry-url "https://harbor" has no dot or port, so image names built from it would point to Docker Hub; add the port, for example harbor:443`},
		{name: "allow http with ghcr", registry: "ghcr", org: "acme", allowHTTP: true, wantErr: "--allow-http-registry is only supported for --registry harbor"},
		{name: "allow http with quay", registry: "quay", org: "acme", allowHTTP: true, wantErr: "--allow-http-registry is only supported for --registry harbor"},
		{name: "allow http without registry", allowHTTP: true, wantErr: "--allow-http-registry is only supported for --registry harbor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateImageCmdInputs([]string{"nginx:latest"}, tt.registry, tt.org, tt.user, tt.regURL, tt.allowHTTP)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			if strings.Contains(tt.wantErr, "is a localhost, loopback, private or numeric IP address") {
				assert.ErrorContains(t, err, "add --allow-http-registry")
			}
		})
	}
}

func TestEnumerateRegistryImages_UnsupportedProvider(t *testing.T) {
	_, err := enumerateRegistryImages(context.Background(), "unknown", "my-org", "", "", false, shared.ImageCredentials{}, imagescan.RegistryFilters{})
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
	srv := httptest.NewTLSServer(fakeHarborHandler(artifactsStatus))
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

// routeHarborTo sends the Harbor adaptor's requests for any host to the local TLS server srv, and counts adaptor creations.
func routeHarborTo(t *testing.T, srv *httptest.Server) *int {
	t.Helper()
	calls := 0
	origFactory := harborAdaptorFactory
	harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
		calls++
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
	t.Cleanup(func() { harborAdaptorFactory = origFactory })
	return &calls
}

func TestScanImageCmd_HarborEnumeration(t *testing.T) {
	routeHarborTo(t, newFakeHarborServer(t, http.StatusOK))

	scanInfo := &cautils.ScanInfo{}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", "https://harbor.example.com", "--org", "hxia"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	want := []string{
		"registry:harbor.example.com/hxia/test-image:latest",
		"registry:harbor.example.com/hxia/test-image:v1.0.0",
	}
	assert.Equal(t, want, mockKS.gotInfo.Images)
	assert.Equal(t, want, scanInfo.InputPatterns)
}

func TestScanImageCmd_HarborRegistryFilters(t *testing.T) {
	tests := []struct {
		name, packageFilter, tagFilter string
		want                           []string
		wantErr                        string
	}{
		{name: "tag filter", tagFilter: "v1.*", want: []string{"registry:harbor.example.com/hxia/test-image:v1.0.0"}},
		{name: "package filter", packageFilter: "test-*", want: []string{"registry:harbor.example.com/hxia/test-image:latest", "registry:harbor.example.com/hxia/test-image:v1.0.0"}},
		{name: "no match", packageFilter: "other-*", wantErr: `no images match the supplied filters in harbor for "hxia" (package-filter="other-*", tag-filter="")`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routeHarborTo(t, newFakeHarborServer(t, http.StatusOK))

			scanInfo := &cautils.ScanInfo{}
			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, scanInfo)
			cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", "https://harbor.example.com", "--org", "hxia",
				"--package-filter", tt.packageFilter, "--tag-filter", tt.tagFilter})

			err := cmd.Execute()
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				assert.Nil(t, mockKS.gotInfo)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, mockKS.gotInfo)
			assert.Equal(t, tt.want, mockKS.gotInfo.Images)
		})
	}
}

func TestScanImageCmd_HarborImagesUseRegistryProvider(t *testing.T) {
	routeHarborTo(t, newFakeHarborServer(t, http.StatusOK))

	scanInfo := &cautils.ScanInfo{}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"nginx:1.27", "--registry", "harbor", "--registry-url", "https://harbor.example.com", "--org", "hxia"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	require.Len(t, mockKS.gotInfo.Images, 3)
	assert.Equal(t, "nginx:1.27", mockKS.gotInfo.Images[0])
	for _, img := range mockKS.gotInfo.Images[1:] {
		assert.True(t, strings.HasPrefix(img, "registry:harbor.example.com/"), img)
	}
	assert.Equal(t, mockKS.gotInfo.Images, scanInfo.InputPatterns)
}

func TestScanImageCmd_HarborTokenIsNotRewritten(t *testing.T) {
	routeHarborTo(t, newFakeHarborServer(t, http.StatusOK))

	scanInfo := &cautils.ScanInfo{RegistryToken: "harbor-token"}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"--registry", "harbor", "--registry-url", "https://harbor.example.com", "--org", "hxia"})

	require.NoError(t, cmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	assert.Equal(t, []string{"registry:harbor.example.com/hxia/test-image:latest", "registry:harbor.example.com/hxia/test-image:v1.0.0"}, mockKS.gotInfo.Images)
	assert.Equal(t, "harbor-token", mockKS.gotInfo.Token)
	assert.Empty(t, mockKS.gotInfo.Username)
	assert.Empty(t, mockKS.gotInfo.Password)
}

// The scanner matches --registry-authority exactly, so the Harbor host and the authority are both lowercased.
func TestScanImageCmd_HarborLowercasesHostAndAuthority(t *testing.T) {
	routeHarborTo(t, newFakeHarborServer(t, http.StatusOK))

	scanInfo := &cautils.ScanInfo{}
	mockKS := &mockScanImageKubescape{}
	parentCmd := &cobra.Command{Use: "scan"}
	parentCmd.PersistentFlags().StringVar(&scanInfo.RegistryAuthority, "registry-authority", "", "")
	cmd := getImageCmd(mockKS, scanInfo)
	parentCmd.AddCommand(cmd)
	parentCmd.SetArgs([]string{"image", "--registry", "harbor", "--registry-url", "https://Harbor.Example.com", "--org", "hxia",
		"--registry-authority", "HARBOR.example.com", "-u", "alice", "-p", "secret"})

	require.NoError(t, parentCmd.Execute())
	require.NotNil(t, mockKS.gotInfo)
	assert.Equal(t, []string{"registry:harbor.example.com/hxia/test-image:latest", "registry:harbor.example.com/hxia/test-image:v1.0.0"}, mockKS.gotInfo.Images)
	assert.Equal(t, "harbor.example.com", mockKS.gotInfo.Authority)
}

// Credentials without --registry-authority are scoped to the Harbor host, so the scanner does not send them to positional images.
func TestScanImageCmd_HarborScopesCredentialsToHarborHost(t *testing.T) {
	tests := []struct {
		name, regURL, token, wantAuthority, wantErr string
		args                                        []string
	}{
		{name: "username and password", regURL: "https://harbor.example.com", args: []string{"-u", "alice", "-p", "secret"}, wantAuthority: "harbor.example.com"},
		{name: "token", regURL: "https://harbor.example.com", token: "harbor-token", wantAuthority: "harbor.example.com"},
		{name: "mixed case url", regURL: "https://Harbor.Example.com:8443", args: []string{"-u", "alice", "-p", "secret"}, wantAuthority: "harbor.example.com:8443"},
		{name: "anonymous", regURL: "https://harbor.example.com"},
		{name: "authority for another host", regURL: "https://harbor.example.com", args: []string{"-u", "alice", "-p", "secret", "--registry-authority", "other.example.com"},
			wantErr: `credentials authority does not match registry host "harbor.example.com"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routeHarborTo(t, newFakeHarborServer(t, http.StatusOK))

			scanInfo := &cautils.ScanInfo{RegistryToken: tt.token}
			mockKS := &mockScanImageKubescape{}
			parentCmd := &cobra.Command{Use: "scan"}
			parentCmd.PersistentFlags().StringVar(&scanInfo.RegistryAuthority, "registry-authority", "", "")
			cmd := getImageCmd(mockKS, scanInfo)
			parentCmd.AddCommand(cmd)
			parentCmd.SetArgs(append([]string{"image", "nginx:1.27", "--registry", "harbor", "--registry-url", tt.regURL, "--org", "hxia"}, tt.args...))

			err := parentCmd.Execute()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, mockKS.gotInfo)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, mockKS.gotInfo)
			assert.Equal(t, tt.wantAuthority, mockKS.gotInfo.Authority)
			assert.Equal(t, "nginx:1.27", mockKS.gotInfo.Images[0])
		})
	}
}

// Only --allow-http-registry turns off the Harbor adaptor's refusal to send credentials over plain http.
func TestEnumerateRegistryImages_HarborHTTPCredentialsNeedAllowHTTP(t *testing.T) {
	for _, allowHTTP := range []bool{false, true} {
		t.Run(strconv.FormatBool(allowHTTP), func(t *testing.T) {
			var authRequests atomic.Int32
			handler := fakeHarborHandler(http.StatusOK)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					authRequests.Add(1)
				}
				handler(w, r)
			}))
			defer srv.Close()

			creds := shared.ImageCredentials{Username: "alice", Password: "secret"}
			images, err := enumerateRegistryImages(context.Background(), "harbor", "hxia", "", srv.URL, allowHTTP, creds, imagescan.RegistryFilters{})
			if !allowHTTP {
				require.ErrorContains(t, err, "refusing to send credentials over plain http")
				assert.Nil(t, images)
				assert.Equal(t, int32(0), authRequests.Load())
				return
			}
			require.NoError(t, err)
			assert.Len(t, images, 2)
			assert.NotZero(t, authRequests.Load())
		})
	}
}

func TestMergeEnumeratedImages_RegistrySelectorReplacesPositionalDuplicate(t *testing.T) {
	tests := []struct {
		name                       string
		existing, enumerated, want []string
	}{
		{
			name:       "harbor ref also passed without selector",
			existing:   []string{"nginx:1.27", "harbor.example.com/p/a:v1", "alpine:3.20"},
			enumerated: []string{"registry:harbor.example.com/p/a:v1", "registry:harbor.example.com/p/b:v1"},
			want:       []string{"nginx:1.27", "registry:harbor.example.com/p/a:v1", "alpine:3.20", "registry:harbor.example.com/p/b:v1"},
		},
		{
			name:       "harbor ref listed twice and passed without selector",
			existing:   []string{"harbor.example.com/p/a:v1"},
			enumerated: []string{"registry:harbor.example.com/p/a:v1", "registry:harbor.example.com/p/a:v1"},
			want:       []string{"registry:harbor.example.com/p/a:v1"},
		},
		{
			name:       "harbor ref also passed with selector",
			existing:   []string{"registry:harbor.example.com/p/a:v1"},
			enumerated: []string{"registry:harbor.example.com/p/a:v1"},
			want:       []string{"registry:harbor.example.com/p/a:v1"},
		},
		{
			name:       "ghcr ref without selector is unchanged",
			existing:   []string{"registry:ghcr.io/acme/app:v1"},
			enumerated: []string{"ghcr.io/acme/app:v1", "ghcr.io/acme/app:v1"},
			want:       []string{"registry:ghcr.io/acme/app:v1", "ghcr.io/acme/app:v1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, mergeEnumeratedImages(tt.existing, tt.enumerated))
		})
	}
}

func TestScanImageCmd_HarborEnumerationErrorSkipsScanner(t *testing.T) {
	routeHarborTo(t, newFakeHarborServer(t, http.StatusInternalServerError))

	scanInfo := &cautils.ScanInfo{}
	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, scanInfo)
	cmd.SetArgs([]string{"nginx:1.27", "--registry", "harbor", "--registry-url", "https://harbor.example.com", "--org", "hxia"})

	err := cmd.Execute()
	require.ErrorContains(t, err, "harbor api returned status 500")
	assert.Nil(t, mockKS.gotInfo)
	assert.Empty(t, scanInfo.InputPatterns)
}

func TestScanImageCmd_HarborRejectsUnscannableRegistryURL(t *testing.T) {
	tests := []struct {
		name, regURL, wantErr string
	}{
		{name: "http public hostname", regURL: "http://harbor.example.com:8080", wantErr: "image scans of harbor.example.com:8080 use HTTPS, so use https:// in --registry-url"},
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

func writeDockerConfig(t *testing.T, key string) {
	t.Helper()
	dir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	cfg := `{"auths":{"` + key + `":{"auth":"` + auth + `"}}}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600))
	t.Setenv("DOCKER_CONFIG", dir)
}

func TestScanImageCmd_HarborRejectsFallbackHostWithRepositoryScopedCredentials(t *testing.T) {
	tests := []struct {
		name             string
		args             []string
		repoScopedConfig bool
	}{
		{name: "repository scoped docker credentials", repoScopedConfig: true},
		{name: "username and password", args: []string{"-u", "alice", "-p", "secret"}},
		{name: "anonymous"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.EscapedPath() {
				case "/api/v2.0/projects/proj/repositories":
					_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "proj/app"}})
				case "/api/v2.0/projects/proj/repositories/app/artifacts":
					_ = json.NewEncoder(w).Encode([]map[string]any{{"type": "IMAGE", "tags": []map[string]string{{"name": "v1"}}}})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{})
				}
			}))
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "https://")
			if tt.repoScopedConfig {
				writeDockerConfig(t, host+"/proj/app")
			} else {
				t.Setenv("DOCKER_CONFIG", t.TempDir())
			}

			factoryCalls := 0
			origFactory := harborAdaptorFactory
			harborAdaptorFactory = func(opts ...imagescan.HarborAdaptorOption) *imagescan.HarborAdaptor {
				factoryCalls++
				return origFactory(append([]imagescan.HarborAdaptorOption{imagescan.WithHarborHTTPClient(srv.Client())}, opts...)...)
			}
			defer func() { harborAdaptorFactory = origFactory }()

			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, &cautils.ScanInfo{})
			cmd.SetArgs(append([]string{"--registry", "harbor", "--registry-url", srv.URL, "--org", "proj"}, tt.args...))

			err := cmd.Execute()
			require.EqualError(t, err, "--registry-url "+host+" is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor")
			assert.Equal(t, 0, factoryCalls)
			assert.Equal(t, int32(0), requests.Load())
			assert.Nil(t, mockKS.gotInfo)
		})
	}
}

func TestScanImageCmd_HarborRejectsRegistryMappingToFallbackHost(t *testing.T) {
	tests := []struct {
		name, mapping, wantErr string
		allowHTTP              bool
	}{
		{name: "private ip", mapping: "harbor.example.com=10.0.0.5:443", wantErr: "--registry-mapping harbor.example.com=10.0.0.5:443 maps the Harbor registry to a localhost, loopback, private or numeric IP address, where image pulls may use plain http; map it to a DNS name, or add --allow-http-registry for a local or test Harbor"},
		{name: "case insensitive host", mapping: "HARBOR.example.com=localhost:5000", wantErr: "--registry-mapping HARBOR.example.com=localhost:5000 maps the Harbor registry"},
		{name: "bare localhost", mapping: "harbor.example.com=localhost", wantErr: "--registry-mapping harbor.example.com=localhost maps the Harbor registry"},
		{name: "uppercase localhost subdomain", mapping: "harbor.example.com=FOO.LOCALHOST:443", wantErr: "--registry-mapping harbor.example.com=FOO.LOCALHOST:443 maps the Harbor registry"},
		{name: "hex loopback", mapping: "harbor.example.com=0x7f000001:443", wantErr: "--registry-mapping harbor.example.com=0x7f000001:443 maps the Harbor registry"},
		{name: "ipv6 loopback", mapping: "harbor.example.com=[::1]:5000", wantErr: "--registry-mapping harbor.example.com=[::1]:5000 maps the Harbor registry"},
		{name: "dns name", mapping: "harbor.example.com=mirror.example.com"},
		{name: "other registry", mapping: "docker.io=10.0.0.5:443"},
		{name: "private ip with allow http", mapping: "harbor.example.com=10.0.0.5:443", allowHTTP: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factoryCalls := routeHarborTo(t, newFakeHarborServer(t, http.StatusOK))

			scanInfo := cautils.ScanInfo{}
			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, &scanInfo)
			parentCmd := &cobra.Command{Use: "scan"}
			parentCmd.PersistentFlags().StringToStringVar(&scanInfo.RegistryMapping, "registry-mapping", nil, "")
			parentCmd.AddCommand(cmd)
			args := []string{"image", "--registry", "harbor", "--registry-url", "https://harbor.example.com", "--org", "hxia", "--registry-mapping", tt.mapping}
			if tt.allowHTTP {
				args = append(args, "--allow-http-registry")
			}
			parentCmd.SetArgs(args)

			err := parentCmd.Execute()
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, 1, *factoryCalls)
				require.NotNil(t, mockKS.gotInfo)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.Equal(t, 0, *factoryCalls)
			assert.Nil(t, mockKS.gotInfo)
		})
	}
}

func TestScanImageCmd_HarborAliasRegistryMappingToPrivateMirror(t *testing.T) {
	tests := []struct {
		name        string
		registryURL string
		mappings    []string
		allowHTTP   bool
		wantErr     string
	}{
		{
			name:        "index.docker.io alias mapping to loopback IP rejected for docker.io Harbor without --allow-http-registry",
			registryURL: "https://docker.io",
			mappings:    []string{"index.docker.io=127.0.0.1:5000"},
			wantErr:     "--registry-mapping index.docker.io=127.0.0.1:5000 maps the Harbor registry",
		},
		{
			name:        "registry-1.docker.io alias mapping to private IP rejected for docker.io Harbor without --allow-http-registry",
			registryURL: "https://docker.io",
			mappings:    []string{"registry-1.docker.io=10.0.0.5:443"},
			wantErr:     "--registry-mapping registry-1.docker.io=10.0.0.5:443 maps the Harbor registry",
		},
		{
			name:        "index.docker.io alias mapping to loopback IP rejected for registry-1.docker.io Harbor without --allow-http-registry",
			registryURL: "https://registry-1.docker.io",
			mappings:    []string{"index.docker.io=127.0.0.1:5000"},
			wantErr:     "--registry-mapping index.docker.io=127.0.0.1:5000 maps the Harbor registry",
		},
		{
			name:        "canonical docker.io mapping to DNS mirror takes precedence over private alias",
			registryURL: "https://docker.io",
			mappings:    []string{"docker.io=mirror.example.com", "index.docker.io=127.0.0.1:5000"},
		},
		{
			name:        "index.docker.io alias mapping to loopback IP allowed when --allow-http-registry is set",
			registryURL: "https://docker.io",
			mappings:    []string{"index.docker.io=127.0.0.1:5000"},
			allowHTTP:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factoryCalls := routeHarborTo(t, newFakeHarborServer(t, http.StatusOK))

			scanInfo := cautils.ScanInfo{}
			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, &scanInfo)
			parentCmd := &cobra.Command{Use: "scan"}
			parentCmd.PersistentFlags().StringToStringVar(&scanInfo.RegistryMapping, "registry-mapping", nil, "")
			parentCmd.AddCommand(cmd)

			args := []string{"image", "--registry", "harbor", "--registry-url", tt.registryURL, "--org", "hxia"}
			for _, m := range tt.mappings {
				args = append(args, "--registry-mapping", m)
			}
			if tt.allowHTTP {
				args = append(args, "--allow-http-registry")
			}
			parentCmd.SetArgs(args)

			err := parentCmd.Execute()
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, 1, *factoryCalls)
				require.NotNil(t, mockKS.gotInfo)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.Equal(t, 0, *factoryCalls)
			assert.Nil(t, mockKS.gotInfo)
		})
	}
}

func TestScanImageCmd_HarborAllowHTTPRegistry(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		allowHTTP bool
		wantAuth  string
		wantErr   string
	}{
		{name: "anonymous", allowHTTP: true},
		{name: "username and password", args: []string{"-u", "alice", "-p", "secret"}, allowHTTP: true, wantAuth: "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))},
		{name: "without the flag", wantErr: "add --allow-http-registry"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			var mu sync.Mutex
			var gotAuth []string
			handler := fakeHarborHandler(http.StatusOK)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				mu.Lock()
				gotAuth = append(gotAuth, r.Header.Get("Authorization"))
				mu.Unlock()
				handler(w, r)
			}))
			defer srv.Close()
			t.Setenv("DOCKER_CONFIG", t.TempDir())

			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, &cautils.ScanInfo{})
			args := append([]string{"--registry", "harbor", "--registry-url", srv.URL, "--org", "hxia"}, tt.args...)
			if tt.allowHTTP {
				args = append(args, "--allow-http-registry")
			}
			cmd.SetArgs(args)

			err := cmd.Execute()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Equal(t, int32(0), requests.Load())
				assert.Nil(t, mockKS.gotInfo)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, mockKS.gotInfo)
			host := strings.TrimPrefix(srv.URL, "http://")
			assert.Equal(t, []string{"registry:" + host + "/hxia/test-image:latest", "registry:" + host + "/hxia/test-image:v1.0.0"}, mockKS.gotInfo.Images)
			mu.Lock()
			defer mu.Unlock()
			require.NotEmpty(t, gotAuth)
			for _, auth := range gotAuth {
				assert.Equal(t, tt.wantAuth, auth)
			}
		})
	}
}

func fakeBasicAuthRegistry(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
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
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), gotAuth...)
	}
}

// Pins the go-containerregistry behaviour behind rejecting fallback hosts: loopback hosts fall back to http and still send credentials.
func TestRegistryClientFallsBackToHTTPWithCredentialsForLoopback(t *testing.T) {
	srv, gotAuth := fakeBasicAuthRegistry(t)

	ref, err := name.ParseReference(strings.TrimPrefix(srv.URL, "http://") + "/proj/app:v1")
	require.NoError(t, err)
	_, err = remote.Head(ref, remote.WithAuth(&authn.Basic{Username: "u", Password: "p"}))
	require.NoError(t, err)

	require.NotEmpty(t, gotAuth())
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("u:p")), gotAuth()[0])
}

// Repository-scoped docker credentials, invisible to a host lookup, are also sent over the http fallback; this is why the CLI rejects fallback hosts.
func TestRegistryClientUsesRepositoryScopedDockerCredentialsOverHTTPFallback(t *testing.T) {
	srv, gotAuth := fakeBasicAuthRegistry(t)
	host := strings.TrimPrefix(srv.URL, "http://")
	writeDockerConfig(t, host+"/proj/app")

	ref, err := name.ParseReference(host + "/proj/app:v1")
	require.NoError(t, err)
	_, err = remote.Head(ref, remote.WithAuthFromKeychain(authn.DefaultKeychain))
	require.NoError(t, err)

	require.NotEmpty(t, gotAuth())
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")), gotAuth()[0])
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

func TestScanImageCmd_GHCRRegistryFilters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/orgs/acme/packages":
				_, _ = w.Write([]byte(`[
					{"id":1,"name":"backend-api","visibility":"public"},
					{"id":2,"name":"frontend-web","visibility":"public"}
				]`))

			case "/orgs/acme/packages/container/backend-api/versions":
				_, _ = w.Write([]byte(`[
					{
						"id":10,
						"name":"sha256:aaa",
						"metadata":{
							"package_type":"container",
							"container":{"tags":["v1.0","v2.0","latest"]}
						}
					}
				]`))

			case "/orgs/acme/packages/container/frontend-web/versions":
				_, _ = w.Write([]byte(`[
					{
						"id":20,
						"name":"sha256:bbb",
						"metadata":{
							"package_type":"container",
							"container":{"tags":["v2.1","latest"]}
						}
					}
				]`))

			default:
				http.NotFound(w, r)
			}
		},
	))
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

	tests := []struct {
		name       string
		args       []string
		wantImages []string
		wantErr    string
	}{
		{
			name: "combined filters",
			args: []string{
				"--package-filter", "backend-*",
				"--tag-filter", "v2.*",
			},
			wantImages: []string{
				"ghcr.io/acme/backend-api:v2.0",
			},
		},
		{
			name: "package filter only",
			args: []string{
				"--package-filter", "backend-*",
			},
			wantImages: []string{
				"ghcr.io/acme/backend-api:latest",
				"ghcr.io/acme/backend-api:v1.0",
				"ghcr.io/acme/backend-api:v2.0",
			},
		},
		{
			name: "tag filter only",
			args: []string{
				"--tag-filter", "v2.*",
			},
			wantImages: []string{
				"ghcr.io/acme/backend-api:v2.0",
				"ghcr.io/acme/frontend-web:v2.1",
			},
		},
		{
			name: "positional image remains unaffected",
			args: []string{
				"nginx:1.27",
				"--package-filter", "backend-*",
				"--tag-filter", "v2.*",
			},
			wantImages: []string{
				"nginx:1.27",
				"ghcr.io/acme/backend-api:v2.0",
			},
		},
		{
			name: "no matching packages",
			args: []string{
				"--package-filter", "missing-*",
			},
			wantErr: "no images match the supplied filters",
		},
		{
			name: "no matching tags",
			args: []string{
				"--tag-filter", "v9.*",
			},
			wantErr: "no images match the supplied filters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{
				RegistryAuthority: "ghcr.io",
				RegistryToken:     "test-token",
			}
			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, scanInfo)

			args := append([]string{
				"--registry", "ghcr",
				"--org", "acme",
			}, tt.args...)

			cmd.SetArgs(args)
			err := cmd.Execute()

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, mockKS.gotInfo)
				assert.Empty(t, scanInfo.InputPatterns)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, mockKS.gotInfo)
			assert.Equal(t, tt.wantImages, mockKS.gotInfo.Images)
			assert.Equal(t, tt.wantImages, scanInfo.InputPatterns)
		})
	}
}

func TestScanImageCmd_QuayRegistryFilters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/api/v1/discovery":
				_, _ = w.Write([]byte(`{"routes":[]}`))

			case "/api/v1/repository":
				_, _ = w.Write([]byte(`{
					"repositories":[
						{"name":"backend-api"},
						{"name":"frontend-web"}
					]
				}`))

			case "/api/v1/repository/acme/backend-api/tag/":
				_, _ = w.Write([]byte(`{
					"tags":[
						{"name":"v1.0"},
						{"name":"v2.0"},
						{"name":"latest"}
					],
					"has_additional":false
				}`))

			case "/api/v1/repository/acme/frontend-web/tag/":
				_, _ = w.Write([]byte(`{
					"tags":[
						{"name":"v2.1"},
						{"name":"latest"}
					],
					"has_additional":false
				}`))

			default:
				http.NotFound(w, r)
			}
		},
	))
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

		allOpts := append([]imagescan.QuayAdaptorOption{
			imagescan.WithHTTPClient(routingClient),
			imagescan.WithMaxRetries(0),
		}, opts...)

		return origFactory(allOpts...)
	}
	defer func() { quayAdaptorFactory = origFactory }()

	tests := []struct {
		name       string
		args       []string
		wantImages []string
		wantErr    string
	}{
		{
			name: "combined filters",
			args: []string{
				"--package-filter", "backend-*",
				"--tag-filter", "v2.*",
			},
			wantImages: []string{
				"quay.io/acme/backend-api:v2.0",
			},
		},
		{
			name: "package filter only",
			args: []string{
				"--package-filter", "backend-*",
			},
			wantImages: []string{
				"quay.io/acme/backend-api:latest",
				"quay.io/acme/backend-api:v1.0",
				"quay.io/acme/backend-api:v2.0",
			},
		},
		{
			name: "tag filter only",
			args: []string{
				"--tag-filter", "v2.*",
			},
			wantImages: []string{
				"quay.io/acme/backend-api:v2.0",
				"quay.io/acme/frontend-web:v2.1",
			},
		},
		{
			name: "positional image remains unaffected",
			args: []string{
				"nginx:1.27",
				"--package-filter", "backend-*",
				"--tag-filter", "v2.*",
			},
			wantImages: []string{
				"nginx:1.27",
				"quay.io/acme/backend-api:v2.0",
			},
		},
		{
			name: "no matching packages",
			args: []string{
				"--package-filter", "missing-*",
			},
			wantErr: "no images match the supplied filters",
		},
		{
			name: "no matching tags",
			args: []string{
				"--tag-filter", "v9.*",
			},
			wantErr: "no images match the supplied filters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{}
			mockKS := &mockScanImageKubescape{}
			cmd := getImageCmd(mockKS, scanInfo)

			args := append([]string{
				"--registry", "quay",
				"--org", "acme",
			}, tt.args...)

			cmd.SetArgs(args)
			err := cmd.Execute()

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, mockKS.gotInfo)
				assert.Empty(t, scanInfo.InputPatterns)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, mockKS.gotInfo)
			assert.Equal(t, tt.wantImages, mockKS.gotInfo.Images)
			assert.Equal(t, tt.wantImages, scanInfo.InputPatterns)
		})
	}
}
func TestScanImageCmd_InvalidRegistryFilters(t *testing.T) {
	origGHCRFactory := ghcrAdaptorFactory
	origQuayFactory := quayAdaptorFactory

	ghcrAdaptorFactory = func(opts ...imagescan.GHCRAdaptorOption) *imagescan.GHCRAdaptor {
		t.Fatal("GHCR adaptor must not initialize for invalid filters")
		return nil
	}

	quayAdaptorFactory = func(opts ...imagescan.QuayAdaptorOption) *imagescan.QuayAdaptor {
		t.Fatal("Quay adaptor must not initialize for invalid filters")
		return nil
	}

	defer func() {
		ghcrAdaptorFactory = origGHCRFactory
		quayAdaptorFactory = origQuayFactory
	}()

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name: "package filter without registry",
			args: []string{
				"nginx:1.27",
				"--package-filter", "backend-*",
			},
			wantErr: "require --registry",
		},
		{
			name: "tag filter without registry",
			args: []string{
				"nginx:1.27",
				"--tag-filter", "v2.*",
			},
			wantErr: "require --registry",
		},
		{
			name: "invalid GHCR package filter",
			args: []string{
				"--registry", "ghcr",
				"--org", "acme",
				"--package-filter", "[",
			},
			wantErr: "invalid package filter",
		},
		{
			name: "invalid GHCR tag filter",
			args: []string{
				"--registry", "ghcr",
				"--org", "acme",
				"--tag-filter", "v2.*[",
			},
			wantErr: "invalid tag filter",
		},
		{
			name: "invalid Quay package filter",
			args: []string{
				"--registry", "quay",
				"--org", "acme",
				"--package-filter", "[",
			},
			wantErr: "invalid package filter",
		},
		{
			name: "invalid Quay tag filter",
			args: []string{
				"--registry", "quay",
				"--org", "acme",
				"--tag-filter", "v2.*[",
			},
			wantErr: "invalid tag filter",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{}
			mockKS := &mockScanImageKubescape{}

			cmd := getImageCmd(mockKS, scanInfo)
			cmd.SetArgs(tt.args)

			require.ErrorContains(t, cmd.Execute(), tt.wantErr)
			assert.Nil(t, mockKS.gotInfo)
			assert.Empty(t, scanInfo.InputPatterns)
		})
	}
}

func TestValidateHarborRegistryPort(t *testing.T) {
	validHosts := []string{
		"harbor.example.com",
		"harbor.example.com:1",
		"harbor.example.com:443",
		"harbor.example.com:65535",
		"[2001:db8::1]",
		"[2001:db8::1]:8443",
	}
	for _, host := range validHosts {
		t.Run("valid_"+host, func(t *testing.T) {
			require.NoError(t, validateHarborRegistryPort(host))
		})
	}

	invalidHosts := []string{
		"harbor.example.com:",
		"harbor.example.com:0",
		"harbor.example.com:-1",
		"harbor.example.com:+443",
		"[2001:db8::1]:+443",
		"harbor.example.com:65536",
		"harbor.example.com:999999999999999999999",
		"harbor.example.com:abc",
	}
	for _, host := range invalidHosts {
		t.Run("invalid_"+host, func(t *testing.T) {
			err := validateHarborRegistryPort(host)
			require.ErrorContains(t, err, "must be a number from 1 to 65535")
		})
	}

	err := validateHarborRegistryURL("https://harbor.example.com:+443", false)
	require.ErrorContains(t, err, `port "+443" must be a number from 1 to 65535`)
}

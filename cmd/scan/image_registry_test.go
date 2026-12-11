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
	require.NoError(t, validateImageCmdInputs([]string{"nginx:latest"}, "", "", ""))
	require.Error(t, validateImageCmdInputs(nil, "", "", ""))
	require.ErrorContains(t, validateImageCmdInputs([]string{"nginx:latest"}, "", "my-org", ""), "--org and --user require --registry")
	require.ErrorContains(t, validateImageCmdInputs(nil, "ghcr", "", ""), "--registry requires --org or --user")
	require.ErrorContains(t, validateImageCmdInputs(nil, "ghcr", "my-org", "alice"), "--org and --user cannot be used together")
	require.NoError(t, validateImageCmdInputs(nil, "ghcr", "my-org", ""))
	require.NoError(t, validateImageCmdInputs(nil, "ghcr", "", "alice"))
}

func TestEnumerateRegistryImages_UnsupportedProvider(t *testing.T) {
	_, err := enumerateRegistryImages(context.Background(), "unknown", "my-org", "", shared.ImageCredentials{})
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

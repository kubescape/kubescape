package scan

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestRegistryListOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/orgs/acme/packages":
			_, _ = w.Write([]byte(`[{"id":1,"name":"backend","visibility":"public"}]`))

		case "/orgs/acme/packages/container/backend/versions":
			_, _ = w.Write([]byte(`[{"id":10,"name":"sha256:aaa","metadata":{"package_type":"container","container":{"tags":["v2.0","v1.0","v2.0","latest"]}}}]`))

		case "/orgs/empty/packages":
			_, _ = w.Write([]byte(`[]`))

		case "/orgs/broken/packages":
			http.Error(w, "registry failure", http.StatusInternalServerError)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	original := ghcrAdaptorFactory
	ghcrAdaptorFactory = func(opts ...imagescan.GHCRAdaptorOption) *imagescan.GHCRAdaptor {
		return original(append([]imagescan.GHCRAdaptorOption{
			imagescan.WithGHCRAPIBaseURL(srv.URL),
			imagescan.WithGHCRInsecureHTTPCredentials(),
			imagescan.WithGHCRMaxRetries(0),
		}, opts...)...)
	}
	defer func() { ghcrAdaptorFactory = original }()

	want := []string{
		"ghcr.io/acme/backend:latest",
		"ghcr.io/acme/backend:v1.0",
		"ghcr.io/acme/backend:v2.0",
	}

	tests := []struct {
		name       string
		args       []string
		wantOutput string
		wantErr    string
		scan       bool
	}{
		{
			name:       "sorted_unique_text",
			args:       []string{"--registry", "ghcr", "--org", "acme", "--list-only"},
			wantOutput: strings.Join(want, "\n") + "\n",
		},
		{
			name:       "json_output",
			args:       []string{"--registry", "ghcr", "--org", "acme", "--list-only", "--format", "json"},
			wantOutput: `["ghcr.io/acme/backend:latest","ghcr.io/acme/backend:v1.0","ghcr.io/acme/backend:v2.0"]`,
		},
		{
			name: "uppercase_json_format",
			args: []string{
				"--registry", "ghcr", "--org", "acme",
				"--list-only", "--format", "JSON",
			},
			wantOutput: `["ghcr.io/acme/backend:latest","ghcr.io/acme/backend:v1.0","ghcr.io/acme/backend:v2.0"]`,
		},
		{
			name: "spaced_json_format",
			args: []string{
				"--registry", "ghcr", "--org", "acme",
				"--list-only", "--format", " JSON ",
			},
			wantOutput: `["ghcr.io/acme/backend:latest","ghcr.io/acme/backend:v1.0","ghcr.io/acme/backend:v2.0"]`,
		},
		{
			name:       "tag_filter",
			args:       []string{"--registry", "ghcr", "--org", "acme", "--list-only", "--tag-filter", "v2.*"},
			wantOutput: "ghcr.io/acme/backend:v2.0\n",
		},
		{
			name:    "empty_registry",
			args:    []string{"--registry", "ghcr", "--org", "empty", "--list-only"},
			wantErr: "no tagged images found",
		},
		{
			name:    "enumeration_failure",
			args:    []string{"--registry", "ghcr", "--org", "broken", "--list-only"},
			wantErr: "500",
		},
		{
			name:    "requires_registry",
			args:    []string{"--list-only"},
			wantErr: "--list-only requires --registry",
		},
		{
			name:    "rejects_positional_images",
			args:    []string{"nginx:latest", "--registry", "ghcr", "--org", "acme", "--list-only"},
			wantErr: "--list-only",
		},
		{
			name:    "unsupported_format",
			args:    []string{"--registry", "ghcr", "--org", "acme", "--list-only", "--format", "pdf"},
			wantErr: "--list-only",
		},
		{
			name: "normal_scanning_unchanged",
			args: []string{"--registry", "ghcr", "--org", "acme"},
			scan: true,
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

			parent := &cobra.Command{
				Use:           "scan",
				SilenceErrors: true,
				SilenceUsage:  true,
			}

			parent.PersistentFlags().StringVar(&scanInfo.Format, "format", "pretty-printer", "")
			parent.AddCommand(cmd)

			var output, diagnostics bytes.Buffer
			parent.SetOut(&output)
			parent.SetErr(&diagnostics)
			parent.SetArgs(append([]string{"image"}, tt.args...))

			err := parent.Execute()

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.NotContains(t, err.Error(), "unknown flag")
				require.Nil(t, mockKS.gotInfo)
				require.Empty(t, output.String())
				return
			}

			require.NoError(t, err)

			if tt.scan {
				require.NotNil(t, mockKS.gotInfo)
				require.Equal(t, want, mockKS.gotInfo.Images)
				return
			}

			require.Nil(t, mockKS.gotInfo, "discovery must not invoke vulnerability scanning")

			if scanInfo.Format == "json" {
				require.JSONEq(t, tt.wantOutput, output.String())
			} else {
				require.Equal(t, tt.wantOutput, output.String())
			}
		})
	}
}

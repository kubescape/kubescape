package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestRegistryListOnlyRestoresStdout(t *testing.T) {
	tests := []struct {
		name            string
		registryError   bool
		extraArgs       []string
		wantError       bool
		wantEnumeration bool
	}{
		{
			name:            "successful_discovery",
			wantEnumeration: true,
		},
		{
			name:            "enumeration_failure",
			registryError:   true,
			wantError:       true,
			wantEnumeration: true,
		},
		{
			name:      "root_initialization_failure",
			extraArgs: []string{"--server", "http://[::1"},
			wantError: true,
		},
		{
			name:      "scan_initialization_failure",
			extraArgs: []string{"--scan-timeout=-1s"},
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			originalStdout := os.Stdout
			originalRootInfo := rootInfo
			originalCacheDir := getter.DefaultLocalStore

			captured, err := os.CreateTemp(t.TempDir(), "stdout-*")
			require.NoError(t, err)

			defer func() {
				os.Stdout = originalStdout
				rootInfo = originalRootInfo
				getter.DefaultLocalStore = originalCacheDir
				_ = captured.Close()
			}()

			t.Setenv("KS_LOGGER_NAME", "slog")
			t.Setenv("KS_LOGGER", "info")
			t.Setenv("KUBESCAPE_REGISTRY_TOKEN", "")
			t.Setenv("KUBESCAPE_REGISTRY_USERNAME", "")
			t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", "")
			t.Setenv("KUBESCAPE_REGISTRY_AUTHORITY", "")

			var enumerated atomic.Bool

			srv := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")

					switch r.URL.Path {
					case "/api/v2.0/systeminfo":
						_, _ = w.Write([]byte(`{}`))

					case "/api/v2.0/projects/acme/repositories":
						enumerated.Store(true)

						if tt.registryError {
							http.Error(w, "registry failure",
								http.StatusInternalServerError)
							return
						}

						_, _ = w.Write([]byte(
							`[{"name":"acme/backend"}]`,
						))

					case "/api/v2.0/projects/acme/repositories/backend/artifacts":
						_, _ = w.Write([]byte(
							`[{"type":"IMAGE","tags":[{"name":"v2"},{"name":"v1"}]}]`,
						))

					default:
						http.NotFound(w, r)
					}
				},
			))
			defer srv.Close()

			ctx, cancel := context.WithTimeout(
				context.Background(), 60*time.Second,
			)
			defer cancel()

			os.Stdout = captured

			root := NewDefaultKubescapeCommand(
				ctx, "test", "none", "unknown",
			)

			var output bytes.Buffer

			root.SetOut(&output)
			root.SilenceUsage = true
			root.SilenceErrors = true

			args := []string{
				"scan", "image",
				"--registry", "harbor",
				"--registry-url", srv.URL,
				"--org", "acme",
				"--allow-http-registry",
				"--list-only",
				"--format", "json",
				"--cache-dir", t.TempDir(),
			}

			root.SetArgs(append(args, tt.extraArgs...))

			err = root.ExecuteContext(ctx)

			if tt.wantError {
				require.Error(t, err)
				require.Empty(t, output.String())
			} else {
				require.NoError(t, err)
				require.NotEmpty(t, output.String())
			}

			require.Equal(t, tt.wantEnumeration, enumerated.Load())

			if os.Stdout != captured {
				t.Error("list-only did not restore process stdout")
			}

			// A second command must use the original stdout,
			// not the redirected diagnostics stream.
			next := NewDefaultKubescapeCommand(
				ctx, "test", "none", "unknown",
			)

			next.AddCommand(&cobra.Command{
				Use: "stdout-probe",
				RunE: func(cmd *cobra.Command, args []string) error {
					_, err := fmt.Fprintln(
						cmd.OutOrStdout(),
						"subsequent-command-stdout",
					)
					return err
				},
			})

			next.SetArgs([]string{"stdout-probe"})

			require.NoError(t, next.ExecuteContext(ctx))

			_, err = captured.Seek(0, io.SeekStart)
			require.NoError(t, err)

			data, err := io.ReadAll(captured)
			require.NoError(t, err)

			require.Contains(
				t, string(data), "subsequent-command-stdout",
				"second command must retain its original stdout",
			)
		})
	}
}

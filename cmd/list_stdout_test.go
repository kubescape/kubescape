package cmd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/meta"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// warningLister answers the list command and logs a warning on the way.
type warningLister struct {
	meta.IKubescape
}

func (warningLister) Context() context.Context { return context.Background() }

func (warningLister) List(*metav1.ListPolicies) (*metav1.ListResult, error) {
	logger.L().Warning("a warning about the result")
	return &metav1.ListResult{ControlsConfig: []metav1.ControlConfigEntry{}}, nil
}

// TestListKeepsWarningsOffStdout covers every logger: a warning before the
// result would make the JSON, YAML or CSV on standard output unreadable.
func TestListKeepsWarningsOffStdout(t *testing.T) {
	for _, loggerName := range append(logger.ListLoggersNames(), "") {
		t.Run("logger_"+loggerName, func(t *testing.T) {
			originalStdout, originalStderr := os.Stdout, os.Stderr
			originalRootInfo, originalStore := rootInfo, getter.DefaultLocalStore
			originalLogger := logger.L().LoggerName()

			dir := t.TempDir()
			stdout, err := os.Create(filepath.Join(dir, "stdout"))
			require.NoError(t, err)
			stderr, err := os.Create(filepath.Join(dir, "stderr"))
			require.NoError(t, err)
			t.Cleanup(func() {
				os.Stdout, os.Stderr = originalStdout, originalStderr
				rootInfo, getter.DefaultLocalStore = originalRootInfo, originalStore
				logger.InitLogger(originalLogger)
				_ = stdout.Close()
				_ = stderr.Close()
			})

			t.Setenv("KS_LOGGER_NAME", loggerName)
			t.Setenv("KS_LOGGER", "")
			rootInfo.LoggerName, rootInfo.Logger = "", ""
			os.Stdout, os.Stderr = stdout, stderr

			root := getRootCmd(warningLister{}, "test", "none", "unknown")
			root.SetArgs([]string{"list", "controls-config", "--format", "json", "--cache-dir", dir})
			require.NoError(t, root.Execute())
			assert.Same(t, stdout, os.Stdout, "standard output must be put back")

			result, err := os.ReadFile(stdout.Name())
			require.NoError(t, err)
			assert.Equal(t, "[]\n", string(result))
			if loggerName != "none" {
				logged, err := os.ReadFile(stderr.Name())
				require.NoError(t, err)
				assert.Contains(t, string(logged), "a warning about the result")
			}
		})
	}
}

type listNetworkRecorder struct {
	requests atomic.Int32
}

func (r *listNetworkRecorder) RoundTrip(*http.Request) (*http.Response, error) {
	r.requests.Add(1)
	return nil, errors.New("network access is disabled in this test")
}

func TestRootListFromArtifactsSkipsNetwork(t *testing.T) {
	originalInfo, originalStore := rootInfo, getter.DefaultLocalStore
	originalLogger, originalTransport := logger.L().LoggerName(), http.DefaultTransport
	t.Cleanup(func() {
		rootInfo, getter.DefaultLocalStore = originalInfo, originalStore
		http.DefaultTransport = originalTransport
		logger.InitLogger(originalLogger)
	})
	recorder := &listNetworkRecorder{}
	http.DefaultTransport = recorder

	dir, cache := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "local.json"), []byte(
		`{"name":"OfflineOnly","controls":[{"controlID":"C-9999","name":"Offline-only control"}]}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(cache, "nsa.json"), []byte(
		`{"name":"CachedOnly","controls":[{"controlID":"C-8888","name":"Cached-only control"}]}`), 0o600))
	t.Setenv("KUBECONFIG", filepath.Join(cache, "missing-kubeconfig"))

	for _, tc := range []struct {
		name string
		args []string
		want string
		err  string
	}{
		{"local catalog", []string{"list", "controls", "--use-artifacts-from", dir},
			`[{"id":"C-9999","name":"Offline-only control","frameworks":["OfflineOnly"]}]`, ""},
		{"no cache fallback", []string{"list", "frameworks", "--use-artifacts-from", filepath.Join(dir, "missing")},
			"", "failed to read files from directory"},
		{"reject server", []string{"--server=https://example.invalid", "list", "controls", "--use-artifacts-from", dir},
			"", "--use-artifacts-from cannot be used with --server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			root := NewDefaultKubescapeCommand(context.Background(), "test", "none", "unknown")
			root.SilenceErrors, root.SilenceUsage = true, true
			root.SetOut(&out)
			root.SetArgs(append(tc.args, "--cache-dir", cache, "--format", "json"))
			err := root.Execute()
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
				assert.Empty(t, out.String())
			} else {
				require.NoError(t, err)
				assert.JSONEq(t, tc.want, out.String())
			}
			assert.Zero(t, recorder.requests.Load())
		})
	}
}

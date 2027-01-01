package cmd

import (
	"context"
	"os"
	"path/filepath"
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

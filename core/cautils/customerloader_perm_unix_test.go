//go:build unix && !aix && !illumos && !solaris

package cautils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/kubernetes/fake"
)

// A cache directory the user cannot search makes stat(config.json) fail with
// "permission denied". That must be reported as an unreadable config, not
// treated as "no config", or a later write would replace the saved file.
func TestNewLocalConfigFromCache_InaccessibleDirectoryIsUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	useTemporaryConfigStore(t)
	path := ConfigFileFullPath()
	dir := filepath.Dir(path)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	original := []byte(`{"accountID":"keep-me","accessKey":"keep-key"}`)
	require.NoError(t, os.WriteFile(path, original, 0o600))
	require.NoError(t, os.Chmod(dir, 0o600))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	lc := NewLocalConfigFromCache()
	err := lc.LoadError()
	require.ErrorIs(t, err, ErrCachedConfigUnreadable)
	assert.ErrorIs(t, lc.UpdateCachedConfig(), ErrCachedConfigUnreadable)
	k8s := k8sinterface.NewKubernetesApiMock()
	k8s.KubernetesClient = fake.NewClientset()
	cc := NewClusterConfig(t.Context(), k8s, "", "", "", "")
	assert.ErrorIs(t, cc.UpdateCachedConfig(), ErrCachedConfigUnreadable)

	require.NoError(t, os.Chmod(dir, 0o700))
	got, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	assert.Equal(t, original, got)
}

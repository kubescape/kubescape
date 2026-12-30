package mcpserver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/stretchr/testify/require"
)

// TestNewKsClientUsesSelectedKubeContext guards `kubescape --kube-context X
// mcpserver`: the storage-backed tools must read from the same cluster as the
// scan tools, which follow the context selected in k8sinterface, not from the
// kubeconfig's current-context.
func TestNewKsClientUsesSelectedKubeContext(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(configPath, []byte(`apiVersion: v1
kind: Config
current-context: ctx-a
clusters:
- name: cluster-a
  cluster:
    server: https://cluster-a.example:6443
- name: cluster-b
  cluster:
    server: https://cluster-b.example:6443
contexts:
- name: ctx-a
  context:
    cluster: cluster-a
    user: test-user
- name: ctx-b
  context:
    cluster: cluster-b
    user: test-user
users:
- name: test-user
  user: {}
`), 0600))
	t.Setenv("KUBECONFIG", configPath)

	k8sinterface.SetClusterContextName("ctx-b")
	t.Cleanup(func() { k8sinterface.SetClusterContextName("") })

	client, err := newKsClient()

	require.NoError(t, err)
	require.Equal(t, "cluster-b.example:6443", client.RESTClient().Get().URL().Host)
}

// TestNewKsClientLoadsKubeconfigList guards a KUBECONFIG listing several
// files, as kubectl accepts it: the storage client must load the merged
// configuration instead of treating the list as one path.
func TestNewKsClientLoadsKubeconfigList(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first")
	second := filepath.Join(dir, "second")
	require.NoError(t, os.WriteFile(first, []byte(`apiVersion: v1
kind: Config
current-context: ctx-a
clusters:
- name: cluster-a
  cluster:
    server: https://cluster-a.example:6443
contexts:
- name: ctx-a
  context:
    cluster: cluster-a
    user: test-user
users:
- name: test-user
  user: {}
`), 0600))
	require.NoError(t, os.WriteFile(second, []byte("apiVersion: v1\nkind: Config\n"), 0600))
	t.Setenv("KUBECONFIG", first+string(os.PathListSeparator)+second)

	client, err := newKsClient()

	require.NoError(t, err)
	require.Equal(t, "cluster-a.example:6443", client.RESTClient().Get().URL().Host)
}

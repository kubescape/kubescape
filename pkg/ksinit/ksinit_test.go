package ksinit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

func TestCreateKsObjectConnectionReturnsKubeconfigErrors(t *testing.T) {
	tests := []struct {
		name          string
		setupEnv      func(t *testing.T)
		wantErrSubstr string
	}{
		{
			name: "explicit kubeconfig path does not exist",
			setupEnv: func(t *testing.T) {
				t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing-config"))
			},
			wantErrSubstr: "missing-config",
		},
		{
			name: "home kubeconfig path does not exist and in cluster config is unavailable",
			setupEnv: func(t *testing.T) {
				t.Setenv("KUBECONFIG", "")
				t.Setenv("HOME", t.TempDir())
				t.Setenv("KUBERNETES_SERVICE_HOST", "")
				t.Setenv("KUBERNETES_SERVICE_PORT", "")
			},
			wantErrSubstr: "KUBERNETES_SERVICE_HOST",
		},
		{
			name: "invalid explicit kubeconfig content",
			setupEnv: func(t *testing.T) {
				configPath := filepath.Join(t.TempDir(), "config")
				require.NoError(t, os.WriteFile(configPath, []byte("bad: ["), 0600))
				t.Setenv("KUBECONFIG", configPath)
			},
			wantErrSubstr: "error loading config file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setupEnv(t)

			got, err := CreateKsObjectConnection("default", time.Second, "")

			require.Nil(t, got)
			require.ErrorContains(t, err, tt.wantErrSubstr)
		})
	}
}

func TestCreateKsObjectConnectionSuccess(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(configPath, []byte(kubeconfigForServer("https://127.0.0.1:6443")), 0600))
	t.Setenv("KUBECONFIG", configPath)

	got, err := CreateKsObjectConnection("default", time.Second, "")

	require.NoError(t, err)
	require.NotNil(t, got)
}

// TestCreateKsObjectConnectionHasNoClientSideRateLimit: a scan stores its
// results one request at a time, so client-go's default of 5 requests per
// second would make a large report take minutes to store.
func TestCreateKsObjectConnectionHasNoClientSideRateLimit(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(configPath, []byte(kubeconfigForServer("https://127.0.0.1:6443")), 0600))
	t.Setenv("KUBECONFIG", configPath)

	got, err := CreateKsObjectConnection("default", time.Second, "")

	require.NoError(t, err)
	require.Nil(t, got.RESTClient().GetRateLimiter())
}

// TestCreateKsObjectConnectionUsesHomeKubeconfig covers the default lookup:
// with no KUBECONFIG set, the kubeconfig under the home directory is used.
func TestCreateKsObjectConnectionUsesHomeKubeconfig(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".kube"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".kube", "config"), []byte(kubeconfigForServer("https://127.0.0.1:6443")), 0600))

	t.Setenv("KUBECONFIG", "")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	got, err := CreateKsObjectConnection("default", time.Second, "")

	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "127.0.0.1:6443", got.RESTClient().Get().URL().Host)
}

// TestCreateKsObjectConnectionIgnoresWorkingDirectoryKubeconfig guards against
// resolving the home kubeconfig to the relative path ".kube/config" when the
// home directory is unknown (HOME unset on unix, and never set on Windows).
// That made the lookup relative to the current working directory, so a
// kubeconfig dropped next to the scanned files was silently used to reach an
// arbitrary API server. Without a home directory the in-cluster configuration
// is the only remaining source.
func TestCreateKsObjectConnectionIgnoresWorkingDirectoryKubeconfig(t *testing.T) {
	workdir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(workdir, ".kube"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(workdir, ".kube", "config"), []byte(kubeconfigForServer("https://untrusted.example:6443")), 0600))
	t.Chdir(workdir)

	t.Setenv("KUBECONFIG", "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")

	got, err := CreateKsObjectConnection("default", time.Second, "")

	require.Nil(t, got)
	require.ErrorContains(t, err, "KUBERNETES_SERVICE_HOST")
}

func kubeconfigForServer(server string) string {
	return `apiVersion: v1
clusters:
- cluster:
    server: ` + server + `
  name: test-cluster
contexts:
- context:
    cluster: test-cluster
    user: test-user
  name: test-context
current-context: test-context
kind: Config
preferences: {}
users:
- name: test-user
  user: {}`
}

// twoClusterKubeconfig defines contexts "ctx-a" (current) and "ctx-b", each
// pointing at its own API server.
const twoClusterKubeconfig = `apiVersion: v1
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
`

// TestCreateKsObjectConnectionUsesSelectedContext covers --kube-context and
// KS_CONTEXT: the storage client must talk to the cluster of the selected
// context, the one every other client of the process uses, not to the
// kubeconfig's current-context.
func TestCreateKsObjectConnectionUsesSelectedContext(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(configPath, []byte(twoClusterKubeconfig), 0600))
	t.Setenv("KUBECONFIG", configPath)

	tests := []struct {
		name        string
		kubeContext string
		wantHost    string
	}{
		{name: "no context selected uses the current-context", kubeContext: "", wantHost: "cluster-a.example:6443"},
		{name: "selected context", kubeContext: "ctx-b", wantHost: "cluster-b.example:6443"},
		{name: "selected context equal to the current-context", kubeContext: "ctx-a", wantHost: "cluster-a.example:6443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CreateKsObjectConnection("default", time.Second, tt.kubeContext)

			require.NoError(t, err)
			require.Equal(t, tt.wantHost, got.RESTClient().Get().URL().Host)
		})
	}
}

// TestCreateKsObjectConnectionUsesSelectedContextFromHomeKubeconfig covers the
// same selection without KUBECONFIG, through the home kubeconfig.
func TestCreateKsObjectConnectionUsesSelectedContextFromHomeKubeconfig(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".kube"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".kube", "config"), []byte(twoClusterKubeconfig), 0600))
	t.Setenv("KUBECONFIG", "")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	got, err := CreateKsObjectConnection("default", time.Second, "ctx-b")

	require.NoError(t, err)
	require.Equal(t, "cluster-b.example:6443", got.RESTClient().Get().URL().Host)
}

// TestCreateKsObjectConnectionMergesKubeconfigList covers a KUBECONFIG that
// lists several files, as kubectl accepts it: the files are merged, a context
// defined in a later file can be selected, and a listed file that does not
// exist is skipped.
func TestCreateKsObjectConnectionMergesKubeconfigList(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first")
	second := filepath.Join(dir, "second")
	require.NoError(t, os.WriteFile(first, []byte(kubeconfigForServer("https://first.example:6443")), 0600))
	require.NoError(t, os.WriteFile(second, []byte(twoClusterKubeconfig), 0600))
	missing := filepath.Join(dir, "missing")
	t.Setenv("KUBECONFIG", strings.Join([]string{first, missing, second}, string(os.PathListSeparator)))

	tests := []struct {
		name        string
		kubeContext string
		wantHost    string
	}{
		// The first file to set current-context wins, as with kubectl.
		{name: "current-context of the first file", kubeContext: "", wantHost: "first.example:6443"},
		{name: "context defined in a later file", kubeContext: "ctx-b", wantHost: "cluster-b.example:6443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CreateKsObjectConnection("default", time.Second, tt.kubeContext)

			require.NoError(t, err)
			require.Equal(t, tt.wantHost, got.RESTClient().Get().URL().Host)
		})
	}
}

// TestCreateKsObjectConnectionRejectsUnknownContext makes sure a selected
// context missing from the kubeconfig is reported as such, rather than
// silently falling back to another cluster or hidden behind the in-cluster
// error.
func TestCreateKsObjectConnectionRejectsUnknownContext(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")

	t.Run("KUBECONFIG", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "kubeconfig")
		require.NoError(t, os.WriteFile(configPath, []byte(twoClusterKubeconfig), 0600))
		t.Setenv("KUBECONFIG", configPath)

		got, err := CreateKsObjectConnection("default", time.Second, "no-such-context")

		require.Nil(t, got)
		require.ErrorContains(t, err, "no-such-context")
	})

	t.Run("home kubeconfig", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".kube"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(home, ".kube", "config"), []byte(twoClusterKubeconfig), 0600))
		t.Setenv("KUBECONFIG", "")
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)

		got, err := CreateKsObjectConnection("default", time.Second, "no-such-context")

		require.Nil(t, got)
		require.ErrorContains(t, err, "no-such-context")
	})
}

// runningInCluster makes restConfig see a working in-cluster configuration.
func runningInCluster(t *testing.T) {
	t.Helper()
	orig := inClusterConfig
	t.Cleanup(func() { inClusterConfig = orig })
	inClusterConfig = func() (*rest.Config, error) {
		return &rest.Config{Host: "https://in-cluster.example:443"}, nil
	}
}

// TestCreateKsObjectConnectionInCluster covers which configuration wins when
// the in-cluster one is available: an explicit KUBECONFIG and a selected
// context are never silently replaced by the pod's own cluster, while a pod
// without a kubeconfig keeps using the in-cluster configuration.
func TestCreateKsObjectConnectionInCluster(t *testing.T) {
	writeHomeKubeconfig := func(t *testing.T, content string) {
		t.Helper()
		home := t.TempDir()
		if content != "" {
			require.NoError(t, os.MkdirAll(filepath.Join(home, ".kube"), 0700))
			require.NoError(t, os.WriteFile(filepath.Join(home, ".kube", "config"), []byte(content), 0600))
		}
		t.Setenv("KUBECONFIG", "")
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
	}

	t.Run("KUBECONFIG list whose files are all missing is an error", func(t *testing.T) {
		runningInCluster(t)
		dir := t.TempDir()
		t.Setenv("KUBECONFIG", strings.Join([]string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}, string(os.PathListSeparator)))

		got, err := CreateKsObjectConnection("default", time.Second, "")

		require.Nil(t, got)
		require.Error(t, err)
	})

	t.Run("missing single KUBECONFIG file is an error", func(t *testing.T) {
		runningInCluster(t)
		t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing-config"))

		got, err := CreateKsObjectConnection("default", time.Second, "")

		require.Nil(t, got)
		require.ErrorContains(t, err, "missing-config")
	})

	t.Run("unknown context in the home kubeconfig is an error", func(t *testing.T) {
		runningInCluster(t)
		writeHomeKubeconfig(t, twoClusterKubeconfig)

		got, err := CreateKsObjectConnection("default", time.Second, "no-such-context")

		require.Nil(t, got)
		require.ErrorContains(t, err, "no-such-context")
	})

	t.Run("no kubeconfig uses the in-cluster configuration", func(t *testing.T) {
		runningInCluster(t)
		writeHomeKubeconfig(t, "")

		got, err := CreateKsObjectConnection("default", time.Second, "")

		require.NoError(t, err)
		require.Equal(t, "in-cluster.example:443", got.RESTClient().Get().URL().Host)
	})

	t.Run("no kubeconfig uses the in-cluster configuration with a context selected", func(t *testing.T) {
		runningInCluster(t)
		writeHomeKubeconfig(t, "")

		got, err := CreateKsObjectConnection("default", time.Second, "ctx-b")

		require.NoError(t, err)
		require.Equal(t, "in-cluster.example:443", got.RESTClient().Get().URL().Host)
	})

	t.Run("unusable home kubeconfig without a context uses the in-cluster configuration", func(t *testing.T) {
		runningInCluster(t)
		writeHomeKubeconfig(t, "bad: [")

		got, err := CreateKsObjectConnection("default", time.Second, "")

		require.NoError(t, err)
		require.Equal(t, "in-cluster.example:443", got.RESTClient().Get().URL().Host)
	})
}

package cautils

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/kubernetes/fake"
)

// A cluster name used for one run, from the kube context or --cluster-name,
// must not replace the name saved with "kubescape config set clusterName" when
// the configuration is written back, e.g. by "scan --submit" with no account.
func TestSavedClusterNameSurvivesRuntimeOverride(t *testing.T) {
	tenants := map[string]func(contextName, customName string) ITenantConfig{
		"local": func(contextName, customName string) ITenantConfig {
			return NewLocalConfig("", "", contextName, customName)
		},
		"cluster": func(contextName, customName string) ITenantConfig {
			k8s := &k8sinterface.KubernetesApi{KubernetesClient: fake.NewClientset()}
			return NewClusterConfig(t.Context(), k8s, "", "", contextName, customName)
		},
	}
	cases := []struct {
		name        string
		saved       string
		contextName string
		customName  string
		wantRuntime string
		wantSaved   string
	}{
		{"the context name is used but not saved over the saved name", "prod", "kind-dev", "", "kind-dev", "prod"},
		{"--cluster-name is used but not saved over the saved name", "prod", "kind-dev", "staging", "staging", "prod"},
		{"a saved name is kept as the user wrote it", "prod.eu", "kind-dev", "", "kind-dev", "prod.eu"},
		{"without a saved name nothing is saved", "", "kind-dev", "", "kind-dev", ""},
	}
	for tenantName, newTenant := range tenants {
		for _, c := range cases {
			t.Run(tenantName+"/"+c.name, func(t *testing.T) {
				isolateConfig(t, c.saved)

				tenant := newTenant(c.contextName, c.customName)
				assert.Equal(t, c.wantRuntime, tenant.GetContextName())

				accountID, err := tenant.GenerateAccountID()
				require.NoError(t, err)
				saved := readSavedConfig(t)
				assert.Equal(t, c.wantSaved, saved["clusterName"])
				assert.Equal(t, accountID, saved["accountID"])

				require.NoError(t, tenant.DeleteCredentials())
				assert.Equal(t, c.wantSaved, readSavedConfig(t)["clusterName"], "a second write keeps the name too")
				assert.Equal(t, c.wantRuntime, tenant.GetContextName(), "saving does not change the name of this run")
			})
		}
	}
}

// With no name given for the run, the cluster config uses the saved name with
// unsupported characters replaced, and still saves what the user wrote.
func TestClusterConfigKeepsSavedNameUnsanitized(t *testing.T) {
	isolateConfig(t, "prod.eu")

	k8s := &k8sinterface.KubernetesApi{KubernetesClient: fake.NewClientset()}
	tenant := NewClusterConfig(t.Context(), k8s, "", "", "", "")
	assert.Equal(t, "prod-eu", tenant.GetContextName())

	require.NoError(t, tenant.UpdateCachedConfig())
	assert.Equal(t, "prod.eu", readSavedConfig(t)["clusterName"])
}

// isolateConfig points the configuration at an empty directory, with
// clusterName saved in it when it is not empty.
func isolateConfig(t *testing.T, clusterName string) {
	t.Helper()
	originalStore := getter.DefaultLocalStore
	originalConnector := getter.GetKSCloudAPIConnector()
	getter.DefaultLocalStore = t.TempDir()
	t.Cleanup(func() {
		getter.DefaultLocalStore = originalStore
		getter.SetKSCloudAPIConnector(originalConnector)
	})
	t.Setenv("KS_ACCOUNT_ID", "")
	t.Setenv("KS_ACCESS_KEY", "")
	if clusterName != "" {
		require.NoError(t, updateConfigFile(&ConfigObj{ClusterName: clusterName, ExplicitClusterName: true}))
	}
}

func readSavedConfig(t *testing.T) map[string]string {
	t.Helper()
	dat, err := os.ReadFile(ConfigFileFullPath())
	require.NoError(t, err)
	var saved map[string]string
	require.NoError(t, json.Unmarshal(dat, &saved))
	return saved
}

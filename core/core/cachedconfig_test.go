package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/go-logger/prettylogger"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func isolateCachedConfigTest(t *testing.T) {
	t.Helper()

	originalStore := getter.DefaultLocalStore
	getter.DefaultLocalStore = t.TempDir()
	t.Cleanup(func() { getter.DefaultLocalStore = originalStore })

	// Never read the host's in-cluster services discovery file, which would
	// override the URLs under test.
	t.Cleanup(cautils.SetServicesConfigPath(filepath.Join(t.TempDir(), "services.json")))

	originalConnector := getter.GetKSCloudAPIConnector()
	getter.SetKSCloudAPIConnector(nil)
	t.Cleanup(func() { getter.SetKSCloudAPIConnector(originalConnector) })

	for _, envVar := range []string{
		"KS_ACCOUNT_ID",
		"KS_ACCESS_KEY",
		"KS_CLOUD_API_URL",
		"KS_CLOUD_REPORT_URL",
	} {
		t.Setenv(envVar, "")
	}
}

func readPersistedConfig(t *testing.T) cautils.ConfigObj {
	t.Helper()

	data, err := os.ReadFile(cautils.ConfigFileFullPath())
	require.NoError(t, err)

	var config cautils.ConfigObj
	require.NoError(t, json.Unmarshal(data, &config))
	return config
}

func TestViewCachedConfig_KeyedLookup(t *testing.T) {
	isolateCachedConfigTest(t)

	// Force the LocalConfig path so the test never reads the host's cluster
	// ConfigMap/Secret/kube-context.
	originalConnected := k8sinterface.IsConnectedToCluster()
	k8sinterface.SetConnectedToCluster(false)
	t.Cleanup(func() { k8sinterface.SetConnectedToCluster(originalConnected) })

	// stub k8s API to prevent flaky tests in cluster-connected environments
	origK8s := kubernetesAPIFunc
	kubernetesAPIFunc = func() *k8sinterface.KubernetesApi { return nil }
	t.Cleanup(func() { kubernetesAPIFunc = origK8s })

	ks := NewKubescape(context.Background())

	// Set cached config values
	setConfig := &metav1.SetConfig{
		Account:   "test-account-id",
		AccessKey: "test-secret-key-123", // length > 8, should mask everything except last 4
	}
	require.NoError(t, ks.SetCachedConfig(setConfig))

	tests := []struct {
		name         string
		key          string
		format       string
		includeEmpty bool
		want         string
		wantErr      string
	}{
		{
			name:   "Found key",
			key:    "accountID",
			format: "text", // default
			want:   "test-account-id\n",
		},
		{
			name:   "Key normalization",
			key:    "Account",
			format: "",
			want:   "test-account-id\n",
		},
		{
			name:   "Masked access key",
			key:    "accessKey",
			format: "",
			want:   "****-123\n", // Length > 8, masks last 4. 'test-secret-key-123' is 19 chars. last 4 is '-123'
		},
		{
			name:    "Unsupported key",
			key:     "unknownKey",
			format:  "",
			wantErr: `key "unknownKey" is not supported`,
		},
		{
			name:    "Unset key",
			key:     "cloudReportURL",
			format:  "",
			wantErr: `key "cloudReportURL" is not set`,
		},
		{
			name:         "Unset key with include-empty text",
			key:          "cloudReportURL",
			format:       "text",
			includeEmpty: true,
			want:         "\n",
		},
		{
			name:         "Unset key with include-empty json",
			key:          "cloudReportURL",
			format:       "json",
			includeEmpty: true,
			want:         "{\n  \"cloudReportURL\": \"\"\n}",
		},
		{
			name:   "Format JSON",
			key:    "accountID",
			format: "json",
			want:   "{\n  \"accountID\": \"test-account-id\"\n}",
		},
		{
			name:   "Format YAML",
			key:    "accountID",
			format: "yaml",
			want:   "accountID: test-account-id\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			viewConfig := &metav1.ViewConfig{
				Key:          tt.key,
				OutputFormat: tt.format,
				IncludeEmpty: tt.includeEmpty,
				Writer:       &buf,
			}

			err := ks.ViewCachedConfig(viewConfig)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.want, buf.String())
			}
		})
	}
}

func TestSetCachedConfig_AllFieldsPersisted(t *testing.T) {
	isolateCachedConfigTest(t)

	ks := NewKubescape(context.Background())
	setConfig := &metav1.SetConfig{
		Account:        "test-account",
		AccessKey:      "test-access-key",
		CloudAPIURL:    "https://api.example.test",
		CloudReportURL: "https://report.example.test",
	}

	require.NoError(t, ks.SetCachedConfig(setConfig))

	persisted := readPersistedConfig(t)
	assert.Equal(t, setConfig.Account, persisted.AccountID)
	assert.Equal(t, setConfig.AccessKey, persisted.AccessKey)
	assert.Equal(t, setConfig.CloudAPIURL, persisted.CloudAPIURL)
	assert.Equal(t, setConfig.CloudReportURL, persisted.CloudReportURL)
}

func TestSetCachedConfig_EmptyFieldsDoNotOverride(t *testing.T) {
	isolateCachedConfigTest(t)

	ks := NewKubescape(context.Background())
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{
		Account:        "original-account",
		AccessKey:      "original-access-key",
		CloudAPIURL:    "https://original-api.example.test",
		CloudReportURL: "https://original-report.example.test",
	}))

	before := readPersistedConfig(t)
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{}))
	after := readPersistedConfig(t)

	assert.Equal(t, before, after)
}

func TestSetCachedConfig_AccountChangeDropsStaleAccessKey(t *testing.T) {
	seed := func(t *testing.T, ks *Kubescape) {
		t.Helper()
		require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{
			Account:   "account-a",
			AccessKey: "keyA",
		}))
		persisted := readPersistedConfig(t)
		require.Equal(t, "account-a", persisted.AccountID)
		require.Equal(t, "keyA", persisted.AccessKey)
	}

	t.Run("switching account without a key drops the stale key", func(t *testing.T) {
		isolateCachedConfigTest(t)
		ks := NewKubescape(context.Background())
		seed(t, ks)

		require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{Account: "account-b"}))

		persisted := readPersistedConfig(t)
		assert.Equal(t, "account-b", persisted.AccountID)
		assert.Empty(t, persisted.AccessKey)
	})

	t.Run("re-setting the same account keeps the key", func(t *testing.T) {
		isolateCachedConfigTest(t)
		ks := NewKubescape(context.Background())
		seed(t, ks)

		require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{Account: "account-a"}))

		persisted := readPersistedConfig(t)
		assert.Equal(t, "account-a", persisted.AccountID)
		assert.Equal(t, "keyA", persisted.AccessKey)
	})

	t.Run("switching account with a new key stores the new key", func(t *testing.T) {
		isolateCachedConfigTest(t)
		ks := NewKubescape(context.Background())
		seed(t, ks)

		require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{
			Account:   "account-b",
			AccessKey: "keyB",
		}))

		persisted := readPersistedConfig(t)
		assert.Equal(t, "account-b", persisted.AccountID)
		assert.Equal(t, "keyB", persisted.AccessKey)
	})
}

func TestSetCachedConfig_ClusterName(t *testing.T) {
	isolateCachedConfigTest(t)

	ks := NewKubescape(context.Background())
	setConfig := &metav1.SetConfig{
		Account:     "test-account",
		ClusterName: "production-cluster",
	}

	require.NoError(t, ks.SetCachedConfig(setConfig))
	persisted := readPersistedConfig(t)
	assert.Equal(t, "test-account", persisted.AccountID)
	assert.Equal(t, "production-cluster", persisted.ClusterName)

	// Verify reading back from a fresh config instance
	freshKS := NewKubescape(context.Background())
	var buf bytes.Buffer
	require.NoError(t, freshKS.ViewCachedConfig(&metav1.ViewConfig{
		Key:          "clusterName",
		OutputFormat: "text",
		Writer:       &buf,
	}))
	assert.Equal(t, "production-cluster\n", buf.String())
}

func TestSetCachedConfig_ClusterNamePreservesSavedReportURL(t *testing.T) {
	isolateCachedConfigTest(t)
	ks := NewKubescape(context.Background())
	const originalReportURL = "https://original-report.example.test"
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{
		ClusterName:    "original-cluster",
		CloudReportURL: originalReportURL,
	}))
	require.Equal(t, originalReportURL, readPersistedConfig(t).CloudReportURL)

	t.Setenv("KS_CLOUD_REPORT_URL", "https://temporary-report.example.test")
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{ClusterName: "updated-cluster"}))

	persisted := readPersistedConfig(t)
	assert.Equal(t, "updated-cluster", persisted.ClusterName)
	assert.Equal(t, originalReportURL, persisted.CloudReportURL)
}

func TestSetCachedConfig_ExplicitReportURLWithEnvOverride(t *testing.T) {
	isolateCachedConfigTest(t)
	ks := NewKubescape(context.Background())
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{
		ClusterName:    "original-cluster",
		CloudReportURL: "https://original-report.example.test",
	}))

	const temporaryReportURL = "https://temporary-report.example.test"
	const updatedReportURL = "https://updated-report.example.test"
	t.Setenv("KS_CLOUD_REPORT_URL", temporaryReportURL)
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{CloudReportURL: updatedReportURL}))

	persisted := readPersistedConfig(t)
	assert.Equal(t, "original-cluster", persisted.ClusterName)
	assert.Equal(t, updatedReportURL, persisted.CloudReportURL)
	assert.Equal(t, temporaryReportURL, cautils.NewLocalConfig("", "", "", "").GetCloudReportURL())

	t.Setenv("KS_CLOUD_REPORT_URL", "")
	assert.Equal(t, updatedReportURL, cautils.NewLocalConfig("", "", "", "").GetCloudReportURL())
}

func TestViewCachedConfig_FullJSON(t *testing.T) {
	isolateCachedConfigTest(t)

	// Force the LocalConfig path so the test never reads the host's cluster
	// ConfigMap, Secret, or kube-context.
	originalConnected := k8sinterface.IsConnectedToCluster()
	k8sinterface.SetConnectedToCluster(false)
	t.Cleanup(func() { k8sinterface.SetConnectedToCluster(originalConnected) })

	originalKubernetesAPIFunc := kubernetesAPIFunc
	kubernetesAPIFunc = func() *k8sinterface.KubernetesApi { return nil }
	t.Cleanup(func() { kubernetesAPIFunc = originalKubernetesAPIFunc })

	ks := NewKubescape(context.Background())
	const accessKey = "test-access-key-123"
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{
		Account:        "test-account",
		AccessKey:      accessKey,
		CloudAPIURL:    "https://api.example.test",
		CloudReportURL: "https://report.example.test",
	}))

	var output bytes.Buffer
	require.NoError(t, ks.ViewCachedConfig(&metav1.ViewConfig{
		OutputFormat: "json",
		Writer:       &output,
	}))

	var rendered map[string]string
	require.NoError(t, json.Unmarshal(output.Bytes(), &rendered))
	assert.Equal(t, "test-account", rendered["accountID"])
	assert.Equal(t, "https://api.example.test", rendered["cloudAPIURL"])
	assert.Equal(t, "https://report.example.test", rendered["cloudReportURL"])
	assert.Equal(t, "****-123", rendered["accessKey"])
	assert.NotContains(t, output.String(), accessKey)
}

func TestDeleteCachedConfig_RemovesCachedConfig(t *testing.T) {
	isolateCachedConfigTest(t)

	ks := NewKubescape(context.Background())
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{Account: "test-account"}))
	_, err := os.Stat(cautils.ConfigFileFullPath())
	require.NoError(t, err)

	require.NoError(t, ks.DeleteCachedConfig(&metav1.DeleteConfig{}))
	_, err = os.Stat(cautils.ConfigFileFullPath())
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestDeleteCachedConfig_MissingFileIsNonFatal(t *testing.T) {
	isolateCachedConfigTest(t)

	_, err := os.Stat(cautils.ConfigFileFullPath())
	require.ErrorIs(t, err, os.ErrNotExist)

	ks := NewKubescape(context.Background())
	require.NoError(t, ks.DeleteCachedConfig(&metav1.DeleteConfig{}))
}

func TestDeleteCachedConfig_ClusterNamePreservesSavedReportURL(t *testing.T) {
	isolateCachedConfigTest(t)
	ks := NewKubescape(context.Background())
	const originalReportURL = "https://original-report.example.test"
	require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{
		ClusterName:    "original-cluster",
		CloudReportURL: originalReportURL,
	}))
	before := readPersistedConfig(t)
	require.Equal(t, "original-cluster", before.ClusterName)
	require.Equal(t, originalReportURL, before.CloudReportURL)

	t.Setenv("KS_CLOUD_REPORT_URL", "https://temporary-report.example.test")
	require.NoError(t, ks.DeleteCachedConfig(&metav1.DeleteConfig{Keys: []string{"clusterName"}}))

	persisted := readPersistedConfig(t)
	assert.Empty(t, persisted.ClusterName)
	assert.Equal(t, originalReportURL, persisted.CloudReportURL)
}

func TestGetNormalizedKey(t *testing.T) {
	tests := []struct {
		name string
		key  string
		want string
	}{
		{
			name: "account alias lowercase",
			key:  "account",
			want: "accountid",
		},
		{
			name: "account alias titlecase",
			key:  "Account",
			want: "accountid",
		},
		{
			name: "account alias uppercase",
			key:  "ACCOUNT",
			want: "accountid",
		},
		{
			name: "accountid canonical",
			key:  "accountid",
			want: "accountid",
		},
		{
			name: "account_id snake case",
			key:  "account_id",
			want: "accountid",
		},
		{
			name: "account-id kebab case",
			key:  "account-id",
			want: "accountid",
		},
		{
			name: "ACCOUNT-ID uppercase kebab case",
			key:  "ACCOUNT-ID",
			want: "accountid",
		},
		{
			name: "clustername canonical",
			key:  "clustername",
			want: "clustername",
		},
		{
			name: "cluster_name snake case",
			key:  "cluster_name",
			want: "clustername",
		},
		{
			name: "cluster-name kebab case",
			key:  "cluster-name",
			want: "clustername",
		},
		{
			name: "ClusterName camel case",
			key:  "ClusterName",
			want: "clustername",
		},
		{
			name: "CLUSTER-NAME uppercase kebab case",
			key:  "CLUSTER-NAME",
			want: "clustername",
		},
		{
			name: "cloudapiurl canonical",
			key:  "cloudapiurl",
			want: "cloudapiurl",
		},
		{
			name: "cloud_api_url snake case",
			key:  "cloud_api_url",
			want: "cloudapiurl",
		},
		{
			name: "cloud-api-url kebab case",
			key:  "cloud-api-url",
			want: "cloudapiurl",
		},
		{
			name: "CloudAPIURL mixed case",
			key:  "CloudAPIURL",
			want: "cloudapiurl",
		},
		{
			name: "cloudreporturl canonical",
			key:  "cloudreporturl",
			want: "cloudreporturl",
		},
		{
			name: "cloud_report_url snake case",
			key:  "cloud_report_url",
			want: "cloudreporturl",
		},
		{
			name: "cloud-report-url kebab case",
			key:  "cloud-report-url",
			want: "cloudreporturl",
		},
		{
			name: "CloudReportURL mixed case",
			key:  "CloudReportURL",
			want: "cloudreporturl",
		},
		{
			name: "accesskey canonical",
			key:  "accesskey",
			want: "accesskey",
		},
		{
			name: "access_key snake case",
			key:  "access_key",
			want: "accesskey",
		},
		{
			name: "access-key kebab case",
			key:  "access-key",
			want: "accesskey",
		},
		{
			name: "AccessKey camel case",
			key:  "AccessKey",
			want: "accesskey",
		},
		{
			name: "ACCESS_KEY uppercase snake case",
			key:  "ACCESS_KEY",
			want: "accesskey",
		},
		{
			name: "empty string",
			key:  "",
			want: "",
		},
		{
			name: "unsupported key stripped and lowercased",
			key:  "UNKNOWN-KEY_NAME",
			want: "unknownkeyname",
		},
		{
			name: "surrounding whitespace trimmed",
			key:  " accountID	",
			want: "accountid",
		},
		{
			name: "account alias with surrounding whitespace",
			key:  " account ",
			want: "accountid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, getNormalizedKey(tt.key))
		})
	}
}

func TestDeleteCachedConfig_SelectiveKeyDeletion(t *testing.T) {
	tests := []struct {
		name       string
		keys       []string
		wantErr    string
		wantConfig func(initial cautils.ConfigObj) cautils.ConfigObj
	}{
		{
			name: "Delete single key with alias account",
			keys: []string{"account"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.AccountID = ""
				initial.AccessKey = ""
				return initial
			},
		},
		{
			name: "Delete single key account_id snake case",
			keys: []string{"account_id"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.AccountID = ""
				initial.AccessKey = ""
				return initial
			},
		},
		{
			name: "Delete single key ACCOUNT-ID upper kebab case",
			keys: []string{"ACCOUNT-ID"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.AccountID = ""
				initial.AccessKey = ""
				return initial
			},
		},
		{
			name: "Delete single key with surrounding whitespace",
			keys: []string{" access-key "},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.AccessKey = ""
				return initial
			},
		},
		{
			name: "Delete single key Account title case",
			keys: []string{"Account"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.AccountID = ""
				initial.AccessKey = ""
				return initial
			},
		},
		{
			name: "Delete single key cluster-name kebab case",
			keys: []string{"cluster-name"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				return initial
			},
		},
		{
			name: "Delete single key cloud_api_url snake case",
			keys: []string{"cloud_api_url"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.CloudAPIURL = ""
				return initial
			},
		},
		{
			name: "Delete single key cloud-report-url kebab case",
			keys: []string{"cloud-report-url"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.CloudReportURL = ""
				return initial
			},
		},
		{
			name: "Delete single key access_key snake case",
			keys: []string{"access_key"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.AccessKey = ""
				return initial
			},
		},
		{
			name: "Delete multiple keys at once",
			keys: []string{"account", "access-key", "cloud_report_url"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				initial.AccountID = ""
				initial.AccessKey = ""
				initial.CloudReportURL = ""
				return initial
			},
		},
		{
			name: "Delete all supported keys",
			keys: []string{"account", "cluster_name", "cloud_api_url", "cloud_report_url", "access_key"},
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				return cautils.ConfigObj{}
			},
		},
		{
			name:    "Attempt to delete unknown key",
			keys:    []string{"unknown-key"},
			wantErr: "unknown key: unknown-key",
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				return initial // unchanged
			},
		},
		{
			name:    "Attempt to delete valid key alongside unknown key",
			keys:    []string{"account", "invalid_key"},
			wantErr: "unknown key: invalid_key",
			wantConfig: func(initial cautils.ConfigObj) cautils.ConfigObj {
				return initial // unchanged
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateCachedConfigTest(t)

			originalConnected := k8sinterface.IsConnectedToCluster()
			k8sinterface.SetConnectedToCluster(false)
			t.Cleanup(func() { k8sinterface.SetConnectedToCluster(originalConnected) })

			ks := NewKubescape(context.Background())
			initial := cautils.ConfigObj{
				AccountID:      "test-account-id",
				CloudAPIURL:    "https://api.example.test",
				CloudReportURL: "https://report.example.test",
				AccessKey:      "test-access-key",
			}

			require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{
				Account:        initial.AccountID,
				AccessKey:      initial.AccessKey,
				CloudAPIURL:    initial.CloudAPIURL,
				CloudReportURL: initial.CloudReportURL,
			}))

			require.Equal(t, initial, readPersistedConfig(t))

			deleteConfig := &metav1.DeleteConfig{
				Keys: tt.keys,
			}

			err := ks.DeleteCachedConfig(deleteConfig)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
			}

			persisted := readPersistedConfig(t)
			expected := tt.wantConfig(initial)
			assert.Equal(t, expected, persisted)

			// When selective deletion occurs, the config file should still exist
			_, statErr := os.Stat(cautils.ConfigFileFullPath())
			require.NoError(t, statErr)
		})
	}
}

func TestSetCachedConfig_NilParam(t *testing.T) {
	ks := NewKubescape(context.Background())
	err := ks.SetCachedConfig(nil)
	assert.Error(t, err)
	assert.Equal(t, "uninitialized set parameters", err.Error())
}

func TestViewCachedConfig_NilParam(t *testing.T) {
	isolateCachedConfigTest(t)

	originalConnected := k8sinterface.IsConnectedToCluster()
	k8sinterface.SetConnectedToCluster(false)
	t.Cleanup(func() { k8sinterface.SetConnectedToCluster(originalConnected) })

	originalKubernetesAPIFunc := kubernetesAPIFunc
	kubernetesAPIFunc = func() *k8sinterface.KubernetesApi { return nil }
	t.Cleanup(func() { kubernetesAPIFunc = originalKubernetesAPIFunc })

	ks := NewKubescape(context.Background())
	assert.NotPanics(t, func() {
		err := ks.ViewCachedConfig(nil)
		assert.NoError(t, err)
	})
}

func TestViewCachedConfig_EmptyTextSaysNothingIsSet(t *testing.T) {
	isolateCachedConfigTest(t)

	originalConnected := k8sinterface.IsConnectedToCluster()
	k8sinterface.SetConnectedToCluster(false)
	t.Cleanup(func() { k8sinterface.SetConnectedToCluster(originalConnected) })

	originalKubernetesAPIFunc := kubernetesAPIFunc
	kubernetesAPIFunc = func() *k8sinterface.KubernetesApi { return nil }
	t.Cleanup(func() { kubernetesAPIFunc = originalKubernetesAPIFunc })

	ks := NewKubescape(context.Background())

	t.Run("text says nothing is set", func(t *testing.T) {
		var output bytes.Buffer
		require.NoError(t, ks.ViewCachedConfig(&metav1.ViewConfig{Writer: &output}))
		assert.Equal(t, emptyCachedConfigMessage+"\n", output.String())
	})

	t.Run("json stays an empty object", func(t *testing.T) {
		var output bytes.Buffer
		require.NoError(t, ks.ViewCachedConfig(&metav1.ViewConfig{OutputFormat: "json", Writer: &output}))
		assert.NotContains(t, output.String(), emptyCachedConfigMessage)
		var rendered map[string]string
		require.NoError(t, json.Unmarshal(output.Bytes(), &rendered))
		assert.Empty(t, rendered)
	})

	t.Run("include-empty lists the keys instead", func(t *testing.T) {
		var output bytes.Buffer
		require.NoError(t, ks.ViewCachedConfig(&metav1.ViewConfig{IncludeEmpty: true, Writer: &output}))
		assert.NotContains(t, output.String(), emptyCachedConfigMessage)
		assert.Contains(t, output.String(), "clusterName")
	})

	t.Run("a set value is printed as before", func(t *testing.T) {
		require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{ClusterName: "dev"}))
		var output bytes.Buffer
		require.NoError(t, ks.ViewCachedConfig(&metav1.ViewConfig{Writer: &output}))
		assert.Equal(t, "clusterName: dev\n", output.String())
	})
}

func TestCachedConfigUpdatesRefuseAnUnreadableFile(t *testing.T) {
	const unreadable = `{"accountID":"11111111-2222-3333-4444-555555555555","accessKey":"keep-me",}`

	updates := map[string]func(ks *Kubescape) error{
		"set": func(ks *Kubescape) error { return ks.SetCachedConfig(&metav1.SetConfig{ClusterName: "other"}) },
		"delete": func(ks *Kubescape) error {
			return ks.DeleteCachedConfig(&metav1.DeleteConfig{Keys: []string{"clusterName"}})
		},
	}
	for name, update := range updates {
		t.Run(name, func(t *testing.T) {
			isolateCachedConfigTest(t)
			path := cautils.ConfigFileFullPath()
			require.NoError(t, os.WriteFile(path, []byte(unreadable), 0o600))

			err := update(NewKubescape(context.Background()))

			require.ErrorIs(t, err, cautils.ErrCachedConfigUnreadable)
			assert.Contains(t, err.Error(), path)
			got, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			assert.Equal(t, unreadable, string(got), "the file must be left as it was")
		})
	}

	t.Run("delete everything still removes the file", func(t *testing.T) {
		isolateCachedConfigTest(t)
		path := cautils.ConfigFileFullPath()
		require.NoError(t, os.WriteFile(path, []byte(unreadable), 0o600))

		require.NoError(t, NewKubescape(context.Background()).DeleteCachedConfig(&metav1.DeleteConfig{}))
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("a readable file is still updated", func(t *testing.T) {
		isolateCachedConfigTest(t)
		ks := NewKubescape(context.Background())
		require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{Account: "test-account"}))
		require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{ClusterName: "other"}))

		got := readPersistedConfig(t)
		assert.Equal(t, "test-account", got.AccountID)
		assert.Equal(t, "other", got.ClusterName)
	})
}

func TestDeleteCachedConfig_ReportsRemovalOnlyAfterPersist(t *testing.T) {
	const warning = "was removed"
	const accountID = "test-account"
	const accessKey = "synthetic-key"

	for _, tc := range []struct {
		name       string
		keys       []string
		blockWrite bool
	}{
		{name: "invalid mixed keys", keys: []string{"accountID", "invalid_key"}},
		{name: "failed write", keys: []string{"accountID"}, blockWrite: true},
		{name: "successful write", keys: []string{"accountID"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCachedConfigTest(t)
			ks := NewKubescape(context.Background())
			require.NoError(t, ks.SetCachedConfig(&metav1.SetConfig{Account: accountID, AccessKey: accessKey}))
			originalLogger := logger.L().LoggerName()
			originalLevel := logger.L().GetLevel()
			originalWriter := logger.L().GetWriter()
			logger.InitLogger(prettylogger.LoggerName)
			t.Cleanup(func() {
				logger.InitLogger(originalLogger)
				_ = logger.L().SetLevel(originalLevel)
				logger.L().SetWriter(originalWriter)
			})
			require.NoError(t, logger.L().SetLevel(helpers.WarningLevel.String()))
			logFile, err := os.CreateTemp(t.TempDir(), "delete-warning")
			require.NoError(t, err)
			t.Cleanup(func() { _ = logFile.Close() })
			logger.L().SetWriter(logFile)

			if tc.blockWrite {
				// Block an atomic rename after loading the original config.
				// A directory at the destination fails even when run as root.
				tenant := cautils.NewLocalConfigFromCache()
				blockedStore := t.TempDir()
				err = deleteCachedConfigKeys(tenant.GetConfigObj(), tc.keys, func() error {
					originalStore := getter.DefaultLocalStore
					getter.DefaultLocalStore = blockedStore
					defer func() { getter.DefaultLocalStore = originalStore }()
					require.NoError(t, os.Mkdir(cautils.ConfigFileFullPath(), 0o700))
					return tenant.UpdateCachedConfig()
				})
				var linkErr *os.LinkError
				require.ErrorAs(t, err, &linkErr)
				require.Equal(t, "rename", linkErr.Op)
			} else {
				err = ks.DeleteCachedConfig(&metav1.DeleteConfig{Keys: tc.keys})
			}
			got, readErr := os.ReadFile(logFile.Name())
			require.NoError(t, readErr)
			persisted := readPersistedConfig(t)
			switch tc.name {
			case "successful write":
				require.NoError(t, err)
				require.Contains(t, string(got), warning)
				require.Empty(t, persisted.AccountID)
				require.Empty(t, persisted.AccessKey)
			default:
				require.Error(t, err)
				require.NotContains(t, string(got), warning)
				require.Equal(t, accountID, persisted.AccountID)
				require.Equal(t, accessKey, persisted.AccessKey)
			}
		})
	}
}

func TestDeleteCachedConfigKeysDoesNotMutateOnUnknownKey(t *testing.T) {
	configObj := &cautils.ConfigObj{
		AccountID:           "11111111-1111-1111-1111-111111111111",
		AccessKey:           "secret-key",
		ClusterName:         "my-cluster",
		ExplicitClusterName: true,
		CloudAPIURL:         "https://api.example.com",
		CloudReportURL:      "https://report.example.com",
	}
	original := *configObj
	persistCalled := false

	err := deleteCachedConfigKeys(configObj, []string{"accountID", "clusterName", "unknownKey"}, func() error {
		persistCalled = true
		return nil
	})

	require.EqualError(t, err, "unknown key: unknownKey")
	require.False(t, persistCalled)
	require.Equal(t, original, *configObj)
}

func TestValidateCachedConfig(t *testing.T) {
	const (
		validConfig     = `{"accountID":"11111111-2222-3333-4444-555555555555","accessKey":"synthetic-key","cloudAPIURL":"https://api.example.com","cloudReportURL":"https://report.example.com"}`
		malformedConfig = `{"accountID":"11111111-2222-3333-4444-555555555555","accessKey":"keep-me",}`
		invalidIDConfig = `{"accountID":"not-a-uuid"}`
		validAccountID  = "11111111-2222-3333-4444-555555555555"
		validAccessKey  = "synthetic-key"
		validAPIURL     = "https://api.example.com"
		validReportURL  = "https://report.example.com"
	)

	newDisconnectedKS := func(t *testing.T) *Kubescape {
		t.Helper()
		isolateCachedConfigTest(t)
		t.Setenv("NO_COLOR", "1")

		originalConnected := k8sinterface.IsConnectedToCluster()
		k8sinterface.SetConnectedToCluster(false)
		t.Cleanup(func() { k8sinterface.SetConnectedToCluster(originalConnected) })

		return NewKubescape(context.Background())
	}

	t.Run("valid config passes across formats and preserves file", func(t *testing.T) {
		for _, tc := range []struct {
			format string
			want   string
		}{
			{format: "text", want: "valid: true\nprofile: cloud\n"},
			{format: "json", want: "{\n  \"valid\": true,\n  \"profile\": \"cloud\",\n  \"checks\": []\n}"},
			{format: "yaml", want: "valid: true\nprofile: cloud\nchecks: []\n"},
		} {
			t.Run(tc.format, func(t *testing.T) {
				ks := newDisconnectedKS(t)
				path := cautils.ConfigFileFullPath()
				require.NoError(t, os.WriteFile(path, []byte(validConfig), 0o600))

				var output bytes.Buffer
				err := ks.ValidateCachedConfig(&metav1.ValidateConfig{
					Writer:  &output,
					Format:  tc.format,
					Profile: string(cautils.ConfigValidationProfileCloud),
				})
				require.NoError(t, err)
				assert.Equal(t, tc.want, output.String())
				assert.NotContains(t, output.String(), validAccessKey)

				got, readErr := os.ReadFile(path)
				require.NoError(t, readErr)
				assert.Equal(t, validConfig, string(got))
			})
		}
	})

	t.Run("missing config retains profile behavior and env precedence", func(t *testing.T) {
		t.Run("offline succeeds", func(t *testing.T) {
			ks := newDisconnectedKS(t)
			var output bytes.Buffer
			err := ks.ValidateCachedConfig(&metav1.ValidateConfig{
				Writer:  &output,
				Format:  "text",
				Profile: string(cautils.ConfigValidationProfileOffline),
			})
			require.NoError(t, err)
			assert.Equal(t, "valid: true\nprofile: offline\n", output.String())
		})

		t.Run("cloud reports missing required fields", func(t *testing.T) {
			ks := newDisconnectedKS(t)
			var output bytes.Buffer
			err := ks.ValidateCachedConfig(&metav1.ValidateConfig{
				Writer:  &output,
				Format:  "text",
				Profile: string(cautils.ConfigValidationProfileCloud),
			})
			require.ErrorIs(t, err, ErrInvalidCachedConfig)
			assert.Contains(t, output.String(), "valid: false\nprofile: cloud\n")
			assert.Contains(t, output.String(), "accountID: missing")
		})

		t.Run("cloud still honors env vars when file is absent", func(t *testing.T) {
			ks := newDisconnectedKS(t)
			t.Setenv(cautils.AccountIdEnvVar, validAccountID)
			t.Setenv(cautils.AccessKeyEnvVar, validAccessKey)
			t.Setenv(cautils.CloudApiUrlEnvVar, validAPIURL)
			t.Setenv(cautils.CloudReportUrlEnvVar, validReportURL)

			var output bytes.Buffer
			err := ks.ValidateCachedConfig(&metav1.ValidateConfig{
				Writer:  &output,
				Format:  "text",
				Profile: string(cautils.ConfigValidationProfileCloud),
			})
			require.NoError(t, err)
			assert.Equal(t, "valid: true\nprofile: cloud\n", output.String())
		})
	})

	t.Run("readable invalid config reports ErrInvalidCachedConfig", func(t *testing.T) {
		ks := newDisconnectedKS(t)
		path := cautils.ConfigFileFullPath()
		require.NoError(t, os.WriteFile(path, []byte(invalidIDConfig), 0o600))

		var output bytes.Buffer
		err := ks.ValidateCachedConfig(&metav1.ValidateConfig{
			Writer:  &output,
			Format:  "text",
			Profile: string(cautils.ConfigValidationProfileOffline),
		})
		require.ErrorIs(t, err, ErrInvalidCachedConfig)
		assert.Contains(t, output.String(), "valid: false\nprofile: offline\n")
		assert.Contains(t, output.String(), "accountID: invalid")

		got, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		assert.Equal(t, invalidIDConfig, string(got))
	})

	t.Run("malformed config returns ErrCachedConfigUnreadable and leaves file unchanged", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			profile cautils.ConfigValidationProfile
			format  string
			withEnv bool
		}{
			{name: "offline text", profile: cautils.ConfigValidationProfileOffline, format: "text"},
			{name: "offline json", profile: cautils.ConfigValidationProfileOffline, format: "json"},
			{name: "cloud text", profile: cautils.ConfigValidationProfileCloud, format: "text"},
			{name: "cloud text with valid env vars", profile: cautils.ConfigValidationProfileCloud, format: "text", withEnv: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ks := newDisconnectedKS(t)
				if tc.withEnv {
					t.Setenv(cautils.AccountIdEnvVar, validAccountID)
					t.Setenv(cautils.AccessKeyEnvVar, validAccessKey)
					t.Setenv(cautils.CloudApiUrlEnvVar, validAPIURL)
					t.Setenv(cautils.CloudReportUrlEnvVar, validReportURL)
				}
				path := cautils.ConfigFileFullPath()
				require.NoError(t, os.WriteFile(path, []byte(malformedConfig), 0o600))

				var output bytes.Buffer
				err := ks.ValidateCachedConfig(&metav1.ValidateConfig{
					Writer:  &output,
					Format:  tc.format,
					Profile: string(tc.profile),
				})
				t.Logf("err=%v output=%q", err, output.String())
				require.ErrorIs(t, err, cautils.ErrCachedConfigUnreadable)
				assert.Contains(t, err.Error(), path)
				assert.Empty(t, output.String())
				assert.NotContains(t, err.Error(), "keep-me")

				got, readErr := os.ReadFile(path)
				require.NoError(t, readErr)
				assert.Equal(t, malformedConfig, string(got))
			})
		}
	})
}

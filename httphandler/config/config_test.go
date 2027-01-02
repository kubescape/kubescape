package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Loads configuration from file successfully
func TestLoadConfigFromFileSuccessfully(t *testing.T) {
	// Set up test data
	path := "/path/to/config"
	expectedConfig := Config{
		Namespace:             "",
		ClusterName:           "",
		ContinuousPostureScan: false,
	}

	// Call the function under test
	config, err := LoadConfig(path)

	// Check the result
	assert.Equal(t, expectedConfig, config)
	assert.NotNil(t, err)
}

func TestLoadConfig_RejectsOversizedFile(t *testing.T) {
	t.Setenv(filesizelimit.MaxFileSizeEnvVar, "64")
	dir := t.TempDir()
	payload := `{"namespace":"default","clusterName":"` + strings.Repeat("a", 80) + `","continuousPostureScan":true}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(payload), 0o600))

	cfg, err := LoadConfig(dir)
	require.ErrorIs(t, err, ErrConfigTooLarge)
	require.Equal(t, Config{}, cfg)
}

func unsetConfigEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"NAMESPACE", "CLUSTERNAME", "CONTINUOUSPOSTURESCAN"} {
		if orig, ok := os.LookupEnv(key); ok {
			t.Cleanup(func() { _ = os.Setenv(key, orig) })
			require.NoError(t, os.Unsetenv(key))
		} else {
			t.Cleanup(func() { _ = os.Unsetenv(key) })
		}
	}
}

func TestLoadConfig_LoadsValidAndRejectsNonRegular(t *testing.T) {
	t.Run("loads valid file within limit", func(t *testing.T) {
		unsetConfigEnv(t)
		payload := `{"namespace":"prod","clusterName":"my-cluster","continuousPostureScan":true}`
		t.Setenv(filesizelimit.MaxFileSizeEnvVar, "1024")
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(payload), 0o600))

		cfg, err := LoadConfig(dir)
		require.NoError(t, err)
		require.Equal(t, Config{
			Namespace:             "prod",
			ClusterName:           "my-cluster",
			ContinuousPostureScan: true,
		}, cfg)
	})

	t.Run("applies environment overrides with AutomaticEnv", func(t *testing.T) {
		unsetConfigEnv(t)
		payload := `{"namespace":"prod","clusterName":"my-cluster","continuousPostureScan":false}`
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(payload), 0o600))
		t.Setenv("NAMESPACE", "env-ns")

		cfg, err := LoadConfig(dir)
		require.NoError(t, err)
		require.Equal(t, "env-ns", cfg.Namespace)
		require.Equal(t, "my-cluster", cfg.ClusterName)
	})

	t.Run("rejects directory named clusterData.json", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, "clusterData.json"), 0o700))

		cfg, err := LoadConfig(dir)
		require.ErrorIs(t, err, ErrConfigNotRegular)
		require.Equal(t, Config{}, cfg)
	})

	t.Run("preserves symlink parent traversal", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		unsetConfigEnv(t)
		root := t.TempDir()
		cfgDir := filepath.Join(root, "cfg")
		secretsDir := filepath.Join(root, "secrets")
		currentDir := filepath.Join(secretsDir, "current")
		require.NoError(t, os.MkdirAll(cfgDir, 0o700))
		require.NoError(t, os.MkdirAll(currentDir, 0o700))

		payload := `{"namespace":"ns1","clusterName":"c1","continuousPostureScan":false}`
		require.NoError(t, os.WriteFile(filepath.Join(secretsDir, "clusterData.json"), []byte(payload), 0o600))
		linkDir := filepath.Join(cfgDir, "link")
		require.NoError(t, os.Symlink(currentDir, linkDir))

		cfg, err := LoadConfig(linkDir + string(os.PathSeparator) + "..")
		require.NoError(t, err)
		require.Equal(t, Config{Namespace: "ns1", ClusterName: "c1"}, cfg)
	})
}

func TestLoadConfig_EnvOverrides(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		env     map[string]string
		want    Config
		wantErr bool
	}{
		{
			name:    "empty json with all env vars set",
			payload: `{}`,
			env: map[string]string{
				"NAMESPACE":             "env-ns",
				"CLUSTERNAME":           "env-cluster",
				"CONTINUOUSPOSTURESCAN": "true",
			},
			want: Config{
				Namespace:             "env-ns",
				ClusterName:           "env-cluster",
				ContinuousPostureScan: true,
			},
		},
		{
			name:    "partial json preserves file value and fills omitted keys from env",
			payload: `{"namespace":"prod"}`,
			env: map[string]string{
				"CLUSTERNAME":           "env-cluster",
				"CONTINUOUSPOSTURESCAN": "true",
			},
			want: Config{
				Namespace:             "prod",
				ClusterName:           "env-cluster",
				ContinuousPostureScan: true,
			},
		},
		{
			name:    "empty json with all env vars unset returns zero value",
			payload: `{}`,
			want:    Config{},
		},
		{
			name:    "env vars override present json values for all keys",
			payload: `{"namespace":"prod","clusterName":"my-cluster","continuousPostureScan":false}`,
			env: map[string]string{
				"NAMESPACE":             "env-ns",
				"CLUSTERNAME":           "env-cluster",
				"CONTINUOUSPOSTURESCAN": "true",
			},
			want: Config{
				Namespace:             "env-ns",
				ClusterName:           "env-cluster",
				ContinuousPostureScan: true,
			},
		},
		{
			name:    "invalid boolean env var on empty json returns error",
			payload: `{}`,
			env: map[string]string{
				"CONTINUOUSPOSTURESCAN": "not-a-bool",
			},
			wantErr: true,
		},
		{
			name:    "empty env vars fall back to json values",
			payload: `{"namespace":"prod","clusterName":"my-cluster","continuousPostureScan":true}`,
			env: map[string]string{
				"NAMESPACE":             "",
				"CLUSTERNAME":           "",
				"CONTINUOUSPOSTURESCAN": "",
			},
			want: Config{
				Namespace:             "prod",
				ClusterName:           "my-cluster",
				ContinuousPostureScan: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unsetConfigEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(tt.payload), 0o600))

			cfg, err := LoadConfig(dir)
			if tt.wantErr {
				require.Error(t, err)
				require.Equal(t, Config{}, cfg)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, cfg)
		})
	}
}

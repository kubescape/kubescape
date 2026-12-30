package core

import (
	"bytes"
	"context"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestViewCachedConfig_EmptyFormatNormalization(t *testing.T) {
	isolateCachedConfigTest(t)

	originalConnected := k8sinterface.IsConnectedToCluster()
	k8sinterface.SetConnectedToCluster(false)
	t.Cleanup(func() {
		k8sinterface.SetConnectedToCluster(originalConnected)
	})

	originalKubernetesAPIFunc := kubernetesAPIFunc
	kubernetesAPIFunc = func() *k8sinterface.KubernetesApi {
		return nil
	}
	t.Cleanup(func() {
		kubernetesAPIFunc = originalKubernetesAPIFunc
	})

	ks := NewKubescape(context.Background())

	tests := []struct {
		name   string
		format string
		want   string
	}{
		{"text", "text", emptyCachedConfigMessage + "\n"},
		{"default", "", emptyCachedConfigMessage + "\n"},
		{"mixed_case", "Text", emptyCachedConfigMessage + "\n"},
		{"uppercase", "TEXT", emptyCachedConfigMessage + "\n"},
		{"padded", " text ", emptyCachedConfigMessage + "\n"},
		{"padded_mixed_case", "\tTeXt \n", emptyCachedConfigMessage + "\n"},
		{"whitespace_only", "   ", emptyCachedConfigMessage + "\n"},
		{"tabs_only", "\t\n", emptyCachedConfigMessage + "\n"},
		{"json", "json", "{}"},
		{"normalized_json", " JSON ", "{}"},
		{"yaml", "yaml", "{}\n"},
		{"normalized_yaml", " YAML ", "{}\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer

			require.NoError(t, ks.ViewCachedConfig(&metav1.ViewConfig{
				OutputFormat: tt.format,
				Writer:       &output,
			}))

			t.Logf("format=%q output=%q", tt.format, output.String())
			assert.Equal(t, tt.want, output.String())
		})
	}
}

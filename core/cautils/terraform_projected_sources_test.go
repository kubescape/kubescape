package cautils

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/kubescape/go-logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

const projectedSourcesTerraform = `
resource "kubernetes_pod_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    container {
      name  = "web"
      image = "nginx:1.27.2"
      volume_mount {
        name       = "all-in-one"
        mount_path = "/projected"
      }
    }
    volume {
      name = "all-in-one"
      projected {
        default_mode = "0440"
        sources {
          config_map {
            name = "app-config"
          }
          config_map {
            name = "feature-flags"
          }
          secret {
            name = "db-credentials"
          }
          service_account_token {
            audience           = "vault"
            expiration_seconds = 3600
            path               = "vault-token"
          }
        }
        sources {
          downward_api {
            items {
              path = "labels"
              field_ref {
                field_path = "metadata.labels"
              }
            }
          }
          dynamic "secret" {
            for_each = ["tls-a", "tls-b"]
            content {
              name = secret.value
            }
          }
        }
      }
    }
  }
}
`

// describeProjection lists the sources set in one projection.
func describeProjection(p corev1.VolumeProjection) string {
	var set []string
	if p.Secret != nil {
		set = append(set, "secret "+p.Secret.Name)
	}
	if p.ConfigMap != nil {
		set = append(set, "configMap "+p.ConfigMap.Name)
	}
	if p.DownwardAPI != nil {
		set = append(set, fmt.Sprintf("downwardAPI with %d items", len(p.DownwardAPI.Items)))
	}
	if p.ServiceAccountToken != nil {
		set = append(set, "serviceAccountToken "+p.ServiceAccountToken.Path)
	}
	return strings.Join(set, " and ")
}

// A sources block of a projected volume can hold several sources, and the
// provider sends each one as its own VolumeProjection: secrets first, then
// config maps, downward API and service account tokens.
func TestExtractTypedResourcesProjectedVolumeSources(t *testing.T) {
	manifests, errs := extractTypedResources(parseTypedHCL(t, projectedSourcesTerraform), &hcl.EvalContext{})
	require.Empty(t, errs)
	require.Len(t, manifests, 1)

	data, err := json.Marshal(manifests[0])
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var pod corev1.Pod
	require.NoError(t, dec.Decode(&pod), "the Pod does not decode into the Kubernetes type")

	require.Len(t, pod.Spec.Volumes, 1)
	projected := pod.Spec.Volumes[0].Projected
	require.NotNil(t, projected)
	require.NotNil(t, projected.DefaultMode)
	assert.Equal(t, int32(0o440), *projected.DefaultMode)

	var got []string
	for _, source := range projected.Sources {
		got = append(got, describeProjection(source))
	}
	assert.Equal(t, []string{
		"secret db-credentials",
		"configMap app-config",
		"configMap feature-flags",
		"serviceAccountToken vault-token",
		"secret tls-a",
		"secret tls-b",
		"downwardAPI with 1 items",
	}, got)

	token := projected.Sources[3].ServiceAccountToken
	assert.Equal(t, "vault", token.Audience)
	require.NotNil(t, token.ExpirationSeconds)
	assert.Equal(t, int64(3600), *token.ExpirationSeconds)
	assert.Equal(t, "metadata.labels", projected.Sources[6].DownwardAPI.Items[0].FieldRef.FieldPath)
}

// A source type the provider doesn't have yet, here Kubernetes'
// clusterTrustBundle, still gets its own entry, after the known ones.
func TestExtractTypedResourcesProjectedVolumeOtherSources(t *testing.T) {
	manifests, errs := extractTypedResources(parseTypedHCL(t, `
resource "kubernetes_pod_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    container {
      name  = "web"
      image = "nginx:1.27.2"
    }
    volume {
      name = "certs"
      projected {
        sources {
          cluster_trust_bundle {
            signer_name = "example.com/internal-ca"
            path        = "ca.pem"
          }
          config_map {
            name = "app-config"
          }
        }
      }
    }
  }
}
`), &hcl.EvalContext{})
	require.Empty(t, errs)
	require.Len(t, manifests, 1)

	data, err := json.Marshal(manifests[0])
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var pod corev1.Pod
	require.NoError(t, dec.Decode(&pod), "the Pod does not decode into the Kubernetes type")

	require.Len(t, pod.Spec.Volumes, 1)
	sources := pod.Spec.Volumes[0].Projected.Sources
	require.Len(t, sources, 2)
	assert.Equal(t, "configMap app-config", describeProjection(sources[0]))
	bundle := sources[1].ClusterTrustBundle
	require.NotNil(t, bundle)
	require.NotNil(t, bundle.SignerName)
	assert.Equal(t, "example.com/internal-ca", *bundle.SignerName)
	assert.Equal(t, "ca.pem", bundle.Path)
}

// Each projection keeps the source position of the block it came from.
func TestTerraformDirectory_ProjectedSourceLocations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "main.tf")
	require.NoError(t, os.WriteFile(path, []byte(`resource "kubernetes_pod_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    container {
      name  = "web"
      image = "nginx:1.27.2"
    }
    volume {
      name = "all-in-one"
      projected {
        sources {
          config_map {
            name = "app-config"
          }
          secret {
            name = "db-credentials"
          }
          config_map {
            name = "feature-flags"
          }
        }
      }
    }
  }
}
`), 0o600))

	td := NewTerraformDirectory(dir)
	workloads, errs := td.GetWorkloads(dir)
	require.Empty(t, errs)
	require.Len(t, workloads[path], 1)
	lw, ok := workloads[path][0].(interface{ GetPath() string })
	require.True(t, ok)
	location, ok := td.SourceLocations()[lw.GetPath()]
	require.True(t, ok)

	for field, want := range map[string]SourceLocation{
		"spec.volumes[0].projected.sources[0].secret.name":    {Line: 18, Column: 13},
		"spec.volumes[0].projected.sources[1].configMap.name": {Line: 15, Column: 13},
		"spec.volumes[0].projected.sources[2].configMap":      {Line: 20, Column: 11},
		"spec.volumes[0].projected.sources[2].configMap.name": {Line: 21, Column: 13},
	} {
		got, ok := location.Field(field)
		require.True(t, ok, "no source location for %s", field)
		got.tree = nil
		assert.Equal(t, want, got, field)
	}
	_, ok = location.Field("spec.volumes[0].projected.sources[3]")
	assert.False(t, ok)
}

// The provider has no attributes in a sources block. One written there is
// reported, and the sources beside it are still scanned.
func TestExtractTypedResourcesProjectedSourcesAttribute(t *testing.T) {
	originalWriter := logger.L().GetWriter()
	out, err := os.CreateTemp(t.TempDir(), "log")
	require.NoError(t, err)
	logger.L().SetWriter(out)
	defer func() {
		logger.L().SetWriter(originalWriter)
		_ = out.Close()
	}()

	manifests, errs := extractTypedResources(parseTypedHCL(t, `
resource "kubernetes_pod_v1" "web" {
  count = 2
  spec {
    volume {
      name = "all"
      projected {
        sources {
          optional    = true
          secret_name = "db"
          config_map {
            name = "app-config"
          }
        }
      }
    }
  }
}
`), &hcl.EvalContext{})
	require.Empty(t, errs)
	require.Len(t, manifests, 2)

	data, err := json.Marshal(manifests[0])
	require.NoError(t, err)
	assert.Contains(t, string(data), `"sources":[{"configMap":{"name":"app-config"}}]`)

	logged, err := os.ReadFile(out.Name())
	require.NoError(t, err)
	for _, name := range []string{"optional", "secret_name"} {
		warning := fmt.Sprintf("kubernetes_pod_v1.web.spec.volume.projected.sources: attribute %q is not supported", name)
		assert.Equal(t, 1, strings.Count(string(logged), warning), "both instances come from one line")
	}
	for _, line := range []string{":9)", ":10)"} {
		assert.Contains(t, string(logged), line)
	}
}

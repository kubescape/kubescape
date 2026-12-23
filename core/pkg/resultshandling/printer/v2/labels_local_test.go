package printer

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/stretchr/testify/assert"
)

// Scans of files, Helm charts and Kustomize directories hold their resources as
// LocalWorkloads, which do not implement IBasicWorkload. --labels-to-copy must
// still copy their labels.
func TestExtractResourceLabels_LocalWorkload(t *testing.T) {
	object := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "shop",
			"namespace": "default",
			"labels":    map[string]any{"app": "shop", "team": "payments", "tier": "web"},
		},
	}
	local := localworkload.NewLocalWorkload(object)
	_, isBasicWorkload := any(local).(workloadinterface.IBasicWorkload)
	t.Logf("LocalWorkload implements IBasicWorkload: %v", isBasicWorkload)

	labelsToCopy := []string{"app", "team"}
	want := map[string]string{"app": "shop", "team": "payments"}

	// The JSON printer reads each resource's labels with this function.
	got := extractResourceLabelsForResource(local, labelsToCopy)
	t.Logf("labels of a LocalWorkload: %v", got)
	assert.Equal(t, want, got)

	// The YAML, CSV and programmatic outputs read them from the catalog.
	catalog := cautils.NewMapResourceCatalog(map[string]workloadinterface.IMetadata{"local-1": local})
	assert.Equal(t, map[string]map[string]string{"local-1": want}, extractResourceLabelsFromCatalog(catalog, labelsToCopy))

	// A resource without labels still gets none.
	unlabelled := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "cfg", "namespace": "default"},
	})
	assert.Empty(t, extractResourceLabelsForResource(unlabelled, labelsToCopy))
}

package anonymizer

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A copied label is usually repeated in the pod template of a workload, and
// the report includes the resource object, so both copies must be transformed,
// to the same pseudonym. A Pod has its labels only in metadata, which must be
// transformed once.
func TestTransformResourceLabels_PodTemplates(t *testing.T) {
	cases := []struct {
		name         string
		object       map[string]any
		templatePath []string
	}{
		{
			name: "Deployment",
			object: map[string]any{
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata":   map[string]any{"name": "shop", "labels": map[string]any{"team": "payments", "tier": "web"}},
				"spec": map[string]any{"template": map[string]any{
					"metadata": map[string]any{"labels": map[string]any{"team": "payments", "tier": "web"}},
				}},
			},
			templatePath: []string{"spec", "template", "metadata", "labels"},
		},
		{
			name: "CronJob",
			object: map[string]any{
				"apiVersion": "batch/v1",
				"kind":       "CronJob",
				"metadata":   map[string]any{"name": "report", "labels": map[string]any{"team": "payments"}},
				"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{
					"metadata": map[string]any{"labels": map[string]any{"team": "payments", "tier": "web"}},
				}}}},
			},
			templatePath: []string{"spec", "jobTemplate", "spec", "template", "metadata", "labels"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			workload := workloadinterface.NewWorkloadObj(c.object)
			transformer := NewMappingTransformer()
			require.NoError(t, transformResourceLabels(workload, []string{"team"}, transformer))

			team := workload.GetLabels()["team"]
			v, ok := workloadinterface.InspectWorkload(c.object, c.templatePath...)
			require.True(t, ok)
			templateLabels := v.(map[string]any)
			t.Logf("%s: metadata team=%s, pod template team=%v tier=%v", c.name, team, templateLabels["team"], templateLabels["tier"])

			assert.Contains(t, team, "lbl-")
			assert.Equal(t, team, templateLabels["team"], "both copies get the same pseudonym")
			assert.Equal(t, "web", templateLabels["tier"], "labels that are not copied are left alone")
		})
	}

	t.Run("Pod", func(t *testing.T) {
		pod := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata":   map[string]any{"name": "web", "labels": map[string]any{"team": "payments"}},
		})
		transformer := NewMappingTransformer()
		require.NoError(t, transformResourceLabels(pod, []string{"team"}, transformer))
		want, err := transformValue(NewMappingTransformer(), "lbl", "payments")
		require.NoError(t, err)
		assert.Equal(t, want, pod.GetLabels()["team"], "a Pod's label is transformed exactly once")
	})
}

package opaprocessor

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// A PodTemplate keeps its pod spec at template.spec, not spec.template.spec,
// and it reaches the report through podtemplate-in-default-namespace.
func podTemplateObject() map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "PodTemplate",
		"metadata": map[string]any{
			"name":      "agent",
			"namespace": "default",
			"annotations": map[string]any{
				"kubectl.kubernetes.io/last-applied-configuration": "{}",
			},
		},
		"template": map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]any{
					"db-password":       fake,
					"example.com/owner": "team-a",
				},
			},
			"spec": map[string]any{
				"initContainers": []any{map[string]any{
					"name":  "init",
					"image": "busybox",
					"env":   []any{map[string]any{"name": "SEED", "value": fake}},
				}},
				"containers": []any{map[string]any{
					"name":    "agent",
					"image":   "agent:1",
					"command": []any{"agent", "--token", fake},
					"env": []any{
						map[string]any{"name": "DB_PASSWORD", "value": fake},
						map[string]any{"name": "API_KEY", "valueFrom": map[string]any{
							"secretKeyRef": map[string]any{"name": "api", "key": "key"},
						}},
					},
				}},
				"ephemeralContainers": []any{map[string]any{
					"name":  "debug",
					"image": "busybox",
					"args":  []any{"--password=" + fake},
				}},
			},
		},
	}
}

func TestRemoveData_PodTemplate(t *testing.T) {
	w := workloadinterface.NewWorkloadObj(podTemplateObject())
	refs := removeData(w)
	obj := w.GetObject()

	data, err := json.Marshal(obj["template"])
	require.NoError(t, err)
	var template corev1.PodTemplateSpec
	require.NoError(t, json.Unmarshal(data, &template))

	require.Len(t, template.Spec.Containers, 1)
	c := template.Spec.Containers[0]
	assert.Equal(t, []string{"agent", "--token", "XXXXXX"}, c.Command)
	assert.Equal(t, []corev1.EnvVar{
		{Name: "DB_PASSWORD", Value: "XXXXXX"},
		{Name: "API_KEY", Value: "XXXXXX"},
	}, c.Env)

	require.Len(t, template.Spec.InitContainers, 1)
	assert.Equal(t, []corev1.EnvVar{{Name: "SEED", Value: "XXXXXX"}}, template.Spec.InitContainers[0].Env)

	require.Len(t, template.Spec.EphemeralContainers, 1)
	assert.Equal(t, []string{"--password=XXXXXX"}, template.Spec.EphemeralContainers[0].Args)

	assert.Equal(t, "XXXXXX", template.Annotations["db-password"])
	assert.Equal(t, "team-a", template.Annotations["example.com/owner"])
	assert.NotContains(t, w.GetAnnotations(), "kubectl.kubernetes.io/last-applied-configuration")

	// The env var names that had a reference are returned for the anonymizer.
	assert.Equal(t, map[string]map[string]struct{}{"agent": {"API_KEY": {}}}, refs)

	// Nothing is written under spec, which a PodTemplate doesn't have.
	assert.NotContains(t, obj, "spec")
}

// The paths of the kinds workloadinterface knows are unchanged.
func TestPodSpecPath(t *testing.T) {
	assert.Equal(t, []string{"template", "spec"}, podSpecPath("PodTemplate"))
	assert.Equal(t, []string{"template", "metadata"}, podMetadataPath("PodTemplate"))
	for _, kind := range []string{"Pod", "Deployment", "CronJob", "ReplicationController"} {
		assert.Equal(t, workloadinterface.PodSpec(kind), podSpecPath(kind), kind)
		assert.Equal(t, workloadinterface.PodMetadata(kind), podMetadataPath(kind), kind)
	}
}

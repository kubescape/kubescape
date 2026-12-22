package reportcrypto

import (
	"errors"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// labelValueObjects returns objects in which label(key, value) marks every
// value RewriteLabelValues must visit. The other values that are "payments"
// are not label values Kubernetes matches pods by, and must be left alone.
func labelValueObjects(label func(key, value string) string) map[string]map[string]any {
	selector := func() map[string]any {
		return map[string]any{
			"matchLabels": map[string]any{"team": label("team", "payments")},
			"matchExpressions": []any{
				map[string]any{"key": "team", "operator": "In", "values": []any{label("team", "payments"), label("team", "checkout")}},
				map[string]any{"key": "team", "operator": "NotIn", "values": []any{label("team", "batch")}},
				map[string]any{"key": "team", "operator": "Exists"},
				// Not valid for a label selector, and not label values.
				map[string]any{"key": "team", "operator": "Gt", "values": []any{"payments"}},
			},
		}
	}
	podSpec := func() map[string]any {
		return map[string]any{
			"nodeSelector": map[string]any{"team": label("team", "payments")},
			"affinity": map[string]any{
				// Node affinity terms select nodes by their labels, and their In
				// values are rewritten like any other. matchFields select by
				// object fields, not labels.
				"nodeAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{
					"nodeSelectorTerms": []any{map[string]any{
						"matchExpressions": []any{map[string]any{"key": "team", "operator": "In", "values": []any{label("team", "payments")}}},
						"matchFields":      []any{map[string]any{"key": "metadata.name", "operator": "In", "values": []any{"payments"}}},
					}},
				}},
				"podAntiAffinity": map[string]any{
					"requiredDuringSchedulingIgnoredDuringExecution": []any{
						map[string]any{"labelSelector": selector(), "namespaceSelector": selector()},
					},
					"preferredDuringSchedulingIgnoredDuringExecution": []any{
						map[string]any{"weight": float64(1), "podAffinityTerm": map[string]any{"labelSelector": selector()}},
					},
				},
			},
			"topologySpreadConstraints": []any{map[string]any{"labelSelector": selector()}},
			"containers":                []any{map[string]any{"name": "app", "env": []any{map[string]any{"name": "team", "value": "payments"}}}},
		}
	}
	metadata := func() map[string]any {
		return map[string]any{
			"name":        "payments",
			"labels":      map[string]any{"team": label("team", "payments"), "tier": label("tier", "web")},
			"annotations": map[string]any{"team": "payments"},
		}
	}
	return map[string]map[string]any{
		"Deployment": {
			"kind":     "Deployment",
			"metadata": metadata(),
			"spec": map[string]any{
				"selector": selector(),
				"template": map[string]any{"metadata": metadata(), "spec": podSpec()},
			},
		},
		"CronJob": {
			"kind":     "CronJob",
			"metadata": metadata(),
			"spec": map[string]any{"jobTemplate": map[string]any{
				"metadata": metadata(),
				"spec": map[string]any{
					"selector": selector(),
					"template": map[string]any{"metadata": metadata(), "spec": podSpec()},
				},
			}},
		},
		"PodTemplate": {
			"kind":     "PodTemplate",
			"metadata": metadata(),
			"template": map[string]any{"metadata": metadata(), "spec": podSpec()},
		},
		"ReplicationController": {
			"kind":     "ReplicationController",
			"metadata": metadata(),
			"spec": map[string]any{
				"selector": map[string]any{"team": label("team", "payments")},
				"template": map[string]any{"metadata": metadata(), "spec": podSpec()},
			},
		},
		"Service": {
			"kind":     "Service",
			"metadata": metadata(),
			"spec":     map[string]any{"selector": map[string]any{"team": label("team", "payments")}},
		},
		"NetworkPolicy": {
			"kind":     "NetworkPolicy",
			"metadata": metadata(),
			"spec": map[string]any{
				"podSelector": selector(),
				"ingress":     []any{map[string]any{"from": []any{map[string]any{"podSelector": selector(), "namespaceSelector": selector()}}}},
			},
		},
		"StorageClass": {
			"kind":     "StorageClass",
			"metadata": metadata(),
			"allowedTopologies": []any{map[string]any{"matchLabelExpressions": []any{
				map[string]any{"key": "team", "values": []any{label("team", "payments"), label("team", "checkout")}},
				map[string]any{"key": "topology.kubernetes.io/zone", "values": []any{label("topology.kubernetes.io/zone", "zone-a")}},
			}}},
		},
		// A schema describes fields: its matchLabels property is not a label map.
		"CustomResourceDefinition": {
			"kind":     "CustomResourceDefinition",
			"metadata": metadata(),
			"spec": map[string]any{"versions": []any{map[string]any{
				"name": "v1",
				"schema": map[string]any{"openAPIV3Schema": map[string]any{
					"type": "object",
					"properties": map[string]any{"spec": map[string]any{
						"type": "object",
						"properties": map[string]any{"selector": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"matchLabels": map[string]any{
									"type":                 "object",
									"description":          "payments",
									"additionalProperties": map[string]any{"type": "string"},
								},
								"matchExpressions": map[string]any{
									"type":  "array",
									"items": map[string]any{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string"}}},
								},
							},
						}},
					}},
				}},
			}}},
		},
		// Only the selector of a ReplicationController or a Service is a plain
		// label map.
		"other kind with a plain selector": {
			"kind":     "Example",
			"metadata": metadata(),
			"spec":     map[string]any{"selector": map[string]any{"team": "payments"}},
		},
	}
}

func TestRewriteLabelValues(t *testing.T) {
	plain := func(_, value string) string { return value }
	// Appending a mark to the value shows both that a value was visited and
	// that it was visited once, and the key shows it was passed with its key.
	rewritten := func(key, value string) string { return value + "<" + key + ">" }

	want := labelValueObjects(rewritten)
	for name, object := range labelValueObjects(plain) {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, RewriteLabelValues(workloadinterface.NewWorkloadObj(object), func(key, value string) (string, error) {
				return rewritten(key, value), nil
			}))
			assert.Equal(t, want[name], object)
		})
	}
}

func TestRewriteLabelValues_Errors(t *testing.T) {
	failure := errors.New("rewrite failed")
	for name, object := range labelValueObjects(func(_, value string) string { return value }) {
		err := RewriteLabelValues(workloadinterface.NewWorkloadObj(object), func(string, string) (string, error) {
			return "", failure
		})
		assert.ErrorIs(t, err, failure, name)
	}
	assert.NoError(t, RewriteLabelValues(nil, nil))
}

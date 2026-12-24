package anonymizer

import (
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deploymentWithSelector is a Deployment whose team label is repeated in its
// pod template, its matchLabels and its matchExpressions.
func deploymentWithSelector() map[string]any {
	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "shop", "labels": map[string]any{"team": "payments"}},
		"spec": map[string]any{
			"selector": map[string]any{
				"matchLabels": map[string]any{"team": "payments"},
				"matchExpressions": []any{
					map[string]any{"key": "team", "operator": "In", "values": []any{"payments", "checkout"}},
					map[string]any{"key": "team", "operator": "NotIn", "values": []any{"batch"}},
					map[string]any{"key": "tier", "operator": "In", "values": []any{"web"}},
					map[string]any{"key": "team", "operator": "Exists"},
				},
			},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"team": "payments", "tier": "web"}},
			},
		},
	}
}

func expressionValues(t *testing.T, object map[string]any, i int) []any {
	t.Helper()
	v, ok := workloadinterface.InspectMap(object, "spec", "selector", "matchExpressions")
	require.True(t, ok)
	values, _ := v.([]any)[i].(map[string]any)["values"].([]any)
	return values
}

// The values of In and NotIn expressions on a copied key are transformed with
// the template, so the hidden selector still selects the hidden template. Other
// keys and operators without values are left alone.
func TestTransformResourceLabels_SelectorExpressions(t *testing.T) {
	object := deploymentWithSelector()
	require.NoError(t, transformResourceLabels(workloadinterface.NewWorkloadObj(object), []string{"team"}, NewMappingTransformer()))

	templateTeam := workloadinterface.NewWorkloadObj(object).GetPodLabels()["team"]
	in, notIn, otherKey := expressionValues(t, object, 0), expressionValues(t, object, 1), expressionValues(t, object, 2)
	t.Logf("template team=%s; In %v; NotIn %v; tier In %v", templateTeam, in, notIn, otherKey)

	require.Contains(t, templateTeam, "lbl-")
	assert.Contains(t, in, templateTeam, "the In expression still selects the template")
	assert.Contains(t, in[1], "lbl-")
	assert.Contains(t, notIn[0], "lbl-")
	assert.Equal(t, []any{"web"}, otherKey, "expressions on other keys are left alone")
	assert.NotContains(t, workloadinterface.NewWorkloadObj(object).ToString(), "payments")
}

// A key given twice in --labels-to-copy must be transformed once: the selector
// is changed in place, so a second pass would hide it under another pseudonym,
// or encrypt the ciphertext again.
func TestTransformResourceLabels_DuplicateKeys(t *testing.T) {
	t.Run("hide", func(t *testing.T) {
		object := deploymentWithSelector()
		require.NoError(t, transformResourceLabels(workloadinterface.NewWorkloadObj(object), []string{"team", "team"}, NewMappingTransformer()))
		team := workloadinterface.NewWorkloadObj(object).GetLabels()["team"]
		v, _ := workloadinterface.InspectMap(object, "spec", "selector", "matchLabels", "team")
		assert.Equal(t, team, v, "the selector gets the same pseudonym as the labels")
		assert.Equal(t, team, expressionValues(t, object, 0)[0])
	})

	t.Run("encrypt", func(t *testing.T) {
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		object := deploymentWithSelector()
		transformer := NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek))
		require.NoError(t, transformResourceLabels(workloadinterface.NewWorkloadObj(object), []string{"team", "team"}, transformer))

		v, _ := workloadinterface.InspectMap(object, "spec", "selector", "matchLabels", "team")
		for name, value := range map[string]string{"matchLabels": v.(string), "matchExpressions": expressionValues(t, object, 0)[0].(string)} {
			plain, err := reportcrypto.UnboundReportKey(dek).DecryptString(value)
			require.NoError(t, err, name)
			assert.Equal(t, "payments", plain, "%s is encrypted once", name)
		}
	})
}

// teamSelector is a label selector on the copied team label and the tier label,
// which is not copied.
func teamSelector() map[string]any {
	return map[string]any{
		"matchLabels":      map[string]any{"team": "payments", "tier": "web"},
		"matchExpressions": []any{map[string]any{"key": "team", "operator": "In", "values": []any{"payments"}}},
	}
}

// deploymentWithPodSelectors is a Deployment whose pod spec selects pods by
// the team label in affinity terms and topology spread constraints.
func deploymentWithPodSelectors() map[string]any {
	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "shop", "labels": map[string]any{"team": "payments", "tier": "web"}},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]any{"team": "payments"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"team": "payments", "tier": "web"}},
				"spec": map[string]any{
					"affinity": map[string]any{
						"podAffinity": map[string]any{
							"requiredDuringSchedulingIgnoredDuringExecution": []any{
								map[string]any{"labelSelector": teamSelector(), "topologyKey": "kubernetes.io/hostname"},
							},
						},
						"podAntiAffinity": map[string]any{
							"requiredDuringSchedulingIgnoredDuringExecution": []any{
								map[string]any{"labelSelector": teamSelector(), "topologyKey": "kubernetes.io/hostname"},
							},
							"preferredDuringSchedulingIgnoredDuringExecution": []any{
								map[string]any{"weight": float64(100), "podAffinityTerm": map[string]any{
									"labelSelector": teamSelector(), "topologyKey": "topology.kubernetes.io/zone",
								}},
							},
						},
					},
					"topologySpreadConstraints": []any{
						map[string]any{"maxSkew": float64(1), "topologyKey": "topology.kubernetes.io/zone", "labelSelector": teamSelector()},
					},
				},
			},
		},
	}
}

// The pod spec of a workload, a Service and a NetworkPolicy select pods by
// their labels, so a copied value there must be transformed too, to the same
// pseudonym as in the pod template so that they still select it under --hide,
// and --encrypt must be reversible.
func TestTransformResourceLabels_LabelSelectors(t *testing.T) {
	podSelectors := []string{
		"spec.template.spec.affinity.podAffinity.requiredDuringSchedulingIgnoredDuringExecution.0.labelSelector",
		"spec.template.spec.affinity.podAntiAffinity.requiredDuringSchedulingIgnoredDuringExecution.0.labelSelector",
		"spec.template.spec.affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution.0.podAffinityTerm.labelSelector",
		"spec.template.spec.topologySpreadConstraints.0.labelSelector",
	}
	cases := []struct {
		name   string
		object func() map[string]any
		// labelMaps are paths of label maps holding team and, if notCopied is
		// set, tier; expressions are paths of In expressions on team.
		labelMaps   []string
		expressions []string
		notCopied   bool
	}{
		{
			name:        "Deployment pod spec",
			object:      deploymentWithPodSelectors,
			labelMaps:   append([]string{"spec.template.metadata.labels"}, suffixed(podSelectors, ".matchLabels")...),
			expressions: suffixed(podSelectors, ".matchExpressions.0"),
			notCopied:   true,
		},
		{
			name: "Service",
			object: func() map[string]any {
				return map[string]any{
					"apiVersion": "v1",
					"kind":       "Service",
					"metadata":   map[string]any{"name": "shop", "labels": map[string]any{"team": "payments"}},
					"spec":       map[string]any{"selector": map[string]any{"team": "payments", "tier": "web"}},
				}
			},
			labelMaps: []string{"spec.selector"},
			notCopied: true,
		},
		{
			name: "NetworkPolicy",
			object: func() map[string]any {
				return map[string]any{
					"apiVersion": "networking.k8s.io/v1",
					"kind":       "NetworkPolicy",
					"metadata":   map[string]any{"name": "shop", "labels": map[string]any{"team": "payments"}},
					"spec": map[string]any{
						"podSelector": teamSelector(),
						"ingress": []any{map[string]any{"from": []any{
							map[string]any{"podSelector": teamSelector(), "namespaceSelector": teamSelector()},
						}}},
					},
				}
			},
			labelMaps:   []string{"spec.podSelector.matchLabels", "spec.ingress.0.from.0.podSelector.matchLabels", "spec.ingress.0.from.0.namespaceSelector.matchLabels"},
			expressions: []string{"spec.podSelector.matchExpressions.0", "spec.ingress.0.from.0.podSelector.matchExpressions.0", "spec.ingress.0.from.0.namespaceSelector.matchExpressions.0"},
			notCopied:   true,
		},
	}
	for _, c := range cases {
		t.Run(c.name+" hide", func(t *testing.T) {
			object := c.object()
			workload := workloadinterface.NewWorkloadObj(object)
			require.NoError(t, transformResourceLabels(workload, []string{"team"}, NewMappingTransformer()))

			team := workload.GetLabels()["team"]
			require.Contains(t, team, "lbl-")
			for _, path := range c.labelMaps {
				labels := valueAt(t, object, path).(map[string]any)
				assert.Equal(t, team, labels["team"], "%s gets the pseudonym of the metadata label", path)
				if c.notCopied {
					assert.Equal(t, "web", labels["tier"], "%s keeps the label that is not copied", path)
				}
			}
			for _, path := range c.expressions {
				assert.Equal(t, []any{team}, valueAt(t, object, path).(map[string]any)["values"], path)
			}
			assert.NotContains(t, workload.ToString(), "payments")
		})

		t.Run(c.name+" encrypt", func(t *testing.T) {
			dek, err := reportcrypto.GenerateDEK()
			require.NoError(t, err)
			key := reportcrypto.UnboundReportKey(dek)
			object := c.object()
			workload := workloadinterface.NewWorkloadObj(object)
			require.NoError(t, transformResourceLabels(workload, []string{"team", "team"}, NewEncryptionTransformer(key)))
			assert.NotContains(t, workload.ToString(), "payments")

			require.NoError(t, reportcrypto.DecryptResourceLabels(workload, key))
			assert.Equal(t, c.object(), object, "decryption restores every label value")
		})
	}
}

func suffixed(paths []string, suffix string) []string {
	out := make([]string, len(paths))
	for i, path := range paths {
		out[i] = path + suffix
	}
	return out
}

// valueAt returns the value at a dotted path of map keys and list indexes.
func valueAt(t *testing.T, object map[string]any, path string) any {
	t.Helper()
	var node any = object
	for _, step := range strings.Split(path, ".") {
		switch v := node.(type) {
		case map[string]any:
			node = v[step]
		case []any:
			i, err := strconv.Atoi(step)
			require.NoError(t, err, path)
			require.Less(t, i, len(v), path)
			node = v[i]
		default:
			require.Failf(t, "path not found", "%s at %q", path, step)
		}
	}
	require.NotNil(t, node, path)
	return node
}

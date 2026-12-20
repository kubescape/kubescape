package anonymizer

import (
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
	v, ok := workloadinterface.InspectWorkload(object, "spec", "selector", "matchExpressions")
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
		v, _ := workloadinterface.InspectWorkload(object, "spec", "selector", "matchLabels", "team")
		assert.Equal(t, team, v, "the selector gets the same pseudonym as the labels")
		assert.Equal(t, team, expressionValues(t, object, 0)[0])
	})

	t.Run("encrypt", func(t *testing.T) {
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		object := deploymentWithSelector()
		transformer := NewEncryptionTransformer(reportcrypto.UnboundReportKey(dek))
		require.NoError(t, transformResourceLabels(workloadinterface.NewWorkloadObj(object), []string{"team", "team"}, transformer))

		v, _ := workloadinterface.InspectWorkload(object, "spec", "selector", "matchLabels", "team")
		for name, value := range map[string]string{"matchLabels": v.(string), "matchExpressions": expressionValues(t, object, 0)[0].(string)} {
			plain, err := reportcrypto.UnboundReportKey(dek).DecryptString(value)
			require.NoError(t, err, name)
			assert.Equal(t, "payments", plain, "%s is encrypted once", name)
		}
	})
}

package reportcrypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPodTemplateLabelsAndWorkloadSelector(t *testing.T) {
	labels := func() map[string]any { return map[string]any{"team": "payments"} }
	expressions := func() []any {
		return []any{map[string]any{"key": "team", "operator": "In", "values": []any{"payments"}}}
	}
	cases := []struct {
		name            string
		object          map[string]any
		wantTemplate    bool
		wantMatchLabels bool
		wantExpressions bool
	}{
		{
			name: "Deployment",
			object: map[string]any{"kind": "Deployment", "spec": map[string]any{
				"selector": map[string]any{"matchLabels": labels(), "matchExpressions": expressions()},
				"template": map[string]any{"metadata": map[string]any{"labels": labels()}},
			}},
			wantTemplate: true, wantMatchLabels: true, wantExpressions: true,
		},
		{
			name: "CronJob",
			object: map[string]any{"kind": "CronJob", "spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{
				"selector": map[string]any{"matchLabels": labels()},
				"template": map[string]any{"metadata": map[string]any{"labels": labels()}},
			}}}},
			wantTemplate: true, wantMatchLabels: true,
		},
		{
			name: "ReplicationController",
			object: map[string]any{"kind": "ReplicationController", "spec": map[string]any{
				"selector": labels(),
				"template": map[string]any{"metadata": map[string]any{"labels": labels()}},
			}},
			wantTemplate: true, wantMatchLabels: true,
		},
		{
			name: "PodTemplate",
			object: map[string]any{"kind": "PodTemplate", "template": map[string]any{
				"metadata": map[string]any{"labels": labels()},
			}},
			wantTemplate: true,
		},
		{
			name:   "Pod",
			object: map[string]any{"kind": "Pod", "metadata": map[string]any{"labels": labels()}},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			kind := c.object["kind"].(string)
			templateLabels := PodTemplateLabels(c.object, kind)
			matchLabels, matchExpressions := WorkloadSelector(c.object, kind)
			assert.Equal(t, c.wantTemplate, templateLabels != nil, "pod template labels")
			assert.Equal(t, c.wantMatchLabels, matchLabels != nil, "selector labels")
			assert.Equal(t, c.wantExpressions, matchExpressions != nil, "selector expressions")
			if templateLabels != nil {
				templateLabels["team"] = "changed"
				assert.Equal(t, "changed", PodTemplateLabels(c.object, kind)["team"], "the returned map is the object's")
			}
		})
	}
}

package opaprocessor

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func relatedPodTemplate(name string, env map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "PodTemplate",
		"metadata":   map[string]any{"name": name, "namespace": "prod"},
		"template": map[string]any{
			"spec": map[string]any{
				"containers": []any{map[string]any{"name": "app", "image": "nginx", "env": []any{env}}},
			},
		},
	}
}

// relatedEnv returns the env vars of the containers of the related object at
// index i of the vector, wherever its pod spec is.
func relatedEnv(t *testing.T, vector map[string]any, i int) []map[string]any {
	t.Helper()
	// The scrub writes typed container slices back, so read a JSON copy.
	raw, err := json.Marshal(vector)
	require.NoError(t, err)
	vector = map[string]any{}
	require.NoError(t, json.Unmarshal(raw, &vector))
	related, ok := vector[objectsenvelopes.RelatedObjectsKey].([]any)
	require.True(t, ok)
	object, ok := related[i].(map[string]any)
	require.True(t, ok)
	spec, _ := object["spec"].(map[string]any)
	if template, ok := object["template"].(map[string]any); ok {
		spec, _ = template["spec"].(map[string]any)
	}
	require.NotNil(t, spec)
	var env []map[string]any
	for _, c := range spec["containers"].([]any) {
		for _, e := range c.(map[string]any)["env"].([]any) {
			env = append(env, e.(map[string]any))
		}
	}
	return env
}

// A rule can attach several objects under relatedObjects, here two
// PodTemplates and a Pod. removeData clears their env references, and --hide
// must still anonymize each reference-backed env var name, using the names
// recorded for that related object only: the two PodTemplates both have a
// container "app" with an env var SETTING, and only the first one's is
// reference-backed.
func TestUpdateResults_ThenAnonymizerApply_AnonymizesRelatedObjectsEnvVarNames(t *testing.T) {
	refBacked := relatedPodTemplate("with-ref", map[string]any{
		"name":      "SETTING",
		"valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "creds", "key": "setting"}},
	})
	ordinary := relatedPodTemplate("ordinary", map[string]any{"name": "SETTING", "value": "debug"})
	pod := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "worker", "namespace": "prod"},
		"spec": map[string]any{
			"containers": []any{map[string]any{"name": "app", "image": "nginx", "env": []any{map[string]any{
				"name":      "API_KEY_REF",
				"valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": "cfg", "key": "k"}},
			}}}},
		},
	}
	vector := map[string]any{
		"kind": "ServiceAccount", "name": "builder", "namespace": "prod",
		"relatedObjects": []any{refBacked, ordinary, pod},
	}
	resource := objectsenvelopes.NewRegoResponseVectorObject(vector)
	resourceID := resource.GetID()

	session := cautils.NewOPASessionObjMock()
	session.AllResources[resourceID] = resource

	opap := &OPAProcessor{OPASessionObj: session}
	opap.updateResults(context.Background())

	// The scrub cleared every reference and recorded the names per related
	// object, not under the vector.
	assert.Nil(t, relatedEnv(t, vector, 0)[0]["valueFrom"])
	assert.Nil(t, relatedEnv(t, vector, 2)[0]["valueFrom"])
	assert.NotContains(t, opap.EnvVarSecretRefs, resourceID)
	assert.Contains(t, opap.EnvVarSecretRefs[cautils.RelatedObjectEnvVarSecretRefsKey(resourceID, "relatedObjects[0]")]["app"], "SETTING")
	assert.NotContains(t, opap.EnvVarSecretRefs, cautils.RelatedObjectEnvVarSecretRefsKey(resourceID, "relatedObjects[1]"))
	assert.Contains(t, opap.EnvVarSecretRefs[cautils.RelatedObjectEnvVarSecretRefsKey(resourceID, "relatedObjects[2]")]["app"], "API_KEY_REF")

	rh := &resultshandling.ResultsHandler{ScanData: session}
	require.NoError(t, anonymizer.Apply(rh))

	require.Len(t, rh.ScanData.AllResources, 1)
	var anonymized map[string]any
	for _, r := range rh.ScanData.AllResources {
		anonymized = r.GetObject()
	}
	require.NotNil(t, anonymized)

	withRef := relatedEnv(t, anonymized, 0)[0]["name"]
	assert.NotEqual(t, "SETTING", withRef, "the reference-backed SETTING of the first PodTemplate must be anonymized")
	assert.Contains(t, withRef, "env-")
	assert.Equal(t, "SETTING", relatedEnv(t, anonymized, 1)[0]["name"], "the ordinary SETTING of a same-named container in another related object must not be anonymized")
	assert.NotEqual(t, "API_KEY_REF", relatedEnv(t, anonymized, 2)[0]["name"], "the related Pod's reference-backed env var name must be anonymized")
}

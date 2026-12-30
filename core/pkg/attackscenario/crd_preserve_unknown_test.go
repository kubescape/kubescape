package attackscenario

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// crdWithReplicasOnly is a CRD whose served schema lists only spec.replicas.
func crdWithReplicasOnly(apiVersion string, specExtra map[string]any) map[string]any {
	schema := map[string]any{"openAPIV3Schema": map[string]any{
		"type": "object", "properties": map[string]any{
			"spec": map[string]any{"type": "object", "properties": map[string]any{
				"replicas": map[string]any{"type": "integer"},
			}},
		},
	}}
	spec := map[string]any{
		"group": "apps.example.io", "scope": "Namespaced",
		"names":    map[string]any{"kind": "Widget", "plural": "widgets"},
		"versions": []any{map[string]any{"name": "v1", "served": true, "storage": true, "schema": schema}},
	}
	for k, v := range specExtra {
		spec[k] = v
	}
	return map[string]any{
		"apiVersion": apiVersion, "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "widgets.apps.example.io"},
		"spec":     spec,
	}
}

// A CRD with spec.preserveUnknownFields keeps fields its schema doesn't list,
// so a field the schema lacks is UNKNOWN, as docs/attack-scenario-library.md
// says for a schema that permits unknown fields, not FALSE.
func TestCRDSchemaFieldPreserveUnknownFieldsIsUnknown(t *testing.T) {
	session := testSession(testResource(crdWithReplicasOnly("apiextensions.k8s.io/v1", map[string]any{"preserveUnknownFields": true})))
	markListed(session, crdRequirement)
	runtime := newFullRuntime(session)
	domain := runtime.Domain("crd.namespacedKinds", 100)
	require.True(t, domain.Complete)
	require.Len(t, domain.Values, 1)

	got := runtime.Evaluate("crd.schemaField", map[string]any{"kind": domain.Values[0], "match": "secretRef.namespace"})
	assert.Equal(t, Unknown, got.Value, got.Reason)
	assert.Equal(t, "crd_schema_permits_unknown_fields", got.Reason)
}

func TestSchemaFieldStatePreserveUnknownFields(t *testing.T) {
	legacyShape := map[string]any{"spec": map[string]any{
		"version": "v1beta1",
		"validation": map[string]any{"openAPIV3Schema": map[string]any{
			"type": "object", "properties": map[string]any{
				"spec": map[string]any{"type": "object", "properties": map[string]any{
					"replicas": map[string]any{"type": "integer"},
				}},
			},
		}},
	}}
	for _, tc := range []struct {
		name          string
		object        map[string]any
		path          []string
		present, open bool
	}{
		{"v1, preserveUnknownFields true", crdWithReplicasOnly("apiextensions.k8s.io/v1", map[string]any{"preserveUnknownFields": true}), []string{"secretRef", "namespace"}, false, true},
		{"v1, preserveUnknownFields false", crdWithReplicasOnly("apiextensions.k8s.io/v1", map[string]any{"preserveUnknownFields": false}), []string{"secretRef", "namespace"}, false, false},
		{"v1, preserveUnknownFields unset", crdWithReplicasOnly("apiextensions.k8s.io/v1", nil), []string{"secretRef", "namespace"}, false, false},
		{"v1beta1, preserveUnknownFields unset (defaults to true)", crdWithReplicasOnly("apiextensions.k8s.io/v1beta1", nil), []string{"secretRef", "namespace"}, false, true},
		{"v1beta1, preserveUnknownFields false", crdWithReplicasOnly("apiextensions.k8s.io/v1beta1", map[string]any{"preserveUnknownFields": false}), []string{"secretRef", "namespace"}, false, false},
		{"v1beta1 spec.validation shape, preserveUnknownFields unset", legacyShape, []string{"secretRef", "namespace"}, false, true},
		{"field the schema lists stays present", crdWithReplicasOnly("apiextensions.k8s.io/v1", map[string]any{"preserveUnknownFields": true}), []string{"replicas"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			present, open := schemaFieldState(tc.object, tc.path)
			assert.Equal(t, tc.present, present, "present")
			assert.Equal(t, tc.open, open, "open")
		})
	}
}

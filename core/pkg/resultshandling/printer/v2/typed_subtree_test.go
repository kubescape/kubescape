package printer

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// typedLabels is a typed subtree: a map that is not map[string]any, so path
// traversal cannot read through it until it is normalized.
type typedLabels map[string]string

// typedTemplate stands for a typed object nested inside the resource, the way
// a decoded Kubernetes struct nests its own typed fields.
type typedTemplate struct {
	Metadata struct {
		Labels typedLabels `json:"labels"`
	} `json:"metadata"`
}

// typedSubtreeResource builds a Deployment whose labels are a typed map.
func typedSubtreeResource() *mockResource {
	template := typedTemplate{}
	template.Metadata.Labels = typedLabels{"app": "checkout"}

	return &mockResource{kind: "Deployment", obj: map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "checkout-api"},
		"spec": map[string]any{
			"template": template,
		},
	}}
}

// TestAssistedRemediationNormalizesTypedSubtrees pins that a review path into a
// typed subtree is read after normalization. Without normalization the path
// still renders, but without its current value, so skipping it is invisible in
// a fixture built only from map[string]any.
func TestAssistedRemediationNormalizesTypedSubtrees(t *testing.T) {
	control := &resourcesresults.ResourceAssociatedControl{
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Paths: []armotypes.PosturePaths{{ReviewPath: "spec.template.metadata.labels.app"}}},
		},
	}
	resource := typedSubtreeResource()

	// The subtree is typed, so traversal must not resolve it before
	// normalization. This is what makes the assertion below meaningful.
	require.Empty(t, func() string {
		v, ok := extractValueAtPath(resource.GetObject(), "spec.template.metadata.labels.app")
		if !ok {
			return ""
		}
		return v
	}(), "a typed subtree must not resolve without normalization")

	for _, showSecrets := range []bool{false, true} {
		got := AssistedRemediationPathsWithCurrentValuesFiltered(control, resource, showSecrets)
		require.Len(t, got, 1)
		assert.Equal(t, "spec.template.metadata.labels.app (current: checkout)", got[0],
			"typed subtree must be normalized before the review value is read (showSecrets=%v)", showSecrets)
	}
}

package printer

import (
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
)

func TestResourceDisplayName(t *testing.T) {
	t.Run("a named resource keeps its name", func(t *testing.T) {
		resource := &mockResource{kind: "Pod", name: "api", obj: map[string]any{
			"metadata": map[string]any{"name": "api", "generateName": "api-"},
		}}
		assert.Equal(t, "api", resourceDisplayName(resource))
	})

	t.Run("a generateName-only resource shows its prefix", func(t *testing.T) {
		resource := &mockResource{kind: "Job", obj: map[string]any{
			"metadata": map[string]any{"generateName": "migrate-"},
		}}
		assert.Equal(t, "migrate-*", resourceDisplayName(resource))
	})

	t.Run("a resource with neither stays empty", func(t *testing.T) {
		resource := &mockResource{kind: "Job", obj: map[string]any{"metadata": map[string]any{}}}
		assert.Empty(t, resourceDisplayName(resource))
	})

	t.Run("a resource without metadata stays empty", func(t *testing.T) {
		resource := &mockResource{kind: "Job", obj: map[string]any{}}
		assert.Empty(t, resourceDisplayName(resource))
	})

	t.Run("a nil resource stays empty", func(t *testing.T) {
		assert.Empty(t, resourceDisplayName(nil))
	})
}

// TestJUnitResourceLineUsesGenerateName is the output-level guard: two Jobs
// created from different generateNames must be distinguishable in JUnit.
func TestJUnitResourceLineUsesGenerateName(t *testing.T) {
	for _, prefix := range []string{"migrate-", "seed-"} {
		resource := &mockResource{kind: "Job", namespace: "dev", obj: map[string]any{
			"metadata": map[string]any{"generateName": prefix},
		}}
		assert.Contains(t, resourceToString(resource, ""), "name: "+prefix+"*")
	}
}

// TestCodeQualityDescriptionUsesGenerateName covers the GitLab Code Quality
// description, which used to print "(Job/)".
func TestCodeQualityDescriptionUsesGenerateName(t *testing.T) {
	resource := &mockResource{kind: "Job", obj: map[string]any{
		"metadata": map[string]any{"generateName": "migrate-"},
	}}
	control := &reportsummary.ControlSummary{ControlID: "C-0057", Name: "Privileged container", ScoreFactor: 8.0}
	issue := toCodeQualityIssue(control, &resourcesresults.ResourceAssociatedControl{}, resource, "id", "jobs.yaml", 1, false)

	assert.Contains(t, issue.Description, "(Job/migrate-*)")
}

// TestResourceDisplayNameKeepsTheLabelOnOneLine pins that a generateName with
// control characters cannot fabricate report lines.
func TestResourceDisplayNameKeepsTheLabelOnOneLine(t *testing.T) {
	resource := &mockResource{kind: "Job", obj: map[string]any{
		"metadata": map[string]any{"generateName": "migrate-\nName: fake\x1b[31m"},
	}}

	got := resourceDisplayName(resource)

	assert.NotContains(t, got, "\n")
	assert.NotContains(t, got, "\x1b")
	assert.Contains(t, got, "migrate-")
}

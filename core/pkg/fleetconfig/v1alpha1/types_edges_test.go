package v1alpha1

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadRejectsMalformedContextEntries(t *testing.T) {
	tests := map[string]string{
		"mapping context":     "apiVersion: config.kubescape.io/v1alpha1\nkind: FleetConfig\nspec:\n  contexts:\n    - prod\n    - name: staging\n",
		"nested list context": "apiVersion: config.kubescape.io/v1alpha1\nkind: FleetConfig\nspec:\n  contexts:\n    - prod\n    - [staging]\n",
	}
	for name, contents := range tests {
		t.Run(name, func(t *testing.T) {
			doc, err := Load([]byte(contents))
			require.Error(t, err)
			assert.Nil(t, doc)
		})
	}
}

func TestCountRejectsNonIntegerAndOutOfRangeValues(t *testing.T) {
	tests := map[string]struct {
		value string
		want  string
	}{
		"boolean":     {value: "true", want: `"true" is not a whole number`},
		"quoted text": {value: `"3"`, want: `"3" is not a whole number`},
		"overflowing integer": {
			value: "99999999999999999999999999",
			want:  "is not a whole number",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			contents := "apiVersion: config.kubescape.io/v1alpha1\nkind: FleetConfig\nspec:\n  retries: " + tt.value + "\n"
			doc, err := Load([]byte(contents))
			require.Error(t, err)
			assert.Nil(t, doc)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestLoadRejectsUnknownNestedAndDuplicateFields(t *testing.T) {
	t.Run("unknown metadata field", func(t *testing.T) {
		contents := "apiVersion: config.kubescape.io/v1alpha1\nkind: FleetConfig\nmetadata:\n  name: production\n  namespace: default\nspec:\n  contexts: [prod]\n"
		_, err := Load([]byte(contents))
		require.Error(t, err)
		assert.ErrorContains(t, err, "field namespace not found")
	})

	t.Run("unknown top-level field", func(t *testing.T) {
		contents := "apiVersion: config.kubescape.io/v1alpha1\nkind: FleetConfig\nversion: 1\nspec:\n  contexts: [prod]\n"
		_, err := Load([]byte(contents))
		require.Error(t, err)
		assert.ErrorContains(t, err, "field version not found")
	})

	t.Run("duplicate setting", func(t *testing.T) {
		contents := "apiVersion: config.kubescape.io/v1alpha1\nkind: FleetConfig\nspec:\n  contexts: [prod]\n  output: first.json\n  output: second.json\n"
		_, err := Load([]byte(contents))
		require.Error(t, err)
		assert.ErrorContains(t, err, "already defined")
	})
}

func TestLoadPreservesExplicitEmptyContextsAndPositiveRetries(t *testing.T) {
	contents := "apiVersion: config.kubescape.io/v1alpha1\nkind: FleetConfig\nspec:\n  contexts: []\n  retries: 3\n"
	doc, err := Load([]byte(contents))
	require.NoError(t, err)
	require.NotNil(t, doc.Spec.Contexts)
	assert.Empty(t, *doc.Spec.Contexts)
	require.NotNil(t, doc.Spec.Retries)
	assert.Equal(t, Count(3), *doc.Spec.Retries)
}

package fixhandler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func deployments(count int) string {
	var source strings.Builder
	for i := range count {
		fmt.Fprintf(&source, "---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web-%d\nspec:\n  template:\n    spec:\n      containers:\n      - name: web\n        image: nginx\n", i)
	}
	return source.String()
}

// TestEditDoesNotReadOtherDocuments fails if an edit reads the whole file, which
// makes the time to fix a file grow with the square of its documents.
func TestEditDoesNotReadOtherDocuments(t *testing.T) {
	allocations := func(documents int) float64 {
		prepared := PrepareYAML(deployments(documents))
		return testing.AllocsPerRun(5, func() {
			_, err := prepared.Apply(t.Context(), `select(di==3).spec.template.spec.hostPID |= false`)
			require.NoError(t, err)
		})
	}
	few, many := allocations(10), allocations(200)
	t.Logf("allocations of one edit: %.0f in 10 documents, %.0f in 200 documents", few, many)
	assert.Less(t, many, 1.5*few)
}

package cel

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompileRuleMatchesAdmission(t *testing.T) {
	rule, err := CompileRule(`object.replicas % 2 == 1 && quantity(object.memory).isGreaterThan(quantity('512Mi'))`)
	require.NoError(t, err)

	out, err := rule(context.Background(), map[string]any{"replicas": json.Number("3"), "memory": "1Gi"})
	require.NoError(t, err)
	assert.Equal(t, true, out.Value())

	_, err = CompileRule(`nosuch == 1`)
	assert.Error(t, err)
}

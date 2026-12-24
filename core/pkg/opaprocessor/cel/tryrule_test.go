package cel

import (
	"encoding/json"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewObjectEnvMatchesAdmission(t *testing.T) {
	env, err := NewObjectEnv()
	require.NoError(t, err)
	ast, issues := env.Compile(`object.replicas % 2 == 1 && quantity(object.memory).isGreaterThan(quantity('512Mi'))`)
	require.NoError(t, issues.Err())
	prg, err := env.Program(ast, cel.CostLimit(100000))
	require.NoError(t, err)

	out, _, err := prg.Eval(map[string]any{"object": map[string]any{"replicas": json.Number("3"), "memory": "1Gi"}})
	require.NoError(t, err)
	assert.Equal(t, true, out.Value())
}

package printer

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

func TestEscapeForYAML(t *testing.T) {
	in := map[string]string{"note": "a\x7fb\u0085c\u0092d\ufffee\uffff \u00e9 \U0001f600 \\ \""}
	data, err := json.Marshal(in)
	require.NoError(t, err)

	out, err := yaml.JSONToYAML(escapeForYAML(data))
	require.NoError(t, err)

	var back map[string]string
	require.NoError(t, yaml.Unmarshal(out, &back))
	assert.Equal(t, in, back)
}

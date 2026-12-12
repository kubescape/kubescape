package fixhandler

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// podWithNumbers is a JSON Pod whose numbers a float64 can't hold exactly or
// spells differently, none of which a fix touches.
const podWithNumbers = `{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {
    "name": "numbers",
    "generation": 9007199254740993
  },
  "spec": {
    "activeDeadlineSeconds": 1e3,
    "terminationGracePeriodSeconds": 9223372036854775807,
    "priority": -12,
    "containers": [
      {
        "name": "c",
        "image": "nginx",
        "resources": {"limits": {"cpu": 0.50}},
        "securityContext": {"runAsUser": 1.0, "privileged": true}
      }
    ],
    "x-values": [1, 2.50, 3e-2, 18446744073709551616]
  }
}
`

// A fix that adds a field re-encodes the manifest. Every number the fix
// doesn't touch must keep the text it was written with: an integer above 2^53
// must not be rounded, and 1e3 or 1.0 must not be respelled.
func TestApplyFixToJSONContentKeepsNumbersAsWritten(t *testing.T) {
	const addField = `select(di==0) | .spec.automountServiceAccountToken |= false`

	fixed, err := applyFixToJSONContent(context.Background(), podWithNumbers, addField, nil)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(fixed), &decoded), "the fixed file must still parse as JSON:\n%s", fixed)
	assert.Equal(t, false, decoded["spec"].(map[string]any)["automountServiceAccountToken"])
	for _, kept := range []string{
		`"generation": 9007199254740993`,
		`"activeDeadlineSeconds": 1e3`,
		`"terminationGracePeriodSeconds": 9223372036854775807`,
		`"priority": -12`,
		`"cpu": 0.50`,
		`"runAsUser": 1.0`,
		"2.50",
		"3e-2",
	} {
		assert.Contains(t, fixed, kept, "the fixed file:\n%s", fixed)
	}
}

// The value a fix writes still replaces the number that was there.
func TestApplyFixToJSONContentStillWritesTheFixedNumber(t *testing.T) {
	fixed, err := applyFixToJSONContent(context.Background(), podWithNumbers,
		`select(di==0) | .spec.containers[0].securityContext.runAsUser |= 1000 | .spec.automountServiceAccountToken |= false`, nil)
	require.NoError(t, err)

	assert.Contains(t, fixed, `"runAsUser": 1000`)
	assert.NotContains(t, fixed, `"runAsUser": 1.0`)
	assert.Contains(t, fixed, `"generation": 9007199254740993`)
}

// The file path #5063 left open: a fix that adds a field falls back to
// re-encoding, which rounded the integer the in-place edit keeps.
func TestApplyFixToFileContentKeepsALargeIntegerWhenAFixAddsAField(t *testing.T) {
	const expression = `select(di==0) | .spec.containers[0].securityContext.privileged |= false`
	fixes := []ResourceFixInfo{{
		Resource:        podResource("first"),
		YamlExpressions: map[string]armotypes.FixPath{expression: {}},
	}}

	fixed, err := applyFixToFileContent(context.Background(), "/tmp/pod.json", podWithALargeInteger, fixes)

	require.NoError(t, err)
	assert.Contains(t, fixed, `"generation": 9007199254740993`, "the fixed file:\n%s", fixed)
	assert.Contains(t, fixed, `"privileged": false`)
}

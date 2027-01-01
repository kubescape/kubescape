package openshifttemplate

import (
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func read(t *testing.T, text string) map[string]any {
	t.Helper()
	var object map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(text), &object))
	return object
}

func TestIs(t *testing.T) {
	for text, want := range map[string]bool{
		"{kind: Template, apiVersion: template.openshift.io/v1}": true,
		"{kind: Template, apiVersion: v1}":                       true,
		"{kind: Template, apiVersion: example.com/v1}":           false,
		"{kind: Template}": false,
		"{kind: TemplateInstance, apiVersion: template.openshift.io/v1}": false,
		"{kind: [Template], apiVersion: v1}":                             false,
	} {
		assert.Equal(t, want, Is(read(t, text)), text)
	}
}

func TestObjects_References(t *testing.T) {
	template := `
parameters:
- {name: NAME, value: shop}
- {name: COUNT, value: "3"}
- {name: BARE, value: 4}
- {name: ON, value: "true"}
- {name: BIG, value: "9007199254740993"}
- {name: HUGE, value: "1e999"}
- {name: LIST, value: '["a", {"b": 1}]'}
- {name: TEXT, value: not json}
- {name: EMPTY}
- {name: SECRET, generate: expression, from: "[a-z]{8}"}
- {name: FIXED, generate: expression, from: "[a-z]{8}", value: given}
- {name: IMAGE, required: true}
objects:
- {value: `
	for reference, want := range map[string]any{
		"${NAME}-${COUNT}": "shop-3",
		"${COUNT}":         "3",
		"${{COUNT}}":       int64(3),
		"${{BARE}}":        int64(4),
		"${{ON}}":          true,
		"${{BIG}}":         int64(9007199254740993),
		"${{HUGE}}":        math.Inf(1),
		"${{LIST}}":        []any{"a", map[string]any{"b": int64(1)}},
		"${{TEXT}}":        "not json",
		"${{NAME}}-x":      "${{NAME}}-x",
		"${EMPTY}":         "",
		"${{EMPTY}}":       "",
		"${SECRET}":        "${SECRET}",
		"${FIXED}":         "given",
		"${IMAGE}:${NAME}": "${IMAGE}:shop",
		"${OTHER}":         "${OTHER}",
		"${{OTHER}}":       "${{OTHER}}",
		"$NAME $(NAME)":    "$NAME $(NAME)",
	} {
		t.Run(reference, func(t *testing.T) {
			objects, err := Objects(read(t, template+`"`+reference+`"}`))
			require.NoError(t, err)
			require.Len(t, objects, 1)
			require.NoError(t, objects[0].Err)
			assert.Equal(t, want, objects[0].Object["value"])
		})
	}
}

func TestObjects_KeysAndOriginal(t *testing.T) {
	text := `{parameters: [{name: A, value: x}], objects: [{data: {"${A}": "${A}"}}]}`
	template := read(t, text)
	objects, err := Objects(template)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"data": map[string]any{"x": "x"}}, objects[0].Object)
	assert.Equal(t, read(t, text), template, "the Template is unchanged")

	objects, err = Objects(read(t, `{parameters: [{name: A, value: x}], objects: [{data: {"${A}": 1, x: 2}}, {kind: Pod}]}`))
	require.NoError(t, err)
	assert.ErrorContains(t, objects[0].Err, `Template.objects[0]: two fields are named "x"`)
	assert.Nil(t, objects[0].Object)
	assert.NoError(t, objects[1].Err, "the other objects are read")
}

func TestObjects_UnknownValueIsReported(t *testing.T) {
	objects, err := Objects(read(t, `{parameters: [{name: ROOT, required: true}], objects: [{kind: Pod, spec: {privileged: "${{ROOT}}"}}]}`))
	require.NoError(t, err)
	assert.EqualError(t, objects[0].Err, "Template.objects[0]: no value is known for ${{ROOT}}")
	assert.ErrorIs(t, objects[0].Err, ErrUnknownValue)
	assert.Equal(t, "Pod", objects[0].Object["kind"], "the object is still read")
}

func TestObjects_Namespace(t *testing.T) {
	objects, err := Objects(read(t, `
parameters: [{name: NS, value: team}]
objects:
- {metadata: {name: a, namespace: written-out}}
- {metadata: {name: b, namespace: "${NS}"}}
- {metadata: {name: c}}
- {metadata: {name: d, namespace: "${{NS}}"}}
`))
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"name": "a"}, objects[0].Object["metadata"])
	assert.Equal(t, map[string]any{"name": "b", "namespace": "team"}, objects[1].Object["metadata"])
	assert.Equal(t, map[string]any{"name": "c"}, objects[2].Object["metadata"])
	assert.Equal(t, map[string]any{"name": "d", "namespace": "team"}, objects[3].Object["metadata"])
}

func TestObjects_Labels(t *testing.T) {
	objects, err := Objects(read(t, `
parameters: [{name: APP, value: shop}]
labels: {app: "${APP}"}
objects:
- {kind: A}
- {kind: B, metadata: {labels: {app: old, tier: web}}}
- {kind: C, metadata: {labels: wrong}}
`))
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"labels": map[string]any{"app": "shop"}}, objects[0].Object["metadata"])
	assert.Equal(t, map[string]any{"labels": map[string]any{"app": "shop", "tier": "web"}}, objects[1].Object["metadata"])
	assert.ErrorContains(t, objects[2].Err, "metadata.labels must be a mapping")
}

func TestObjects_Invalid(t *testing.T) {
	for text, want := range map[string]string{
		`{objects: {}}`:                           "Template.objects must be an array",
		`{objects: [], parameters: {}}`:           "Template.parameters must be an array",
		`{objects: [], parameters: [{value: 1}]}`: "Template.parameters[0] has no name",
		`{objects: [], labels: [a]}`:              "Template.labels must be a mapping",
	} {
		_, err := Objects(read(t, text))
		assert.EqualError(t, err, want)
	}
	objects, err := Objects(read(t, `{parameters: []}`))
	require.NoError(t, err)
	assert.Empty(t, objects)
	objects, err = Objects(read(t, `{objects: [null, text]}`))
	require.NoError(t, err)
	require.Len(t, objects, 2)
	assert.EqualError(t, objects[1].Err, "Template.objects[1]: not a Kubernetes object")
}

func TestObjects_SizeLimit(t *testing.T) {
	original := maxSubstitutedBytes
	t.Cleanup(func() { maxSubstitutedBytes = original })
	maxSubstitutedBytes = 1000
	for _, reference := range []string{"${A}${A}", "${{A}}"} {
		objects, err := Objects(map[string]any{
			"parameters": []any{map[string]any{"name": "A", "value": strings.Repeat("x", 400)}},
			"objects":    []any{map[string]any{"a": reference, "b": reference, "c": reference}},
		})
		require.NoError(t, err)
		assert.ErrorIs(t, objects[0].Err, errTooLarge)
	}
}

func TestFields(t *testing.T) {
	template := read(t, `
parameters:
- {name: SECRET, value: secret}
- {name: KEY, value: test}
- {name: FIELD, value: data}
labels: {"${KEY}": "${SECRET}", tier: web}
objects:
- {data: {"${KEY}": "${SECRET}", b: "x-${SECRET}", c: "${KEY}"}, list: [a, "${{SECRET}}"]}
- {"${FIELD}": {test: plain}, spec: {"${FIELD}": 1}}
`)
	labels := []any{"metadata", "labels", "test"}
	fields := Fields(template, [][]any{{"parameters", 0, "value"}})
	require.Len(t, fields, 2)
	assert.ElementsMatch(t, [][]any{{"data", "test"}, {"data", "b"}, {"list", 1}, labels}, fields[0])
	assert.ElementsMatch(t, [][]any{labels}, fields[1])

	fields = Fields(template, [][]any{{"parameters", 2, "value"}, {"objects", 0, "data", "${KEY}"}, {"labels", "tier"}, {"objects", 0}, {}})
	assert.ElementsMatch(t, [][]any{{"data", "test"}, {"metadata", "labels", "tier"}}, fields[0])
	assert.ElementsMatch(t, [][]any{{"data"}, {"spec"}, {"metadata", "labels", "tier"}}, fields[1], "no path is empty")
}

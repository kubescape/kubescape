package pathparse

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIndexList_Boundaries(t *testing.T) {
	items := []any{"zero", "one"}

	value, ok := IndexList(items, 0)
	require.True(t, ok)
	assert.Equal(t, "zero", value)

	value, ok = IndexList(items, 1)
	require.True(t, ok)
	assert.Equal(t, "one", value)

	_, ok = IndexList(items, -1)
	assert.False(t, ok, "negative indexes must be rejected instead of indexing from the end or panicking")

	_, ok = IndexList(items, len(items))
	assert.False(t, ok, "index equal to length must be out of range")

	_, ok = IndexList([]any(nil), 0)
	assert.False(t, ok)

	_, ok = IndexList("not-a-slice", 0)
	assert.False(t, ok)

	_, ok = IndexList(nil, 0)
	assert.False(t, ok)

	maps := []map[string]any{
		{"name": "first"},
		{"name": "second"},
	}
	value, ok = IndexList(maps, 1)
	require.True(t, ok)
	assert.Equal(t, map[string]any{"name": "second"}, value)

	_, ok = IndexList(maps, -1)
	assert.False(t, ok)
	_, ok = IndexList(maps, 2)
	assert.False(t, ok)

	typed := []string{"alpha", "beta"}
	value, ok = IndexList(typed, 1)
	require.True(t, ok)
	assert.Equal(t, "beta", value)

	_, ok = IndexList(typed, -1)
	assert.False(t, ok)
	_, ok = IndexList(typed, 2)
	assert.False(t, ok)
}

func TestResolveSegments_ResolvesNestedListsAndRejectsMisses(t *testing.T) {
	obj := map[string]any{
		"metadata": map[string]any{
			"labels": map[string]any{
				"app.kubernetes.io/name": "web",
			},
		},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{
					"name": "web",
					"ports": []any{
						map[string]any{"containerPort": json.Number("8080")},
					},
				},
			},
			"tables": []map[string]any{
				{"name": "first"},
				{"name": "second"},
			},
		},
	}

	value, ok := ResolveSegments(obj, mustParse(t, "metadata.labels[app.kubernetes.io/name]"))
	require.True(t, ok)
	assert.Equal(t, "web", value)

	value, ok = ResolveSegments(obj, mustParse(t, "spec.containers[0].ports[0].containerPort"))
	require.True(t, ok)
	assert.Equal(t, json.Number("8080"), value)

	value, ok = ResolveSegments(obj, mustParse(t, "spec.tables[1].name"))
	require.True(t, ok)
	assert.Equal(t, "second", value)

	for _, path := range []string{
		"metadata.missing",
		"spec.containers[1].name",
		"spec.containers.name",
		"spec.containers[0].missing",
		"spec.tables[2].name",
	} {
		t.Run(path, func(t *testing.T) {
			_, ok := ResolveSegments(obj, mustParse(t, path))
			assert.False(t, ok)
		})
	}
}

func TestExtractRawValueResolved_ValueShapes(t *testing.T) {
	obj := map[string]any{
		"metadata": map[string]any{
			"labels": map[string]any{
				"app.kubernetes.io/name": "web",
			},
			"annotations": map[string]any{
				"a=b": "quoted-key",
			},
		},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{"name": "web", "args": []any{"--port", "8080"}},
				map[string]any{"name": "sidecar", "args": []any{}},
			},
			"empty":     "",
			"nothing":   nil,
			"enabled":   true,
			"replicas":  float64(3),
			"ratio":     1.5,
			"labels":    map[string]any{"tier": "backend"},
			"ports":     []any{json.Number("8080"), json.Number("8443")},
			"unhandled": struct{}{},
		},
	}

	tests := []struct {
		name       string
		path       string
		wantValue  string
		structured bool
		wantOK     bool
	}{
		{name: "dotted bracketed label", path: "metadata.labels[app.kubernetes.io/name]", wantValue: "web", wantOK: true},
		{name: "quoted bracket key with separator", path: "metadata.annotations['a=b']", wantValue: "quoted-key", wantOK: true},
		{name: "nested list scalar", path: "spec.containers[0].args[1]", wantValue: "8080", wantOK: true},
		{name: "empty list is structured", path: "spec.containers[1].args", wantValue: "[]", structured: true, wantOK: true},
		{name: "map is structured", path: "spec.labels", wantValue: `{"tier":"backend"}`, structured: true, wantOK: true},
		{name: "list is structured", path: "spec.ports", wantValue: `[8080,8443]`, structured: true, wantOK: true},
		{name: "nil scalar renders as null", path: "spec.nothing", wantValue: "null", wantOK: true},
		{name: "empty string renders quoted", path: "spec.empty", wantValue: `""`, wantOK: true},
		{name: "boolean scalar", path: "spec.enabled", wantValue: "true", wantOK: true},
		{name: "integral float32-like value drops fraction", path: "spec.replicas", wantValue: "3", wantOK: true},
		{name: "fractional float value", path: "spec.ratio", wantValue: "1.5", wantOK: true},
		{name: "unsupported value type is not extracted", path: "spec.unhandled", wantOK: false},
		{name: "missing field", path: "spec.missing", wantOK: false},
		{name: "malformed path", path: "spec.containers[0", wantOK: false},
		{name: "empty path", path: "", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotValue, gotStructured, gotOK := ExtractRawValueResolved(obj, tt.path)
			assert.Equal(t, tt.wantOK, gotOK)
			assert.Equal(t, tt.structured, gotStructured)
			assert.Equal(t, tt.wantValue, gotValue)
		})
	}

	t.Run("empty object has nothing to extract", func(t *testing.T) {
		value, structured, ok := ExtractRawValueResolved(map[string]any{}, "spec.enabled")
		assert.False(t, ok)
		assert.False(t, structured)
		assert.Empty(t, value)
	})

	t.Run("ExtractRawValue returns the formatted value", func(t *testing.T) {
		value, ok := ExtractRawValue(obj, "spec.ratio")
		require.True(t, ok)
		assert.Equal(t, "1.5", value)
	})
}

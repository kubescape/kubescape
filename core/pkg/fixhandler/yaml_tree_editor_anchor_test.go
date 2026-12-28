package fixhandler

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyFixToContentAfterAnchoredEmptyFlowValue(t *testing.T) {
	const addKey = `select(di==0).c.z |= true`
	const addItem = `select(di==0).c[1] |= true`

	tests := []struct {
		name, input, expression, want string
	}{
		{"mapping", "c: {s: &a}\n", addKey, "c: {s: &a, z: true}\n"},
		{"mapping, blank before the delimiter", "c: {s: &a }\n", addKey, "c: {s: &a , z: true}\n"},
		{"sequence", "c: [&a]\n", addItem, "c: [&a, true]\n"},
		{"sequence, blank before the delimiter", "c: [&a ]\n", addItem, "c: [&a , true]\n"},
		{"nested mapping", "c: {s: {t: &a}}\n", addKey, "c: {s: {t: &a}, z: true}\n"},
		{"anchored explicit null", "c: {s: &a !!null }\n", addKey, "c: {s: &a !!null , z: true}\n"},
		{"alias to the anchor", "c: {s: &a}\nd: *a\n", addKey, "c: {s: &a, z: true}\nd: *a\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ApplyFixToContent(context.Background(), tt.input, tt.expression)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

package cautils

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestForEachRelatedObject(t *testing.T) {
	collect := func(vector map[string]any) []string {
		var paths []string
		assert.NoError(t, ForEachRelatedObject(vector, func(path string, _ map[string]any) error {
			paths = append(paths, path)
			return nil
		}))
		return paths
	}
	a, b := map[string]any{"kind": "Pod"}, map[string]any{"kind": "Service"}

	assert.Equal(t, []string{"relatedObjects"}, collect(map[string]any{"relatedObjects": a}))
	assert.Equal(t, []string{"relatedObjects[0]", "relatedObjects[1]"}, collect(map[string]any{"relatedObjects": []map[string]any{a, b}}))
	// Entries that are not objects keep their index.
	assert.Equal(t, []string{"relatedObjects[0]", "relatedObjects[2]"}, collect(map[string]any{"relatedObjects": []any{a, "text", b}}))
	assert.Empty(t, collect(map[string]any{"kind": "User"}))

	stop := errors.New("stop")
	assert.ErrorIs(t, ForEachRelatedObject(map[string]any{"relatedObjects": []any{a, b}}, func(string, map[string]any) error { return stop }), stop)

	assert.Equal(t, "relatedObjects[1]", JoinRelatedObjectPath("", "relatedObjects[1]"))
	assert.Equal(t, "relatedObjects[0].relatedObjects", JoinRelatedObjectPath("relatedObjects[0]", "relatedObjects"))
	assert.Equal(t, "id#relatedObjects[0]", RelatedObjectEnvVarSecretRefsKey("id", "relatedObjects[0]"))
}

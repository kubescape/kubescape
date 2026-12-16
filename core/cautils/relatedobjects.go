package cautils

import (
	"fmt"

	"github.com/kubescape/opa-utils/objectsenvelopes"
)

// ForEachRelatedObject calls fn with each object a RegoResponseVectorObject
// carries under relatedObjects, and its path within the vector: relatedObjects
// for a single object, relatedObjects[i] for the i-th of a list. Entries that
// are not objects are skipped but keep their index, so a path names the same
// object wherever it is computed.
func ForEachRelatedObject(vector map[string]any, fn func(path string, object map[string]any) error) error {
	key := objectsenvelopes.RelatedObjectsKey
	switch related := vector[key].(type) {
	case map[string]any:
		return fn(key, related)
	case []map[string]any:
		for i, object := range related {
			if err := fn(fmt.Sprintf("%s[%d]", key, i), object); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range related {
			if object, ok := item.(map[string]any); ok {
				if err := fn(fmt.Sprintf("%s[%d]", key, i), object); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// JoinRelatedObjectPath appends the path of an object related to a nested
// vector to the path of that vector.
func JoinRelatedObjectPath(parent, path string) string {
	if parent == "" {
		return path
	}
	return parent + "." + path
}

// RelatedObjectEnvVarSecretRefsKey is the EnvVarSecretRefs key of the object
// at path among the related objects of the resource resourceID. Each related
// object has its own entry, so that two related objects with a container of
// the same name keep their reference-backed env var names apart.
func RelatedObjectEnvVarSecretRefsKey(resourceID, path string) string {
	return resourceID + "#" + path
}

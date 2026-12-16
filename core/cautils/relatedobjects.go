package cautils

import (
	"fmt"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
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

// RBACSubjectBinding returns the binding an RBAC subject was built from, and
// its index in the subject's relatedObjects. A scan builds a subject from a
// binding and a role, so the subject has no manifest of its own: it is reported
// where the binding names it.
func RBACSubjectBinding(resource workloadinterface.IMetadata) (workloadinterface.IMetadata, int, bool) {
	subject, ok := resource.(*objectsenvelopes.RegoResponseVectorObject)
	if !ok {
		return nil, 0, false
	}
	for i, related := range subject.GetRelatedObjects() {
		if strings.HasSuffix(related.GetKind(), "Binding") {
			return related, i, true
		}
	}
	return nil, 0, false
}

// ResolveResourceSource returns the manifest source for resourceID from
// resourcesSource. If the resource has no relativePath of its own and is an
// RBAC subject vector built from a binding, it falls back to that binding's
// source so CLI JSON output and backend report submissions attribute the
// finding to the same file.
func ResolveResourceSource(resource workloadinterface.IMetadata, resourceID string, resourcesSource map[string]reporthandling.Source) (reporthandling.Source, bool) {
	if resourcesSource == nil {
		return reporthandling.Source{}, false
	}
	source, ok := resourcesSource[resourceID]
	if source.RelativePath != "" {
		return source, true
	}
	if binding, _, hasBinding := RBACSubjectBinding(resource); hasBinding {
		if bindingSource, hasBindingSource := resourcesSource[binding.GetID()]; hasBindingSource && bindingSource.RelativePath != "" {
			return bindingSource, true
		}
	}
	return source, ok
}

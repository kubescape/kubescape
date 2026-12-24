package cautils

import (
	"slices"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

// NamespaceFilterSkips reports whether the --include-namespaces or
// --exclude-namespaces selectors leave obj out of the scan. A namespaced object
// is judged by its namespace. A Namespace object has none in its metadata, so
// it is judged by its own name, as the cluster collector does with a
// metadata.name field selector. Any other cluster-scoped object is never
// filtered.
func NamespaceFilterSkips(obj workloadinterface.IMetadata, include, exclude []string) bool {
	if ns := obj.GetNamespace(); ns != "" {
		return namespaceFilterSkips(ns, include, exclude)
	}
	if obj.GetKind() == "Namespace" && obj.GetApiVersion() == "v1" {
		return namespaceFilterSkips(obj.GetName(), include, exclude)
	}
	return false
}

func namespaceFilterSkips(ns string, include, exclude []string) bool {
	if ns == "" {
		// Cluster-scoped resources are never filtered by namespace selectors.
		return false
	}
	if len(include) > 0 {
		return !slices.Contains(include, ns)
	}
	return slices.Contains(exclude, ns)
}

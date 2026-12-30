package cautils

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// NamespaceAcceptsObjects reports whether an object can be created in namespace.
// A namespace that is being deleted still exists, for as long as a finalizer holds
// it, but takes no new objects. The API server sets the deletion timestamp together
// with the Terminating phase. The phase is no use here: a scan removes the status
// of the resources it evaluated.
func NamespaceAcceptsObjects(namespace map[string]any) bool {
	deleted, _, _ := unstructured.NestedString(namespace, "metadata", "deletionTimestamp")
	return deleted == ""
}

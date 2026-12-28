package printer

import (
	"fmt"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

// resourceDisplayName returns the name a report shows for a resource.
//
// A resource created from generateName has no name until the API server assigns
// one. Printing GetName there leaves an empty cell, and two such resources in
// the same namespace then look identical. The generateName prefix with a
// trailing "*" marks the name as assigned at creation.
func resourceDisplayName(resource workloadinterface.IMetadata) string {
	if resource == nil {
		return ""
	}
	if name := resource.GetName(); name != "" {
		return name
	}
	metadata, ok := resource.GetObject()["metadata"].(map[string]any)
	if !ok {
		return ""
	}
	generateName, _ := metadata["generateName"].(string)
	if generateName == "" {
		return ""
	}
	return fmt.Sprintf("%s*", generateName)
}

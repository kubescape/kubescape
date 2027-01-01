package printer

import (
	"fmt"
	"strings"
	"unicode"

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
	generateName := generateNameOf(resource)
	if generateName == "" {
		return ""
	}
	return fmt.Sprintf("%s*", singleLine(generateName))
}

// generateNameOf returns a resource's metadata.generateName, or "" if it has
// none.
func generateNameOf(resource workloadinterface.IMetadata) string {
	if resource == nil {
		return ""
	}
	metadata, ok := resource.GetObject()["metadata"].(map[string]any)
	if !ok {
		return ""
	}
	generateName, _ := metadata["generateName"].(string)
	return generateName
}

// isGenerateNameOnly reports whether resource has a generateName and no name.
func isGenerateNameOnly(resource workloadinterface.IMetadata) bool {
	return generateNameOf(resource) != "" && resource.GetName() == ""
}

// singleLine keeps a manifest-controlled label on one line and free of terminal
// control characters, so it cannot fabricate report lines.
func singleLine(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, name)
}

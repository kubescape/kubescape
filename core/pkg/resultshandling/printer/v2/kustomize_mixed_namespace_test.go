package printer

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mixedNamespaceManifest is a base file holding the Deployment demo twice: as
// a document of its own in namespace prod, and as an item of a List whose
// namespace is itemNamespace, or unset. It returns the hostNetwork line of
// each.
func mixedNamespaceManifest(itemNamespace string, listFirst bool) (manifest string, standaloneLine, itemLine int) {
	standalone := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: prod
spec:
  template:
    spec:
      hostNetwork: true
`
	const standaloneLines, standaloneHostNetwork = 9, 9
	list := `apiVersion: v1
kind: List
items:
- apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: demo
`
	listLines := 11
	if itemNamespace != "" {
		list += "    namespace: " + itemNamespace + "\n"
		listLines++
	}
	list += `  spec:
    template:
      spec:
        hostNetwork: true
`
	if listFirst {
		return list + "---\n" + standalone, listLines + 1 + standaloneHostNetwork, listLines
	}
	return standalone + "---\n" + list, standaloneHostNetwork, standaloneLines + 1 + listLines
}

// mixedNamespaceLocation returns the terminal output, and the line the SARIF,
// GitLab and GitHub Actions printers report, for demo rendered into namespace.
func mixedNamespaceLocation(t *testing.T, manifest, namespace string) (string, int) {
	t.Helper()
	metadata := map[string]any{"name": "demo"}
	if namespace != "" {
		metadata["namespace"] = namespace
	}
	rendered := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   metadata,
		"spec":       map[string]any{"template": map[string]any{"spec": map[string]any{"hostNetwork": true}}},
	}
	session := kustomizeTestSession(t, manifest, rendered, []armotypes.PosturePaths{{DeletePath: "spec.template.spec.hostNetwork"}})
	// The ID kustomizeTestSession gives the resource, whatever its namespace.
	const resourceID = "apps/v1/default/Deployment/demo"
	source := session.ResourceSource[resourceID]
	resolver := newFixReportCache().locationResolver(filepath.Join(source.Path, source.RelativePath), "SARIF")
	require.NotNil(t, resolver)
	control := session.ResourcesResult[resourceID].AssociatedControls[0]
	return renderResourceTable(t, session, true), resolveFixLocation(session, resolver, &control, resourceID).Line
}

func forEachMixedNamespaceManifest(t *testing.T, run func(t *testing.T, itemNamespace, manifest string, standaloneLine, itemLine int)) {
	for _, itemNamespace := range []string{"", "default", "dev"} {
		for _, listFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("item namespace %q, List first %t", itemNamespace, listFirst), func(t *testing.T) {
				manifest, standaloneLine, itemLine := mixedNamespaceManifest(itemNamespace, listFirst)
				run(t, itemNamespace, manifest, standaloneLine, itemLine)
			})
		}
	}
}

// A document keeps its line when the file also holds a List item of the same
// kind and name in another namespace, which an unset one is too.
func TestKustomizeStandaloneNextToAListItemOfAnotherNamespace(t *testing.T) {
	forEachMixedNamespaceManifest(t, func(t *testing.T, _, manifest string, standaloneLine, _ int) {
		out, line := mixedNamespaceLocation(t, manifest, "prod")
		assert.Contains(t, out, fmt.Sprintf("(line %d)", standaloneLine))
		assert.Equal(t, standaloneLine, line)
	})
}

// The item gets its own line, not that of the document.
func TestKustomizeListItemNextToAStandaloneOfAnotherNamespace(t *testing.T) {
	forEachMixedNamespaceManifest(t, func(t *testing.T, itemNamespace, manifest string, _, itemLine int) {
		out, line := mixedNamespaceLocation(t, manifest, itemNamespace)
		assert.Contains(t, out, fmt.Sprintf("(line %d)", itemLine))
		assert.Equal(t, itemLine, line)
	})
}

// A namespace neither of the two has comes from a namespace transformer, which
// could have put either of them there.
func TestKustomizeMixedNamespacesUnderANamespaceTransformer(t *testing.T) {
	forEachMixedNamespaceManifest(t, func(t *testing.T, _, manifest string, _, _ int) {
		out, line := mixedNamespaceLocation(t, manifest, "staging")
		assert.Contains(t, out, "spec.template.spec.hostNetwork")
		assert.NotContains(t, out, "(line ")
		assert.Equal(t, 1, line)
	})
}

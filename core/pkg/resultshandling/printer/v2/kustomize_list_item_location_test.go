package printer

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kustomizeListItemDemo is the Deployment that kustomizeTestSession renders,
// as an item of a List. Its hostNetwork is the field the tests resolve.
const kustomizeListItemDemo = `- apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: demo
    namespace: default
  spec:
    template:
      spec:
        hostNetwork: true
        containers:
        - name: app
          image: nginx:1
`

// kustomizeListItemOther is another item, so that demo is not the first one.
const kustomizeListItemOther = `- apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: other
    namespace: default
  spec:
    template:
      spec:
        containers:
        - name: app
          image: nginx:1
`

const kustomizeListItemHeader = "apiVersion: v1\nkind: List\nitems:\n"

// kustomizeListItemManifests are base files in which the Deployment demo is
// an item of a List, in the ways a scanned file can hold one.
var kustomizeListItemManifests = []struct {
	name     string
	manifest string
}{
	{name: "the second item of a List", manifest: kustomizeListItemHeader + kustomizeListItemOther + kustomizeListItemDemo},
	{name: "the first item of a List", manifest: kustomizeListItemHeader + kustomizeListItemDemo + kustomizeListItemOther},
	{name: "a List with CRLF line breaks", manifest: strings.ReplaceAll(kustomizeListItemHeader+kustomizeListItemOther+kustomizeListItemDemo, "\n", "\r\n")},
	{name: "a List after a byte order mark", manifest: "\ufeff" + kustomizeListItemHeader + kustomizeListItemOther + kustomizeListItemDemo},
	{name: "a List after a comment-only document and another document", manifest: "# generated\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + kustomizeListItemHeader + kustomizeListItemOther + kustomizeListItemDemo},
	{name: "a List of a typed kind", manifest: "apiVersion: apps/v1\nkind: DeploymentList\nitems:\n" + kustomizeListItemOther + kustomizeListItemDemo},
	{name: "a List nested in a List", manifest: kustomizeListItemHeader + kustomizeListItemOther + "- apiVersion: v1\n  kind: List\n  items:\n" + indent(kustomizeListItemDemo, "  ")},
	{name: "a YAML sequence document", manifest: kustomizeListItemOther + kustomizeListItemDemo},
	{name: "a List in flow style", manifest: kustomizeListItemHeader + kustomizeListItemOther + "- {apiVersion: apps/v1, kind: Deployment, metadata: {name: demo, namespace: default},\n   spec: {template: {spec: {\n     hostNetwork: true,\n     containers: [{name: app, image: \"nginx:1\"}]}}}}\n"},
}

// kustomizeListItemRendered is demo as Kustomize renders it from those files.
func kustomizeListItemRendered(hostNetwork bool) map[string]any {
	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo", "namespace": "default"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"hostNetwork": hostNetwork,
					"containers":  []any{map[string]any{"name": "app", "image": "nginx:1"}},
				},
			},
		},
	}
}

func indent(s, prefix string) string {
	lines := strings.SplitAfter(s, "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = prefix + line
		}
	}
	return strings.Join(lines, "")
}

// lineOf returns the line of the last occurrence of text in manifest.
func lineOf(t *testing.T, manifest, text string) int {
	t.Helper()
	i := strings.LastIndex(manifest, text)
	require.GreaterOrEqual(t, i, 0, "%q is not in the manifest", text)
	return strings.Count(manifest[:i], "\n") + 1
}

var kustomizeListItemPaths = []armotypes.PosturePaths{{DeletePath: "spec.template.spec.hostNetwork"}}

// A resource Kustomize rendered from an item of a List got no line in the
// terminal evidence, though a scan of the same file without Kustomize gives
// one: its origin file was searched for a document of its own.
func TestResourceTable_KustomizeListItemResolvesLine(t *testing.T) {
	for _, tt := range kustomizeListItemManifests {
		t.Run(tt.name, func(t *testing.T) {
			session := kustomizeTestSession(t, tt.manifest, kustomizeListItemRendered(true), kustomizeListItemPaths)
			out := renderResourceTable(t, session, true)

			want := lineOf(t, tt.manifest, "hostNetwork: true")
			assert.Contains(t, out, fmt.Sprintf("spec.template.spec.hostNetwork (current: true) (line %d)", want))
		})
	}
}

// SARIF, GitLab and GitHub Actions put such a finding on line 1.
func TestResolveFixLocationOfAKustomizeListItem(t *testing.T) {
	for _, tt := range kustomizeListItemManifests {
		t.Run(tt.name, func(t *testing.T) {
			session := kustomizeTestSession(t, tt.manifest, kustomizeListItemRendered(true), kustomizeListItemPaths)
			const resourceID = "apps/v1/default/Deployment/demo"
			source := session.ResourceSource[resourceID]
			resolver := newFixReportCache().locationResolver(filepath.Join(source.Path, source.RelativePath), "SARIF")
			require.NotNil(t, resolver)
			control := session.ResourcesResult[resourceID].AssociatedControls[0]

			location := resolveFixLocation(session, resolver, &control, resourceID)
			assert.Equal(t, lineOf(t, tt.manifest, "hostNetwork: true"), location.Line)
		})
	}
}

// What holds for a document holds for an item: a field the overlay changed
// has no line, and neither has a resource the file holds twice.
func TestKustomizeListItemWithoutALine(t *testing.T) {
	twice := kustomizeListItemHeader + kustomizeListItemDemo + "---\n" + unindentItem(kustomizeListItemDemo)
	tests := []struct {
		name        string
		manifest    string
		hostNetwork bool
	}{
		{name: "a field the overlay changed", manifest: kustomizeListItemHeader + kustomizeListItemOther + kustomizeListItemDemo, hostNetwork: false},
		{name: "an item that is also a document of the file", manifest: twice, hostNetwork: true},
		{name: "an item twice in a List", manifest: kustomizeListItemHeader + kustomizeListItemDemo + kustomizeListItemDemo, hostNetwork: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := kustomizeTestSession(t, tt.manifest, kustomizeListItemRendered(tt.hostNetwork), kustomizeListItemPaths)
			out := renderResourceTable(t, session, true)
			assert.Contains(t, out, "spec.template.spec.hostNetwork")
			assert.NotContains(t, out, "(line ")
		})
	}
}

// unindentItem turns a List item into a document of its own.
func unindentItem(item string) string {
	lines := strings.SplitAfter(strings.TrimPrefix(item, "- "), "\n")
	for i := 1; i < len(lines); i++ {
		lines[i] = strings.TrimPrefix(lines[i], "  ")
	}
	return strings.Join(lines, "")
}

package fixhandler

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// The scanner reads every manifest in a sequence document, so their workload
// indexes no longer match the file's documents one to one. A fix for one of
// them must not be written into another document; it's refused like a fix
// for a resource inside a List.
func TestYAMLTreeEditor_RefusesFilesWithManifestsInASequenceDocument(t *testing.T) {
	pod := func(name string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\nspec:\n  containers:\n  - name: c\n    image: nginx\n"
	}
	item := "- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: %s\n  spec:\n    containers:\n    - name: c\n      image: nginx\n"
	sequence := ""
	for _, name := range []string{"a", "b"} {
		sequence += fmt.Sprintf(item, name)
	}
	for name, source := range map[string]string{
		"sequence then a pod":               sequence + "---\n" + pod("c"),
		"sequence then non-Kubernetes YAML": sequence + "---\nfoo: bar\n",
		// NewObject returns nil for an unnamed PodList, but the scanner
		// expands it, so its Pod takes workload index 0.
		"typed list in a sequence then a pod": "- apiVersion: v1\n  kind: PodList\n  items:\n" +
			"  - apiVersion: v1\n    kind: Pod\n    metadata:\n      name: a\n    spec:\n      containers:\n      - name: c\n        image: nginx\n" +
			"---\n" + pod("b"),
		// A non-string key makes yaml.v3 decode the item as map[any]any, but
		// the scanner turns the keys into strings and still reads Pod a.
		"pod with a numeric key in a sequence then a pod": "- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: a\n  1: example\n" +
			"  spec:\n    containers:\n    - name: c\n      image: nginx\n" +
			"---\n" + pod("b"),
	} {
		t.Run(name, func(t *testing.T) {
			fixed, err := PrepareYAML(source).Apply(context.Background(), `select(di==0).spec.hostPID |= false`)
			require.Error(t, err, "fixed file:\n%s", fixed)
			require.Contains(t, err.Error(), "unsupported YAML edit")
		})
	}

	// A sequence without manifests, such as an Ansible playbook, doesn't block
	// fixes for the manifests next to it.
	source := "- hosts: all\n  tasks: []\n---\n" + pod("c")
	fixed, err := PrepareYAML(source).Apply(context.Background(), `select(di==0).spec.hostPID |= false`)
	require.NoError(t, err)
	require.Contains(t, fixed, "  hostPID: false\n")
}

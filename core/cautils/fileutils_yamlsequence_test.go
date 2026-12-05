package cautils

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sequencePod(name string) string {
	return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `"},"spec":{"containers":[{"name":"c","image":"nginx"}]}}`
}

func readNames(t *testing.T, input string, format FileFormat) ([]string, error) {
	t.Helper()
	objects, err := ReadFile([]byte(input), format)
	var names []string
	for _, object := range objects {
		names = append(names, object.GetName())
	}
	return names, err
}

// A JSON array of manifests is read by the .json loader, and its error for
// several top-level values asks for one. stdin is always read as YAML
// (stdin.yaml), so the same array piped in must give the same objects.
func TestReadFileYAMLReadsAJSONArrayLikeTheJSONReader(t *testing.T) {
	tests := map[string]string{
		"JSON array":        "[" + sequencePod("first") + "," + sequencePod("second") + "]\n",
		"pretty printed":    "[\n  " + sequencePod("first") + ",\n  " + sequencePod("second") + "\n]\n",
		"nested JSON array": "[[" + sequencePod("first") + "]," + sequencePod("second") + "]\n",
		"array with a List": `[{"apiVersion":"v1","kind":"List","items":[` + sequencePod("first") + `]},` + sequencePod("second") + "]\n",
		"YAML sequence":     "- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: first\n- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: second\n",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			want, err := readNames(t, input, JSON_FILE_FORMAT)
			if name == "YAML sequence" {
				want, err = []string{"first", "second"}, nil
			}
			require.NoError(t, err)
			require.Equal(t, []string{"first", "second"}, want)

			names, err := readNames(t, input, YAML_FILE_FORMAT)
			require.NoError(t, err)
			assert.Equal(t, want, names, "the YAML reader must read the same objects as the JSON reader")

			root := t.TempDir()
			path := filepath.Join(root, "stdin.yaml")
			require.NoError(t, os.WriteFile(path, []byte(input), 0o600))
			loaded, _, err := LoadResourcesFromFiles(context.Background(), path, root, nil)
			require.NoError(t, err)
			assert.Len(t, loaded[path], 2)
		})
	}
}

// A sequence document next to other documents was skipped without an error,
// so the file looked fully scanned.
func TestReadFileYAMLDoesNotDropASequenceDocument(t *testing.T) {
	input := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: first\n---\n" +
		"- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: second\n  spec:\n    hostPID: true\n"
	names, err := readNames(t, input, YAML_FILE_FORMAT)
	require.NoError(t, err)
	assert.Equal(t, []string{"first", "second"}, names)
}

// Sequences that hold no Kubernetes objects, such as an Ansible playbook, are
// ignored like any other YAML that isn't a manifest.
func TestReadFileYAMLIgnoresSequencesWithoutManifests(t *testing.T) {
	tests := map[string]string{
		"playbook":        "- hosts: all\n  tasks:\n    - name: ping\n      ping: {}\n",
		"list of strings": "- a\n- b\n",
		"empty sequence":  "[]\n",
		"bad kind":        "- kind: 7\n",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			names, err := readNames(t, input, YAML_FILE_FORMAT)
			require.NoError(t, err)
			assert.Empty(t, names)
		})
	}
}

// Items of a sequence get the same YAML 1.1 second look as a document of their
// own, and an item that is still invalid is reported by its place in the list.
func TestReadFileYAMLSequenceItemsAreReadLikeDocuments(t *testing.T) {
	item := func(doc []byte) string {
		var lines []string
		for i, line := range strings.Split(strings.TrimSuffix(string(doc), "\n"), "\n") {
			prefix := "  "
			if i == 0 {
				prefix = "- "
			}
			lines = append(lines, prefix+line)
		}
		return strings.Join(lines, "\n") + "\n"
	}

	objs, err := readYamlFile([]byte(item(podWith("true", "false")) + item(podWith("yes", "no"))))
	require.NoError(t, err)
	require.Len(t, objs, 2)
	assert.Equal(t, objs[0].GetObject()["spec"], objs[1].GetObject()["spec"])

	invalid := []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  replicas: \"many\"\n")
	objs, err = readYamlFile([]byte(item(podWith("true", "false")) + item(invalid)))
	require.Len(t, objs, 2)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "document 1, item 2")
	assert.Contains(t, err.Error(), "structurally invalid")
}

// A sequence item without apiVersion isn't read as a manifest, even when its
// kind isn't a string, so it doesn't fail the manifests next to it.
func TestReadFileYAMLSkipsSequenceItemsWithoutAPIVersion(t *testing.T) {
	input := "- kind: 7\n- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: first\n" +
		"---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: second\n"
	names, err := readNames(t, input, YAML_FILE_FORMAT)
	require.NoError(t, err)
	assert.Equal(t, []string{"first", "second"}, names)
}

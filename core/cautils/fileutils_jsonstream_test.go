package cautils

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
)

func streamPod(name string) string {
	return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `"},"spec":{"containers":[{"name":"c","image":"nginx"}]}}`
}

// kubectlNames reads input the way kubectl does and returns the names of the
// objects it would apply.
func kubectlNames(t *testing.T, input string) ([]string, error) {
	t.Helper()
	decoder := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader([]byte(input)), 4096)
	var names []string
	for {
		var object struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		err := decoder.Decode(&object)
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return names, err
		}
		names = append(names, object.Metadata.Name)
	}
}

func objectNames(t *testing.T, input string) ([]string, error) {
	t.Helper()
	objects, err := ReadFile([]byte(input), YAML_FILE_FORMAT)
	var names []string
	for _, object := range objects {
		names = append(names, object.GetName())
	}
	return names, err
}

// TestReadFileYAMLKeepsEveryObjectOfAJSONStream checks JSON objects written one after
// another (what `jq '.items[]'` and `jq -c` print) in a YAML input, which is also how
// stdin is read. kubectl reads every object; the scan must too.
func TestReadFileYAMLKeepsEveryObjectOfAJSONStream(t *testing.T) {
	pretty := func(name string) string { return strings.ReplaceAll(streamPod(name), ",", ",\n  ") }
	tests := map[string]string{
		"two objects on separate lines": streamPod("first") + "\n" + streamPod("second") + "\n",
		"three objects, jq -c style":    streamPod("first") + "\n" + streamPod("second") + "\n" + streamPod("third") + "\n",
		"pretty printed objects":        pretty("first") + "\n" + pretty("second") + "\n",
		"no space between objects":      streamPod("first") + streamPod("second"),
		"CRLF line breaks":              streamPod("first") + "\r\n" + streamPod("second") + "\r\n",
		"byte order mark":               utf8BOM + streamPod("first") + "\n" + streamPod("second") + "\n",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			want, err := kubectlNames(t, strings.TrimPrefix(input, utf8BOM))
			require.NoError(t, err, "kubectl's decoder must read the input")
			require.Greater(t, len(want), 1)

			names, err := objectNames(t, input)
			require.NoError(t, err)
			assert.Equal(t, want, names, "every object kubectl would apply must be scanned")

			root := t.TempDir()
			path := filepath.Join(root, "stdin.yaml")
			require.NoError(t, os.WriteFile(path, []byte(input), 0o600))
			loaded, _, err := LoadResourcesFromFiles(context.Background(), path, root, nil)
			require.NoError(t, err)
			var loadedNames []string
			for _, object := range loaded[path] {
				loadedNames = append(loadedNames, object.GetName())
			}
			assert.Equal(t, want, loadedNames)
		})
	}
}

// After more than one object the input is a JSON stream, so what follows has to
// be JSON objects too. kubectl fails there; the objects already read are kept
// and the rest is reported instead of being dropped.
func TestReadFileYAMLReportsWhatFollowsAJSONStream(t *testing.T) {
	tests := map[string]string{
		"text":          streamPod("first") + "\n" + streamPod("second") + "\nnot json\n",
		"YAML document": streamPod("first") + "\n" + streamPod("second") + "\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: third\n",
		"a string":      streamPod("first") + "\n" + streamPod("second") + "\n\"third\"\n",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			_, kubectlErr := kubectlNames(t, input)
			require.Error(t, kubectlErr, "kubectl's decoder fails on this input")

			names, err := objectNames(t, input)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "JSON stream, after object 2")
			assert.Equal(t, []string{"first", "second"}, names)
		})
	}
}

// Input that isn't a stream of several JSON objects is read as before, which is
// also what kubectl reads.
func TestReadFileYAMLKeepsOtherDocumentsAsTheyWere(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"one JSON object", streamPod("only") + "\n", []string{"only"}},
		{"flow mapping that isn't JSON", "{apiVersion: v1, kind: Pod, metadata: {name: only}}\n", []string{"only"}},
		{"JSON object then a YAML document", streamPod("first") + "\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: second\n", []string{"first", "second"}},
		// kubectl reads this as YAML too, and drops "third" the same way.
		{"YAML document then JSON objects", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: first\n---\n" + streamPod("second") + "\n" + streamPod("third") + "\n", []string{"first", "second"}},
	}
	for _, tt := range tests {
		input, want := tt.input, tt.want
		t.Run(tt.name, func(t *testing.T) {
			kubectl, err := kubectlNames(t, input)
			require.NoError(t, err)
			require.Equal(t, want, kubectl)

			names, err := objectNames(t, input)
			require.NoError(t, err)
			assert.Equal(t, want, names)
		})
	}
}

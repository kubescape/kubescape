package pss

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// compactJSON returns the JSON the decoder turns the YAML document doc into,
// which is what a workload's position used to be searched for.
func compactJSON(t *testing.T, doc string) string {
	t.Helper()
	out, err := yaml.YAMLToJSON([]byte(doc))
	require.NoError(t, err)
	return string(out)
}

// A YAML comment that holds a workload's own compact JSON is not where the
// workload is: the workload is at its YAML, wherever the comment is.
func TestParseLocalWorkloadSources_JSONInAComment(t *testing.T) {
	pod := sourcePod("two")
	podJSON := compactJSON(t, pod)
	list := "apiVersion: v1\nkind: List\nitems:\n" + listItem("a") + listItem("b")
	listJSON := compactJSON(t, list)
	nullMetadata := "apiVersion: v1\nkind: Pod\nmetadata: null\nspec:\n  containers:\n  - name: app\n    image: nginx\n"

	for _, tc := range []struct {
		name    string
		file    string
		content string
		want    []listSource
	}{
		{
			name:    "comment before the workload",
			file:    "pod.yaml",
			content: "# " + podJSON + "\n" + pod,
			want:    []listSource{{"two", 2, 1}},
		},
		{
			name:    "comment at the end of the first line",
			file:    "pod.yaml",
			content: strings.Replace(pod, "apiVersion: v1\n", "apiVersion: v1 # "+podJSON+"\n", 1),
			want:    []listSource{{"two", 1, 1}},
		},
		{
			name:    "comment after the workload",
			file:    "pod.yaml",
			content: pod + "# " + podJSON + "\n",
			want:    []listSource{{"two", 1, 1}},
		},
		{
			name:    "indented comment",
			file:    "pod.yaml",
			content: "  # " + podJSON + "\n" + pod,
			want:    []listSource{{"two", 2, 1}},
		},
		{
			name:    "second document",
			file:    "pods.yaml",
			content: sourcePod("one") + "---\n# " + podJSON + "\n" + pod,
			want:    []listSource{{"one", 1, 1}, {"two", 11, 1}},
		},
		{
			name:    "first document, in the other order",
			file:    "pods.yaml",
			content: "# " + podJSON + "\n" + pod + "---\n" + sourcePod("one"),
			want:    []listSource{{"two", 2, 1}, {"one", 11, 1}},
		},
		{
			name:    "the comment of one document holds the next one's JSON",
			file:    "pods.yaml",
			content: sourcePod("one") + "# " + podJSON + "\n---\n" + pod,
			want:    []listSource{{"one", 1, 1}, {"two", 11, 1}},
		},
		{
			name:    "List items",
			file:    "list.yaml",
			content: "# " + listJSON + "\n" + list,
			want:    []listSource{{"a", 5, 3}, {"b", 13, 3}},
		},
		{
			name:    "comment before a List written as JSON",
			file:    "list.yaml",
			content: "# a list\n" + listJSON + "\n",
			want: []listSource{
				{"a", 2, 1 + strings.Index(listJSON, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a"}`)},
				{"b", 2, 1 + strings.Index(listJSON, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"b"}`)},
			},
		},
		{
			name:    "null metadata",
			file:    "pod.yaml",
			content: "# " + compactJSON(t, nullMetadata) + "\n" + nullMetadata,
			want:    []listSource{{"", 2, 1}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertListSources(t, tc.file, tc.content, tc.want)
		})
	}
}

// A JSON document is still read as written: its records are found where they
// start, also when they follow one another on one line.
func TestParseLocalWorkloadSources_JSONRecordsStayVerbatim(t *testing.T) {
	podJSON := compactJSON(t, sourcePod("a"))
	other := compactJSON(t, sourcePod("b"))
	assertListSources(t, "stream.json", podJSON+" "+other+"\n"+podJSON+"\n", []listSource{
		{"a", 1, 1}, {"b", 1, len(podJSON) + 2}, {"a", 2, 1},
	})
}

// A YAML flow mapping starts with "{" too, and the decoder tries it as JSON
// before it reads it as YAML. Its comment is not where the workload is either.
func TestParseLocalWorkloadSources_JSONInACommentAfterAFlowMapping(t *testing.T) {
	flow := "{apiVersion: v1, kind: Pod, metadata: {name: a}, spec: {containers: [{name: app, image: nginx}]}}"
	assertListSources(t, "pod.yaml", flow+" # "+compactJSON(t, flow)+"\n", []listSource{{"a", 1, 1}})
}

// A JSON document after a byte order mark is still found as written, after the
// mark, which is three bytes and one UTF-16 code unit.
func TestParseLocalWorkloadSources_JSONAfterAByteOrderMark(t *testing.T) {
	podJSON := compactJSON(t, sourcePod("a"))
	path := filepath.Join(t.TempDir(), "bom.yaml")
	require.NoError(t, os.WriteFile(path, []byte(sourcePod("z")+"---\n\uFEFF"+podJSON+"\n"), 0o600))
	workloads, err := ParseLocalWorkloadSources([]string{path})
	require.NoError(t, err)
	require.Len(t, workloads, 2)
	require.NotNil(t, workloads[1].Source)
	assert.Equal(t, Source{File: path, Line: 10, Column: 4, UTF16Column: 2}, *workloads[1].Source)
}

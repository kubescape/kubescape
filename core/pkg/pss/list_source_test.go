package pss

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listItem indents sourcePod(name) as an item of a YAML sequence, starting at
// the "- " of the item.
func listItem(name string) string {
	return "- " + strings.ReplaceAll(strings.TrimSuffix(sourcePod(name), "\n"), "\n", "\n  ") + "\n"
}

// TestParseLocalWorkloadSources_ListItems checks that a workload read from a
// List is located at its own item, as `kubescape scan` locates it, and not at
// the List that holds it.
func TestParseLocalWorkloadSources_ListItems(t *testing.T) {
	jsonPod := func(name string) string {
		return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `"},"spec":{"containers":[{"name":"app","image":"nginx"}]}}`
	}
	service := "- apiVersion: v1\n  kind: Service\n  metadata:\n    name: svc\n"

	type want struct {
		name         string
		line, column int
	}
	for _, tc := range []struct {
		name    string
		file    string
		content string
		want    []want
	}{
		{
			name:    "YAML List after a Pod",
			file:    "list.yaml",
			content: sourcePod("a") + "---\n# a list\napiVersion: v1\nkind: List\nitems:\n" + listItem("b") + listItem("c"),
			want:    []want{{"a", 1, 1}, {"b", 14, 3}, {"c", 22, 3}},
		},
		{
			name:    "YAML List before a Pod",
			file:    "list-first.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n" + listItem("b") + listItem("c") + "---\n" + sourcePod("a"),
			want:    []want{{"b", 4, 3}, {"c", 12, 3}, {"a", 21, 1}},
		},
		{
			name:    "items written before kind",
			file:    "items-first.yaml",
			content: "items:\n" + listItem("b") + "apiVersion: v1\nkind: List\n",
			want:    []want{{"b", 2, 3}},
		},
		{
			name:    "a skipped item keeps the others on their own lines",
			file:    "skipped.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n" + service + listItem("b"),
			want:    []want{{"b", 8, 3}},
		},
		{
			name:    "typed PodList whose items have no kind",
			file:    "podlist.yaml",
			content: "apiVersion: v1\nkind: PodList\nitems:\n- metadata:\n    name: b\n  spec:\n    containers:\n    - name: app\n      image: nginx\n",
			want:    []want{{"b", 4, 3}},
		},
		{
			name: "nested List",
			file: "nested.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n" + listItem("b") +
				"- apiVersion: v1\n  kind: List\n  items:\n" +
				"  " + strings.ReplaceAll(strings.TrimSuffix(listItem("c"), "\n"), "\n", "\n  ") + "\n",
			want: []want{{"b", 4, 3}, {"c", 15, 5}},
		},
		{
			name:    "flow sequence on one line",
			file:    "flow.yaml",
			content: "apiVersion: v1\nkind: List\nitems: [" + jsonPod("b") + ", " + jsonPod("c") + "]\n",
			want:    []want{{"b", 3, 9}, {"c", 3, 11 + len(jsonPod("b"))}},
		},
		{
			name:    "List in a multi-document file with empty documents",
			file:    "empties.yaml",
			content: "---\n# only a comment\n---\nnull\n---\napiVersion: v1\nkind: List\nitems:\n" + listItem("b"),
			want:    []want{{"b", 9, 3}},
		},
		{
			name:    "CRLF line endings",
			file:    "crlf.yaml",
			content: strings.ReplaceAll("apiVersion: v1\nkind: List\nitems:\n"+listItem("b")+listItem("c"), "\n", "\r\n"),
			want:    []want{{"b", 4, 3}, {"c", 12, 3}},
		},
		{
			name:    "JSON List",
			file:    "list.json",
			content: "{\"apiVersion\":\"v1\",\"kind\":\"List\",\"items\":[\n  " + jsonPod("b") + ",\n  " + jsonPod("c") + "\n]}\n",
			want:    []want{{"b", 2, 3}, {"c", 3, 3}},
		},
		{
			name:    "JSON List after another record on the same line",
			file:    "stream.json",
			content: jsonPod("a") + " {\"kind\":\"List\",\"apiVersion\":\"v1\",\"items\":[" + jsonPod("b") + "]}\n",
			want:    []want{{"a", 1, 1}, {"b", 1, len(jsonPod("a")) + 2 + len(`{"kind":"List","apiVersion":"v1","items":[`)}},
		},
		{
			name:    "an empty List",
			file:    "empty.yaml",
			content: "apiVersion: v1\nkind: List\nitems: []\n---\n" + sourcePod("a"),
			want:    []want{{"a", 5, 1}},
		},
		{
			name:    "items not in name order",
			file:    "order.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n" + listItem("z") + listItem("a"),
			want:    []want{{"z", 4, 3}, {"a", 12, 3}},
		},
		{
			name:    "identical items",
			file:    "identical.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n" + listItem("b") + listItem("b"),
			want:    []want{{"b", 4, 3}, {"b", 12, 3}},
		},
		{
			name: "typed PodList with a null kind and apiVersion",
			file: "podlist-null.yaml",
			content: "apiVersion: v1\nkind: PodList\nitems:\n" +
				"- kind: null\n  metadata: {name: b}\n  spec: {containers: [{name: c, image: nginx}]}\n" +
				"- kind: ~\n  apiVersion: null\n  metadata: {name: c}\n  spec: {containers: [{name: c, image: nginx}]}\n",
			want: []want{{"b", 4, 3}, {"c", 7, 3}},
		},
		{
			name: "a List of skipped items before another List",
			file: "skipped-list.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n" + service + "---\n" +
				"apiVersion: v1\nkind: List\nitems:\n" + listItem("b"),
			want: []want{{"b", 12, 3}},
		},
		{
			name: "items that merge a shared base",
			file: "merge.yaml",
			content: "apiVersion: v1\nkind: List\nbase: &base {apiVersion: v1, kind: Pod, spec: {containers: [{name: c, image: nginx}]}}\n" +
				"items:\n- <<: *base\n  metadata: {name: b}\n- <<: *base\n  metadata: {name: c}\n",
			want: []want{{"b", 5, 3}, {"c", 7, 3}},
		},
		{
			name:    "an anchored items sequence",
			file:    "anchored-items.yaml",
			content: "apiVersion: v1\nkind: List\nitems: &items\n" + listItem("b"),
			want:    []want{{"b", 4, 3}},
		},
		{
			name:    "nested JSON List",
			file:    "nested.json",
			content: `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"List","items":[` + jsonPod("b") + `]}]}`,
			want:    []want{{"b", 1, 1 + len(`{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"List","items":[`)}},
		},
		{
			name:    "JSON item after a tab",
			file:    "tab.json",
			content: "{\"apiVersion\":\"v1\",\"kind\":\"List\",\"items\":[\n\t" + jsonPod("b") + "]}",
			want:    []want{{"b", 2, 2}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.file)
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0600))

			workloads, err := ParseLocalWorkloadSources([]string{path})
			require.NoError(t, err)

			got := make([]want, 0, len(workloads))
			for _, w := range workloads {
				require.NotNil(t, w.Source, w.GetName())
				assert.Equal(t, path, w.Source.File)
				got = append(got, want{w.GetName(), w.Source.Line, w.Source.Column})
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestParseLocalWorkloadSources_ListItemsThatCannotBeLocated checks the cases
// where an item's own position is unknown or belongs to another object: the
// item is then located at its List, as before, and never at another item.
func TestParseLocalWorkloadSources_ListItemsThatCannotBeLocated(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    [][2]int
	}{
		{
			// The second item is an alias of the first: its own position is
			// the alias, and the anchored node is the other item's line.
			name: "an item that is an alias",
			content: "apiVersion: v1\nkind: List\nitems:\n- &pod\n  apiVersion: v1\n  kind: Pod\n  metadata:\n    name: a\n" +
				"  spec:\n    containers:\n    - name: app\n      image: nginx\n- *pod\n",
			want: [][2]int{{4, 3}, {1, 1}},
		},
		{
			// Which of two "items" keys the decoder keeps is not something
			// the position lookup can know, so neither one is used.
			name:    "items written twice",
			content: "apiVersion: v1\nkind: List\nitems:\n" + listItem("old") + "items:\n" + listItem("new"),
			want:    [][2]int{{1, 1}},
		},
		{
			name:    "items written twice in JSON",
			content: `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"old"}}],` + "\n" + `"items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"new"}}]}`,
			want:    [][2]int{{1, 1}},
		},
		{
			// The second item is an alias of the nested List: neither it
			// nor its Pod has a position of its own.
			name: "an item that is an alias of a nested List",
			content: "apiVersion: v1\nkind: List\nitems:\n- &inner\n  apiVersion: v1\n  kind: List\n  items:\n" +
				"  - {apiVersion: v1, kind: Pod, metadata: {name: b}, spec: {containers: [{name: c, image: nginx}]}}\n- *inner\n",
			want: [][2]int{{8, 5}, {1, 1}},
		},
		{
			name:    "items that are an alias of a sequence",
			content: "apiVersion: v1\nkind: List\nx: &items\n" + listItem("b") + "items: *items\n",
			want:    [][2]int{{1, 1}},
		},
		{
			name:    "items taken from a merge key",
			content: "base: &base\n  items:\n" + "  " + strings.ReplaceAll(strings.TrimSuffix(listItem("b"), "\n"), "\n", "\n  ") + "\n" + "apiVersion: v1\nkind: List\n<<: *base\n",
			want:    [][2]int{{1, 1}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "list.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0600))

			workloads, err := ParseLocalWorkloadSources([]string{path})
			require.NoError(t, err)
			got := make([][2]int, 0, len(workloads))
			for _, w := range workloads {
				require.NotNil(t, w.Source, w.GetName())
				got = append(got, [2]int{w.Source.Line, w.Source.Column})
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestParseLocalWorkloadSources_ListWithAnAliasOrMergeKey checks a List whose
// mapping has an alias key or a "<<" merge key. Either can stand for "items",
// and the decoder may keep their items in place of the written ones, so no
// item node is certain: every item keeps the List's position, also in a
// nested List and a typed list.
func TestParseLocalWorkloadSources_ListWithAnAliasOrMergeKey(t *testing.T) {
	pod := func(name string) string {
		return "{apiVersion: v1, kind: Pod, metadata: {name: " + name + "}, spec: {containers: [{name: c, image: nginx}]}}"
	}
	for _, tc := range []struct {
		name    string
		file    string
		content string
		want    []listSource
	}{
		{
			name: "an alias key that resolves to items, after items",
			file: "alias-key.yaml",
			content: "apiVersion: v1\nkind: List\nitems: [" + pod("p1") + ", " + pod("p2") + "]\n" +
				"note: &k items\n*k : [" + pod("q1") + ", " + pod("q2") + "]\n",
			want: []listSource{{"q1", 1, 1}, {"q2", 1, 1}},
		},
		{
			name: "items, then a merge key with its own items",
			file: "merge-after.yaml",
			content: "apiVersion: v1\nkind: List\nbase: &base\n  items: [" + pod("merged") + "]\n" +
				"items: [" + pod("explicit") + "]\n<<: *base\n",
			want: []listSource{{"merged", 1, 1}},
		},
		{
			name: "a merge key before items",
			file: "merge-before.yaml",
			content: "apiVersion: v1\nkind: List\nbase: &base\n  items: [" + pod("merged") + "]\n" +
				"<<: *base\nitems: [" + pod("explicit") + "]\n",
			want: []listSource{{"explicit", 1, 1}},
		},
		{
			name:    "a merge key that does not hold items",
			file:    "merge-other.yaml",
			content: "base: &base {apiVersion: v1}\nkind: List\n<<: *base\nitems:\n" + listItem("b"),
			want:    []listSource{{"b", 1, 1}},
		},
		{
			// The nested List's items are located at the nested List, the
			// outer item, as for any nested item that cannot be located.
			name: "a nested List with a merge key",
			file: "nested.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n" + listItem("a") +
				"- apiVersion: v1\n  kind: List\n  base: &base\n    items: [" + pod("merged") + "]\n" +
				"  items: [" + pod("explicit") + "]\n  <<: *base\n",
			want: []listSource{{"a", 4, 3}, {"merged", 12, 3}},
		},
		{
			// "aXRlbXM=" is the Base64 of "items".
			name: "a binary key that decodes to items, after items",
			file: "binary-after.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n- " + pod("p") +
				"\n!!binary aXRlbXM=:\n- " + pod("q") + "\n",
			want: []listSource{{"q", 1, 1}},
		},
		{
			name: "a binary key with the long form of its tag, before items",
			file: "binary-before.yaml",
			content: "apiVersion: v1\nkind: List\n!<tag:yaml.org,2002:binary> aXRlbXM=:\n- " + pod("p") +
				"\nitems:\n- " + pod("q") + "\n",
			want: []listSource{{"q", 1, 1}},
		},
		{
			name: "a typed PodList with an alias key",
			file: "podlist.yaml",
			content: "apiVersion: v1\nkind: PodList\nitems: [" + pod("p1") + "]\n" +
				"note: &k items\n*k : [" + pod("q1") + "]\n",
			want: []listSource{{"q1", 1, 1}},
		},
		{
			// Aliases and merge keys inside an item don't change which node
			// the item is.
			name: "aliases and merge keys inside items",
			file: "inside.yaml",
			content: "apiVersion: v1\nkind: List\nitems:\n" +
				"- apiVersion: v1\n  kind: Pod\n  metadata: {name: a, labels: &labels {app: web}}\n  spec: &spec {containers: [{name: c, image: nginx}]}\n" +
				"- <<: {apiVersion: v1, kind: Pod}\n  metadata: {name: b, labels: *labels}\n  spec: *spec\n",
			want: []listSource{{"a", 4, 3}, {"b", 8, 3}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertListSources(t, tc.file, tc.content, tc.want)
		})
	}
}

// TestParseLocalWorkloadSourcesFromReader_ListHasNoSource checks that a List
// read from stdin still gives its items no Source.
func TestParseLocalWorkloadSourcesFromReader_ListHasNoSource(t *testing.T) {
	workloads, err := ParseLocalWorkloadSourcesFromReader(strings.NewReader("apiVersion: v1\nkind: List\nitems:\n"+listItem("b")), "stdin")
	require.NoError(t, err)
	require.Len(t, workloads, 1)
	assert.Equal(t, "b", workloads[0].GetName())
	assert.Nil(t, workloads[0].Source)
}

// TestAggregateLocal_ListItemSource checks that the result of a failing List
// item, which every output format locates by, carries the item's line.
func TestAggregateLocal_ListItemSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.yaml")
	privileged := strings.Replace(listItem("bad"), "      image: nginx\n",
		"      image: nginx\n      securityContext:\n        privileged: true\n", 1)
	require.NoError(t, os.WriteFile(path, []byte("apiVersion: v1\nkind: List\nitems:\n"+listItem("good")+privileged), 0600))

	workloads, err := ParseLocalWorkloadSources([]string{path})
	require.NoError(t, err)

	result := AggregateLocal("", workloads, Baseline)
	require.Len(t, result.Results, 2)
	sources := map[string]*Source{}
	for _, r := range result.Results {
		sources[r.Name] = r.Source
	}
	assert.Equal(t, &Source{File: path, Line: 4, Column: 3, UTF16Column: 3}, sources["good"])
	assert.Equal(t, &Source{File: path, Line: 12, Column: 3, UTF16Column: 3}, sources["bad"])
	require.Len(t, result.FailingResults(), 1)
	assert.Equal(t, "bad", result.FailingResults()[0].Name)
}

// TestParseLocalWorkloadSources_ListItemsAfterOtherLineBreaks checks items
// that follow a line break other than "\n". The YAML parser also ends a line
// at a CR, a NEL and the Unicode line and paragraph separators, also inside a
// quoted string, so counting only "\n" put each later item on the next
// item's line. Lines are still counted by "\n", as everywhere else.
func TestParseLocalWorkloadSources_ListItemsAfterOtherLineBreaks(t *testing.T) {
	annotated := func(name, value string) string {
		return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `","annotations":{"a":"` + value + `"}}}`
	}
	for _, sep := range []struct{ name, text string }{
		{"line separator", "\u2028"},
		{"paragraph separator", "\u2029"},
		{"next line", "\u0085"},
	} {
		t.Run("JSON string with a "+sep.name, func(t *testing.T) {
			content := `{"apiVersion":"v1","kind":"List","items":[` + "\n" +
				annotated("a", "x"+sep.text+"y") + ",\n" + annotated("b", "") + ",\n" + annotated("c", "") + "\n]}\n"
			assertListSources(t, "list.json", content, []listSource{{"a", 2, 1}, {"b", 3, 1}, {"c", 4, 1}})
		})
		t.Run("YAML string with a "+sep.name, func(t *testing.T) {
			content := "apiVersion: v1\nkind: List\nitems:\n" +
				"- apiVersion: v1\n  kind: Pod\n  metadata: {name: a, annotations: {x: \"p" + sep.text + "q\"}}\n" +
				"- apiVersion: v1\n  kind: Pod\n  metadata: {name: b}\n" +
				"- apiVersion: v1\n  kind: Pod\n  metadata: {name: c}\n"
			assertListSources(t, "list.yaml", content, []listSource{{"a", 4, 3}, {"b", 7, 3}, {"c", 10, 3}})
		})
	}
	t.Run("CR line endings", func(t *testing.T) {
		// Without "\n" the file is one line, and each item is at its column.
		content := "apiVersion: v1\rkind: List\ritems:\r- apiVersion: v1\r  kind: Pod\r  metadata: {name: a}\r" +
			"- apiVersion: v1\r  kind: Pod\r  metadata: {name: b}\n"
		a := strings.Index(content, "apiVersion: v1\r  kind: Pod\r  metadata: {name: a}")
		b := strings.Index(content, "apiVersion: v1\r  kind: Pod\r  metadata: {name: b}")
		assertListSources(t, "cr.yaml", content, []listSource{{"a", 1, a + 1}, {"b", 1, b + 1}})
	})
	t.Run("several items on each line, after line separators and multibyte characters, with CRLF", func(t *testing.T) {
		// Items on one line are found from the item before them on it.
		first := "  " + annotated("a", "café\u2028☕") + ", " + annotated("b", "") + ","
		second := "  " + annotated("c", "ü") + ", " + annotated("d", "")
		content := `{"apiVersion":"v1","kind":"List","items":[` + "\r\n" + first + "\r\n" + second + "\r\n]}\r\n"
		assertListSources(t, "lines.json", content, []listSource{
			{"a", 2, 3}, {"b", 2, strings.Index(first, annotated("b", "")) + 1},
			{"c", 3, 3}, {"d", 3, strings.Index(second, annotated("d", "")) + 1},
		})
	})
	t.Run("a nested List on one line whose item falls back to it", func(t *testing.T) {
		// The aliased item is located at the nested List, which is earlier
		// on the line than the item located before it.
		line := "items: [{apiVersion: v1, kind: List, items: [&p {apiVersion: v1, kind: Pod, metadata: {name: b}}, *p]}]\n"
		content := "apiVersion: v1\nkind: List\n" + line
		assertListSources(t, "nested-flow.yaml", content, []listSource{
			{"b", 3, strings.Index(line, "&p") + 1}, {"b", 3, strings.Index(line, "{apiVersion: v1, kind: List") + 1},
		})
	})
	t.Run("multibyte characters before an item on its line", func(t *testing.T) {
		// Columns count bytes, as for every other position.
		line := "items: [{apiVersion: v1, kind: Pod, metadata: {name: b, annotations: {a: \"café☕\"}}}, {apiVersion: v1, kind: Pod, metadata: {name: c}}]\n"
		content := "apiVersion: v1\nkind: List\n" + line
		c := strings.Index(line, "{apiVersion: v1, kind: Pod, metadata: {name: c}}")
		assertListSources(t, "flow.yaml", content, []listSource{{"b", 3, 9}, {"c", 3, c + 1}})
	})
}

// listSource is a workload's name and position, in file order.
type listSource struct {
	name         string
	line, column int
}

func assertListSources(t *testing.T, file, content string, want []listSource) {
	t.Helper()
	path := filepath.Join(t.TempDir(), file)
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
	workloads, err := ParseLocalWorkloadSources([]string{path})
	require.NoError(t, err)
	got := make([]listSource, 0, len(workloads))
	for _, w := range workloads {
		require.NotNil(t, w.Source, w.GetName())
		got = append(got, listSource{w.GetName(), w.Source.Line, w.Source.Column})
	}
	assert.Equal(t, want, got)
}

// TestParseLocalWorkloadSources_RejectedListStillFails checks that a List that
// cannot be expanded still fails the file, as before, also when a valid List
// follows it.
func TestParseLocalWorkloadSources_RejectedListStillFails(t *testing.T) {
	for _, tc := range []struct{ name, content, err string }{
		{"items that are not an array", "apiVersion: v1\nkind: List\nitems: 3\n", "List.items must be an array"},
		{"null items", "apiVersion: v1\nkind: List\nitems: null\n", "List.items must be an array"},
		{"a null item", "apiVersion: v1\nkind: List\nitems:\n- null\n", "List.items[0] is not a Kubernetes object"},
		{"an item of a List with a null kind", "apiVersion: v1\nkind: List\nitems:\n- kind: null\n  metadata: {name: b}\n", "List.items[0]: kind is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "list.yaml")
			content := tc.content + "---\napiVersion: v1\nkind: List\nitems:\n" + listItem("b")
			require.NoError(t, os.WriteFile(path, []byte(content), 0600))
			_, err := ParseLocalWorkloadSources([]string{path})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
		})
	}
}

// BenchmarkParseLocalWorkloadSources_List measures locating the items of a
// List of n Pods, in block YAML and in JSON on one line.
// A byte order mark at the start of a later document takes no column in the
// parser's positions, but is part of the line in the file.
func TestRecordTextLocationsAfterAByteOrderMark(t *testing.T) {
	const bom = "\uFEFF"
	flow := bom + "{apiVersion: v1, kind: List, items: [{apiVersion: v1, kind: Pod, metadata: {name: a}}, {apiVersion: v1, kind: Pod, metadata: {name: b}}]}\n"
	column := func(name string) int {
		return strings.Index(flow, "{apiVersion: v1, kind: Pod, metadata: {name: "+name+"}}") + 1
	}
	first := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: z}\n---\n"
	path := filepath.Join(t.TempDir(), "bom.yaml")
	require.NoError(t, os.WriteFile(path, []byte(first+flow), 0o600))
	workloads, err := ParseLocalWorkloadSources([]string{path})
	require.NoError(t, err)
	require.Len(t, workloads, 2)
	for i, name := range []string{"a", "b"} {
		require.NotNil(t, workloads[i].Source)
		// The mark is three bytes and one UTF-16 code unit.
		assert.Equal(t, Source{File: path, Line: 5, Column: column(name), UTF16Column: column(name) - 2}, *workloads[i].Source, name)
	}

	// On a later line, the items are where they would be without the mark.
	block := bom + "apiVersion: v1\nkind: List\nitems:\n" + listItem("c")
	assertListSources(t, "block.yaml", first+block, []listSource{{"c", 8, 3}})
}

// The Lists of a JSON stream share the index of their document: each item is
// at its own place, whether the Lists are on one line or on their own.
func TestParseLocalWorkloadSources_ListsInAJSONStream(t *testing.T) {
	list := func(names ...string) string {
		items := make([]string, len(names))
		for i, name := range names {
			items[i] = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `"}}`
		}
		return `{"apiVersion":"v1","kind":"List","items":[` + strings.Join(items, ",") + `]}`
	}
	at := func(line, name string) int {
		return strings.Index(line, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"`+name+`"}}`) + 1
	}
	first := list("a", "b") + " " + list("c")
	second := "  " + list("d") + list("a", "e")
	assertListSources(t, "stream.json", first+"\n\n"+second+"\n", []listSource{
		{"a", 1, at(first, "a")}, {"b", 1, at(first, "b")}, {"c", 1, at(first, "c")},
		{"d", 3, at(second, "d")}, {"a", 3, at(second, "a")}, {"e", 3, at(second, "e")},
	})
}

// BenchmarkParseLocalWorkloadSources_ListStream reads many small Lists from
// one JSON stream, on one line each and all on one line.
func BenchmarkParseLocalWorkloadSources_ListStream(b *testing.B) {
	for _, n := range []int{1000, 5000} {
		for _, input := range []struct{ name, separator string }{{"lines", "\n"}, {"one line", " "}} {
			lists := make([]string, n)
			for i := range lists {
				lists[i] = `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-` + strconv.Itoa(i) + `"},"spec":{"containers":[{"name":"app","image":"nginx"}]}}]}`
			}
			path := filepath.Join(b.TempDir(), "stream.json")
			require.NoError(b, os.WriteFile(path, []byte(strings.Join(lists, input.separator)), 0o600))
			b.Run(input.name+"/"+strconv.Itoa(n), func(b *testing.B) {
				for b.Loop() {
					workloads, err := ParseLocalWorkloadSources([]string{path})
					if err != nil || len(workloads) != n {
						b.Fatalf("got %d workloads, err %v", len(workloads), err)
					}
				}
			})
		}
	}
}

func BenchmarkParseLocalWorkloadSources_List(b *testing.B) {
	for _, n := range []int{1000, 5000} {
		var yamlList, jsonList strings.Builder
		yamlList.WriteString("apiVersion: v1\nkind: List\nitems:\n")
		jsonList.WriteString(`{"apiVersion":"v1","kind":"List","items":[`)
		for i := range n {
			name := "pod-" + strconv.Itoa(i)
			yamlList.WriteString(listItem(name))
			if i > 0 {
				jsonList.WriteString(",")
			}
			jsonList.WriteString(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `"},"spec":{"containers":[{"name":"app","image":"nginx"}]}}`)
		}
		jsonList.WriteString("]}")
		for _, input := range []struct{ file, content string }{
			{"list.yaml", yamlList.String()},
			{"list.json", jsonList.String()},
		} {
			path := filepath.Join(b.TempDir(), input.file)
			require.NoError(b, os.WriteFile(path, []byte(input.content), 0600))
			b.Run(input.file+"/"+strconv.Itoa(n), func(b *testing.B) {
				for b.Loop() {
					workloads, err := ParseLocalWorkloadSources([]string{path})
					if err != nil || len(workloads) != n {
						b.Fatalf("got %d workloads, err %v", len(workloads), err)
					}
				}
			})
		}
	}
}

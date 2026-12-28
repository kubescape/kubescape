package cautils

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Helm starts a new document at every line that begins with "---", so a chart
// that installs with Helm must also load here.
func TestGetWorkloads_HelmDocumentSeparators(t *testing.T) {
	const first = "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: first\n"
	const second = "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: second\n"

	tests := []struct {
		name     string
		template string
	}{
		{name: "separator on its own line", template: first + "---\n{{- if true }}\n" + second + "{{- end }}\n"},
		{name: "comment joined by a trimmed newline", template: first + "---\n{{- if true -}}\n# second\n{{ end }}\n" + second},
		{name: "manifest joined by a trimmed newline", template: first + "---\n{{- if true -}}\n" + second + "{{- end }}\n"},
		{name: "manifest after a space", template: first + "--- {{ if true -}}\n" + second + "{{- end }}\n"},
		{name: "separator joined at the start of the file", template: "---\n{{- if true -}}\n" + first + "{{- end }}\n---\n" + second},
		{name: "CRLF line endings", template: "{{ \"\" }}apiVersion: v1\r\nkind: ServiceAccount\r\nmetadata:\r\n  name: first\r\n---# second\r\napiVersion: v1\r\nkind: ServiceAccount\r\nmetadata:\r\n  name: second\r\n"},
		{name: "template without actions", template: first + "---# second\n" + second},
		{name: "template without actions, joined at the start of the file", template: "---" + first + "---\n" + second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, "templates"), 0o700))
			writeManifestFixture(t, dir, "Chart.yaml", "apiVersion: v2\nname: separators\nversion: 0.1.0\n")
			writeManifestFixture(t, dir, "templates/all.yaml", tt.template)

			chart, err := NewHelmChart(dir)
			require.NoError(t, err)
			workloads, errs := chart.GetWorkloadsWithDefaultValues()
			require.Empty(t, errs)

			var names []string
			for _, wls := range workloads {
				for _, wl := range wls {
					names = append(names, wl.GetName())
				}
			}
			assert.Equal(t, []string{"first", "second"}, names)
		})
	}
}

// A comment after "--- " is valid YAML, so these documents keep their index and with it their line numbers.
func TestGetWorkloads_HelmSeparatorCommentKeepsIndex(t *testing.T) {
	const manifest = "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: "
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "templates"), 0o700))
	writeManifestFixture(t, dir, "Chart.yaml", "apiVersion: v2\nname: separators\nversion: 0.1.0\n")
	writeManifestFixture(t, dir, "templates/all.yaml", "--- # first\n"+manifest+"first\n--- # second\n"+manifest+"second\n")

	chart, err := NewHelmChart(dir)
	require.NoError(t, err)
	workloads, errs := chart.GetWorkloadsWithDefaultValues()
	require.Empty(t, errs)

	path := filepath.Join(dir, "templates", "all.yaml")
	require.Len(t, workloads[path], 2)
	for i, workload := range workloads[path] {
		assert.Equal(t, fmt.Sprintf("%s:%d", path, i), workload.(*localworkload.LocalWorkload).GetPath())
	}
}

func TestSeparateHelmDocuments_KeepsOtherText(t *testing.T) {
	const rendered = "# ---\nkind: ConfigMap\ndata:\n  key: |\n    ---# not a separator\n    --- text\n---\n---\r\nkind: Secret\n"
	assert.Equal(t, rendered, string(separateHelmDocuments([]byte(rendered))))
}

package cautils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const finitePod = "apiVersion: v1\nkind: Pod\nmetadata: {name: good}\nspec: {hostPID: true}\n"

func TestReadFile_RejectsOnlyObjectsWithNonFiniteNumbers(t *testing.T) {
	tests := map[string]struct {
		content string
		format  FileFormat
		names   []string
		errPart string
	}{
		"NaN in a nested field": {
			content: finitePod + "---\napiVersion: v1\nkind: Pod\nmetadata: {name: bad}\nspec: {containers: [{name: a, x: .nan}]}\n",
			names:   []string{"good"},
			errPart: "document 2: spec.containers[0].x is not a finite number",
		},
		"negative infinity": {
			content: finitePod + "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: bad}\ndata: {a: -.inf}\n",
			names:   []string{"good"},
			errPart: "document 2: data.a is not a finite number",
		},
		"custom resource": {
			content: finitePod + "---\napiVersion: example.com/v1\nkind: Widget\nmetadata: {name: bad}\nspec: {max: .inf}\n",
			names:   []string{"good"},
			errPart: "document 2: spec.max is not a finite number",
		},
		"sequence of manifests": {
			content: "- {apiVersion: v1, kind: Pod, metadata: {name: bad}, x: [1, [.nan]]}\n- {apiVersion: v1, kind: Pod, metadata: {name: good}}\n",
			names:   []string{"good"},
			errPart: "document 1, item 1: x[1][0] is not a finite number",
		},
		"list item": {
			content: finitePod + "---\napiVersion: v1\nkind: List\nitems: [{apiVersion: v1, kind: Pod, metadata: {name: bad}, x: .nan}]\n",
			names:   []string{"good"},
			errPart: "document 2: invalid List: items[0].x is not a finite number",
		},
		"number beyond float64 in JSON": {
			content: `[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"bad"},"x":1e999},{"apiVersion":"v1","kind":"Pod","metadata":{"name":"good"},"x":1e-999}]`,
			format:  JSON_FILE_FORMAT,
			names:   []string{"good"},
			errPart: "array item 0: x is not a finite number",
		},
		"quoted text and ordinary numbers are kept": {
			content: "apiVersion: v1\nkind: Pod\nmetadata: {name: good, annotations: {a: \".nan\", b: \".inf\"}}\nx: [1.5, 18446744073709551615, 1e300]\n",
			names:   []string{"good"},
		},
		"YAML that is no manifest is ignored": {
			content: "buckets: [1, 5, .inf]\nratio: .nan\n",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			format := tc.format
			if format == "" {
				format = YAML_FILE_FORMAT
			}
			workloads, err := ReadFile([]byte(tc.content), format)
			if tc.errPart == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.errPart)
			}
			var names []string
			for _, workload := range workloads {
				names = append(names, workload.GetName())
			}
			assert.Equal(t, tc.names, names)
		})
	}
}

// The file is reported as skipped, so the coverage of the scan shows the gap.
func TestLoadFiles_ReportsNonFiniteNumberAsSkippedManifest(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.yaml"), filepath.Join(dir, "bad.yaml")
	require.NoError(t, os.WriteFile(good, []byte(finitePod), 0o600))
	require.NoError(t, os.WriteFile(bad, []byte("apiVersion: v1\nkind: Pod\nmetadata: {name: bad}\nx: .nan\n"), 0o600))

	workloads, skipped, _ := loadFiles(dir, []string{good, bad})

	assert.Len(t, workloads, 1)
	assert.Contains(t, workloads, good)
	require.Len(t, skipped, 1)
	assert.Equal(t, bad, skipped[0].Path)
	assert.Contains(t, skipped[0].Reason, "x is not a finite number")
}

package fixhandler

import (
	"context"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bomFixes are the fixes a JSON manifest saved with a UTF-8 byte order mark
// gets: one sets a value, which is edited in place, and one adds a field, which
// re-encodes the document.
var bomFixes = map[string]string{
	"a fix that sets a value": `select(di==0) | .spec.containers[0].image |= "nginx:1.25"`,
	"a fix that adds a field": `select(di==0) | .spec.automountServiceAccountToken |= false`,
}

func bomFix(expression string) []ResourceFixInfo {
	return []ResourceFixInfo{{
		Resource:        podResource("first"),
		YamlExpressions: map[string]armotypes.FixPath{expression: {}},
	}}
}

// The scan skips a UTF-8 byte order mark in a JSON manifest, so the fix must
// too: the file is fixed as if it had none, and keeps its mark.
func TestApplyFixToFileContentFixesAJSONManifestWithAUTF8BOM(t *testing.T) {
	for name, expression := range bomFixes {
		t.Run(name, func(t *testing.T) {
			want, err := applyFixToFileContent(context.Background(), "/tmp/pod.json", podWithALargeInteger, bomFix(expression))
			require.NoError(t, err)

			fixed, err := applyFixToFileContent(context.Background(), "/tmp/pod.json", utf8BOM+podWithALargeInteger, bomFix(expression))

			require.NoError(t, err)
			assert.Equal(t, utf8BOM+want, fixed)
		})
	}
}

// MCP apply_remediation and the LSP code actions fix through ApplyFixesInPlace.
func TestApplyFixesInPlaceFixesAJSONManifestWithAUTF8BOM(t *testing.T) {
	for name, expression := range bomFixes {
		t.Run(name, func(t *testing.T) {
			want, wantExpressions, err := ApplyFixesInPlace(context.Background(), "/tmp/pod.json", podWithALargeInteger, bomFix(expression))
			require.NoError(t, err)

			fixed, expressions, err := ApplyFixesInPlace(context.Background(), "/tmp/pod.json", utf8BOM+podWithALargeInteger, bomFix(expression))

			require.NoError(t, err)
			assert.Equal(t, utf8BOM+want, fixed)
			assert.Equal(t, wantExpressions, expressions)
		})
	}
}

// kubescape fix writes the fixed manifest back with its mark.
func TestApplyChangesFixesAJSONManifestWithAUTF8BOM(t *testing.T) {
	baseDir := t.TempDir()
	source := writeManifest(t, baseDir, "pod.json", utf8BOM+podWithALargeInteger)

	count, errs := outputDirHandler(baseDir, "").ApplyChanges(context.Background(), []ResourceFixInfo{imageFix(source, "pod.json", 0)})

	require.Empty(t, errs)
	assert.Equal(t, 1, count)
	assert.Equal(t, utf8BOM+strings.Replace(podWithALargeInteger, `"image": "nginx"`, `"image": "nginx:1.25"`, 1), readText(t, source))
}

// A YAML manifest with a mark was already fixed and keeps it.
func TestApplyFixToFileContentKeepsTheUTF8BOMOfAYAMLManifest(t *testing.T) {
	const pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: first\nspec:\n  containers:\n  - name: c\n    image: nginx\n"

	fixed, err := applyFixToFileContent(context.Background(), "/tmp/pod.yaml", utf8BOM+pod, bomFix(bomFixes["a fix that sets a value"]))

	require.NoError(t, err)
	assert.Equal(t, utf8BOM+strings.Replace(pod, "image: nginx", "image: nginx:1.25", 1), fixed)
}

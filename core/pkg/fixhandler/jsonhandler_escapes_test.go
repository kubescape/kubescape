package fixhandler

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// JSON allows escapes that the YAML editor cannot read. MCP and LSP fix through
// ApplyFixesInPlace, which has to fix such a manifest as kubescape fix does.
func TestApplyFixesInPlaceFixesAJSONManifestWithJSONOnlyEscapes(t *testing.T) {
	for name, escaped := range map[string]string{"solidus": `a\/b`, "surrogate pair": `\ud83d\ude00`} {
		content := strings.Replace(podWithALargeInteger, `"name": "first"`, `"name": "first", "annotations": {"note": "`+escaped+`"}`, 1)
		for fix, expression := range bomFixes {
			t.Run(name+", "+fix, func(t *testing.T) {
				want, err := applyFixToFileContent(context.Background(), "/tmp/pod.json", content, bomFix(expression))
				require.NoError(t, err)

				fixed, expressions, err := ApplyFixesInPlace(context.Background(), "/tmp/pod.json", content, bomFix(expression))

				require.NoError(t, err)
				assert.Equal(t, want, fixed)
				assert.Equal(t, []string{expression}, expressions)
			})
		}
	}
}

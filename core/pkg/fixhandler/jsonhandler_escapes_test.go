package fixhandler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// JSON allows escapes that the YAML editor cannot read. MCP and LSP fix through
// ApplyFixesInPlace, which has to fix such a manifest as kubescape fix does.
func TestApplyFixesInPlaceFixesAJSONManifestWithJSONOnlyEscapes(t *testing.T) {
	for name, note := range map[string][2]string{"solidus": {`a\/b`, "a/b"}, "surrogate pair": {`\ud83d\ude00`, "\U0001F600"}, "characters YAML rejects raw": {`a\/b\u007f\u009f\uffff`, "a/b\u007f\u009f\uffff"}} {
		escaped, decoded := note[0], note[1]
		content := strings.Replace(podWithALargeInteger, `"name": "first"`, `"name": "first", "annotations": {"note": "`+escaped+`"}`, 1)
		for fix, expression := range bomFixes {
			t.Run(name+", "+fix, func(t *testing.T) {
				want, err := applyFixToFileContent(context.Background(), "/tmp/pod.json", content, bomFix(expression))
				require.NoError(t, err)

				fixed, expressions, err := ApplyFixesInPlace(context.Background(), "/tmp/pod.json", content, bomFix(expression))

				require.NoError(t, err)
				assert.Equal(t, want, fixed)
				var patched struct {
					Metadata struct {
						Annotations map[string]string `json:"annotations"`
					} `json:"metadata"`
				}
				require.NoError(t, json.Unmarshal([]byte(fixed), &patched))
				assert.Equal(t, decoded, patched.Metadata.Annotations["note"])
				assert.Equal(t, []string{expression}, expressions)
			})
		}
	}
}

// A canceled edit must not succeed, whether or not the editor can read the file.
func TestApplyFixesInPlaceStopsOnACanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, content := range map[string]string{
		"readable":   podWithALargeInteger,
		"unreadable": strings.Replace(podWithALargeInteger, `"name": "first"`, `"name": "first", "annotations": {"note": "a\/b"}`, 1),
	} {
		for fix, expression := range bomFixes {
			t.Run(name+", "+fix, func(t *testing.T) {
				fixed, _, err := ApplyFixesInPlace(ctx, "/tmp/pod.json", content, bomFix(expression))

				assert.ErrorIs(t, err, context.Canceled)
				assert.Empty(t, fixed)
			})
		}
	}
}

// An edit the editor refuses stays refused: only a manifest it cannot read is
// left to the fallback.
func TestApplyFixesInPlaceKeepsTheEditorsRefusal(t *testing.T) {
	// An older report can name a container that has since been removed.
	expression := `select(di==0) | .spec.containers[3].image |= "nginx:1.25"`
	for name, content := range map[string]string{
		"readable":   podWithALargeInteger,
		"unreadable": strings.Replace(podWithALargeInteger, `"name": "first"`, `"name": "first", "annotations": {"note": "a\/b"}`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			fixed, _, err := ApplyFixesInPlace(context.Background(), "/tmp/pod.json", content, bomFix(expression))

			assert.ErrorContains(t, err, "sequence index 3 out of range")
			assert.Empty(t, fixed)
		})
	}
}

// The evaluator does not watch the context, so a cancellation while it runs has
// to be seen afterwards.
func TestApplyFixesInPlaceStopsWhenCanceledDuringTheFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evaluate := evaluateJSONFix
	defer func() { evaluateJSONFix = evaluate }()
	evaluateJSONFix = func(ctx context.Context, content, expression string, fixes []ResourceFixInfo) (string, error) {
		defer cancel()
		return evaluate(ctx, content, expression, fixes)
	}
	content := strings.Replace(podWithALargeInteger, `"name": "first"`, `"name": "first", "annotations": {"note": "a\/b"}`, 1)

	fixed, _, err := ApplyFixesInPlace(ctx, "/tmp/pod.json", content, bomFix(bomFixes["a fix that sets a value"]))

	assert.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, fixed)
}

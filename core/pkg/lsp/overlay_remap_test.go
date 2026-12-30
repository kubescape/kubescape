//go:build !windows

package lsp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRemapReportJSON_PreservesJSONForMetacharacterPaths covers the case where a
// workspace path contains a quote or backslash. A raw byte substitution of the
// staged overlay path with the real path inserts unescaped JSON
// metacharacters and corrupts the report, which makes quick-fix planning fail.
func TestRemapReportJSON_PreservesJSONForMetacharacterPaths(t *testing.T) {
	staged := filepath.Join(t.TempDir(), "kubescape-lsp-overlay-123", "root-0", "pod.yaml")
	real := filepath.Join(t.TempDir(), `team"one\dir`, "pod.yaml")

	report := map[string]any{
		"results": []any{
			map[string]any{
				"resourceID": "abc",
				"rawResource": map[string]any{
					"source": map[string]any{"filePath": staged},
				},
				"nested": []any{map[string]any{"path": staged + "/child?x=1"}},
			},
		},
		// Beyond float64's exact-integer range; must survive the round trip.
		"count": 9007199254740993,
	}
	original, err := json.Marshal(report)
	require.NoError(t, err)

	naive := bytes.ReplaceAll(original, []byte(staged), []byte(real))
	require.False(t, json.Valid(naive), "raw byte substitution should be shown to corrupt the report")

	got := remapReportJSON(original, []rootMap{{staged: staged, real: real}})
	require.True(t, json.Valid(got), "remapped report must stay valid JSON: %s", got)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(got, &decoded))
	result := decoded["results"].([]any)[0].(map[string]any)
	filePath := result["rawResource"].(map[string]any)["source"].(map[string]any)["filePath"]
	require.Equal(t, real, filePath)

	nested := result["nested"].([]any)[0].(map[string]any)["path"]
	require.Equal(t, real+"/child?x=1", nested)

	require.Contains(t, string(got), "9007199254740993", "integer precision must be preserved")
}

// TestScanWithDirtyOverlay_RemapsReportPathsWithQuotes exercises the wiring: a
// scan that reports a staged overlay path under a real directory whose name
// contains a quote yields a report whose path points back at the real file and
// remains valid JSON.
func TestScanWithDirtyOverlay_RemapsReportPathsWithQuotes(t *testing.T) {
	manifestPath := filepath.Join(t.TempDir(), `team"one`, "pod.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(manifestPath), 0o750))
	require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))

	findings, err := scanWithDirtyOverlay(
		context.Background(),
		func(_ context.Context, paths []string) (scanFindings, error) {
			require.Len(t, paths, 1)
			report, marshalErr := json.Marshal(map[string]any{"filePath": paths[0]})
			require.NoError(t, marshalErr)
			return scanFindings{complete: true, reportBytes: report}, nil
		},
		nil,
		[]document{{path: manifestPath, dirty: true, text: "kind: Pod\n"}},
	)
	require.NoError(t, err)
	require.True(t, json.Valid(findings.reportBytes), "report must remain valid JSON: %s", findings.reportBytes)
	require.NotContains(t, string(findings.reportBytes), "kubescape-lsp-overlay")

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(findings.reportBytes, &decoded))
	require.Equal(t, canonical(manifestPath), decoded["filePath"])
}

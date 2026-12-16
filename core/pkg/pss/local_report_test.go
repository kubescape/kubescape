package pss

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A saved PSS report has no kind, so a directory scan that read it as a
// manifest would fail on "kind is required"; it must be recognised and
// skipped instead, while a workload that happens to carry a field of the same
// name is still scanned.
func TestDirectoryScanSkipsASavedReport(t *testing.T) {
	dir := t.TempDir()

	scan := NamespaceResult{
		Namespace:        "",
		TargetLevel:      Baseline,
		TotalWorkloads:   3,
		PassingWorkloads: 2,
		FailingWorkloads: 1,
	}
	data, err := json.Marshal(scan.ToMap())
	require.NoError(t, err)
	reportPath := filepath.Join(dir, "scan-report.json")
	require.NoError(t, os.WriteFile(reportPath, data, 0600))
	require.True(t, IsJSONReportFile(reportPath), "the saved report is recognised")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: web
`), 0600))

	workloads, err := ParseLocalWorkloadSources([]string{dir})
	require.NoError(t, err, "the report must not be read as a manifest")
	require.Len(t, workloads, 1)
	require.Equal(t, "web", workloads[0].GetName())

	// A workload that carries the same field name is not a report.
	manifestPath := filepath.Join(dir, "pod.json")
	require.NoError(t, os.WriteFile(manifestPath, []byte(`{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {"name": "api"},
  "failing_workloads": []
}`), 0600))
	require.False(t, IsJSONReportFile(manifestPath))
	workloads, err = ParseLocalWorkloadSources([]string{manifestPath})
	require.NoError(t, err)
	require.Len(t, workloads, 1)
	require.Equal(t, "api", workloads[0].GetName())

	require.False(t, IsJSONReportFile(filepath.Join(dir, "missing.json")))
}

package pss

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	savedJSONReport = `{
  "namespace": "",
  "target_level": "Baseline",
  "summary": {"total_workloads": 1, "passing": 1, "failing": 0},
  "failing_workloads": []
}`
	savedGitLabReport = `[
  {
    "type": "issue",
    "check_name": "pss/Baseline/HostNetwork",
    "description": "PSS Baseline (HostNetwork): apps/Pod/web - pod has hostNetwork enabled",
    "severity": "major",
    "engine_name": "kubescape",
    "location": {"path": "pod.yaml", "lines": {"begin": 1}}
  }
]`
)

func utf16LEWithMark(text string) string {
	units := utf16.Encode([]rune("\ufeff" + text))
	out := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2*i:], u)
	}
	return string(out)
}

// A report saved next to the manifests must not fail the next scan of the
// directory, in either JSON format and however the shell encoded it.
func TestDirectoryScanSkipsEverySavedReportFormat(t *testing.T) {
	reports := map[string]string{
		"json with a UTF-8 mark":               "\ufeff" + savedJSONReport,
		"json as UTF-16":                       utf16LEWithMark(savedJSONReport),
		"gitlab-codequality":                   savedGitLabReport,
		"gitlab-codequality without issues":    "[]\n",
		"gitlab-codequality with a UTF-8 mark": "\ufeff" + savedGitLabReport,
		"gitlab-codequality as UTF-16":         utf16LEWithMark(savedGitLabReport),
	}
	for name, report := range reports {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			reportPath := filepath.Join(dir, "report.json")
			require.NoError(t, os.WriteFile(reportPath, []byte(report), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"),
				[]byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"), 0o600))

			assert.True(t, IsJSONReportFile(reportPath))
			workloads, err := ParseLocalWorkloadSources([]string{dir})

			require.NoError(t, err)
			require.Len(t, workloads, 1)
			assert.Equal(t, "web", workloads[0].GetName())
		})
	}
}

// Only predict's own reports are skipped: any other array still fails the
// scan instead of being passed over in silence.
func TestDirectoryScanStillRejectsOtherArrays(t *testing.T) {
	arrays := map[string]string{
		"report of another tool":     `[{"type":"issue","check_name":"pss/x","engine_name":"other"}]`,
		"other check of kubescape":   `[{"type":"issue","check_name":"C-0057","engine_name":"kubescape"}]`,
		"manifests":                  `[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"}}]`,
		"manifest with report field": `[{"kind":"Pod","check_name":"pss/x","engine_name":"kubescape"}]`,
		"report followed by a manifest": savedGitLabReport + `
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"}}`,
	}
	for name, array := range arrays {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "array.json")
			require.NoError(t, os.WriteFile(path, []byte(array), 0o600))

			assert.False(t, IsJSONReportFile(path))
			_, err := ParseLocalWorkloadSources([]string{dir})
			assert.Error(t, err)
		})
	}
}

package pss

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
// directory, in any JSON format and however the shell encoded it.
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
		"report followed by an array":         savedGitLabReport + "[]",
		"report followed by text":             savedGitLabReport + "x",
		"empty report followed by a manifest": `[] {"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"}}`,
		"report that is not closed":           strings.TrimSuffix(savedGitLabReport, "]"),
		"report entry followed by a manifest": strings.TrimSuffix(savedGitLabReport, "]") + `,{"apiVersion":"v1","kind":"Pod"}]`,
		"empty report with a second bracket":  "[]]",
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

// Deciding that a large array is not a report must not decode all of it: a
// million short entries take hundreds of megabytes once decoded.
func TestLargeArrayIsRejectedAtItsFirstEntry(t *testing.T) {
	for name, entry := range map[string]string{"numbers": "0", "empty objects": "{}"} {
		t.Run(name, func(t *testing.T) {
			array := []byte("[" + strings.Repeat(entry+",", 1_000_000) + entry + "]")

			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			isReport := isJSONReport(array)
			runtime.ReadMemStats(&after)

			assert.False(t, isReport)
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20), "bytes allocated")
		})
	}
}

func TestSavedSARIFReport(t *testing.T) {
	const report = `{"version":"2.1.0","$schema":"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		"runs":[{"tool":{"driver":{"name":"kubescape","informationUri":"https://kubescape.io","rules":[{"id":"PSS/test"}]}},"results":[{"ruleId":"PSS/test"}]}]}`
	assert.True(t, isJSONReport([]byte(utf16LEWithMark(report))))
	withColumnKind := strings.Replace(report, `"results":`, `"columnKind":"utf16CodeUnits","results":`, 1)
	assert.True(t, isJSONReport([]byte(withColumnKind)))
	assert.True(t, isJSONReport([]byte(utf16LEWithMark(withColumnKind))))
	assert.True(t, isJSONReport([]byte(strings.Replace(withColumnKind, "utf16CodeUnits", `\u0075tf16CodeUnits`, 1))))
	for name, data := range map[string]string{
		"multiple runs":     strings.TrimSuffix(report, `]}`) + `,{}]}`,
		"other schema":      strings.Replace(report, "oasis-tcs", "other", 1),
		"another tool":      strings.Replace(report, "kubescape", "other", 1),
		"other rules":       strings.Replace(report, "PSS/test", "other", 1),
		"other results":     strings.Replace(report, `"ruleId":"PSS/test"`, `"ruleId":"other"`, 1),
		"manifest":          `{"kind":"Pod",` + report[1:],
		"api version":       `{"apiVersion":"v1",` + report[1:],
		"trailing document": report + `{"kind":"Pod"}`,
		"missing results":   strings.Replace(report, `,"results":[{"ruleId":"PSS/test"}]`, "", 1),
		"other column kind": strings.Replace(withColumnKind, "utf16CodeUnits", "unicodeCodePoints", 1),
		"empty column kind": strings.Replace(withColumnKind, `"utf16CodeUnits"`, `""`, 1),
		"null column kind":  strings.Replace(withColumnKind, `"utf16CodeUnits"`, `null`, 1),
	} {
		assert.False(t, isJSONReport([]byte(data)), name)
	}
	for _, tc := range []struct{ old, replacement string }{
		{`"tool":`, `"columnKind":"unicodeCodePoints","tool":`},
		{`"runs":`, `"runs":[],"Runs":`},
		{`"runs":`, `"runs":[],"runs":`},
		{`"tool":`, `"Tool":`},
		{`"driver":`, `"Driver":`},
		{`"name":`, `"name":"other","name":`},
		{`"informationUri":`, `"informationURI":`},
		{`"tool":{"driver":{"name":"kubescape","informationUri":"https://kubescape.io","rules":[{"id":"PSS/test"}]}}`, `"tool":null`},
		{`"driver":{"name":"kubescape","informationUri":"https://kubescape.io","rules":[{"id":"PSS/test"}]}`, `"driver":null`},
		{`"id":`, `"id":"other","id":`},
		{`"ruleId":`, `"ruleId":"other","ruleId":`},
		{`"ruleId":`, `"RuleId":"other","ruleId":`},
	} {
		data := strings.Replace(report, tc.old, tc.replacement, 1)
		require.NotEqual(t, report, data)
		assert.False(t, isJSONReport([]byte(data)), tc.replacement)
	}
}

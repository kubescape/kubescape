package fixhandler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeAmbiguousJobsChart writes a chart with a named Deployment "web" and two
// Jobs that have generateName and no name, in the same namespace. Each reads
// its own allowPrivilegeEscalation value.
func writeAmbiguousJobsChart(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: shop\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte(`web:
  securityContext:
    allowPrivilegeEscalation: true
job:
  securityContext:
    allowPrivilegeEscalation: true
`), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "web.yaml"), []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: nginx
        securityContext:
          allowPrivilegeEscalation: {{ .Values.web.securityContext.allowPrivilegeEscalation }}
`), 0600))
	job := func(prefix string) string {
		return `apiVersion: batch/v1
kind: Job
metadata:
  generateName: ` + prefix + `-
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
      - name: ` + prefix + `
        image: busybox
        securityContext:
          allowPrivilegeEscalation: {{ .Values.job.securityContext.allowPrivilegeEscalation }}
`
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "jobs.yaml"), []byte(job("migrate")+"---\n"+job("seed")), 0600))
	return dir
}

func ambiguousTestResource(t *testing.T, object string) *reporthandling.Resource {
	t.Helper()
	var obj map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(object), &obj))
	return &reporthandling.Resource{Object: obj}
}

// The suggestions kubescape fix builds from a scan of the chart: the report
// keeps one of the two Jobs, under the empty name, and the Deployment.
func unnamedJobSuggestion(t *testing.T, chartDir string) HelmFixSuggestion {
	return HelmFixSuggestion{
		ChartName:    "shop",
		ChartPath:    chartDir,
		TemplateFile: "templates/jobs.yaml",
		ValuesPaths:  []string{"job.securityContext.allowPrivilegeEscalation"},
		FixPaths:     []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation", Value: "false"}},
		Resource: ambiguousTestResource(t, `{
			"apiVersion": "batch/v1", "kind": "Job",
			"metadata": {"generateName": "migrate-", "name": ""},
			"spec": {"template": {"spec": {"restartPolicy": "Never", "containers": [
				{"name": "migrate", "image": "busybox", "resources": {}, "securityContext": {"allowPrivilegeEscalation": true}}]}}}
		}`),
	}
}

func namedWebSuggestion(t *testing.T, chartDir string) HelmFixSuggestion {
	return HelmFixSuggestion{
		ChartName:    "shop",
		ChartPath:    chartDir,
		TemplateFile: "templates/web.yaml",
		ValuesPaths:  []string{"web.securityContext.allowPrivilegeEscalation"},
		FixPaths:     []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation", Value: "false"}},
		Resource: ambiguousTestResource(t, `{
			"apiVersion": "apps/v1", "kind": "Deployment",
			"metadata": {"name": "web"},
			"spec": {
				"selector": {"matchLabels": {"app": "web"}},
				"template": {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [
					{"name": "web", "image": "nginx", "resources": {}, "securityContext": {"allowPrivilegeEscalation": true}}]}}}
		}`),
	}
}

// A suggestion whose resource matches more than one rendered resource cannot
// be verified, so its keys are left out of the file. The keys of the other
// resources are still verified and written (#7266).
func TestWriteHelmValuesFile_LeavesOutAResourceThatMatchesSeveralRenderedResources(t *testing.T) {
	for _, tt := range []struct {
		name  string
		order func(job, web HelmFixSuggestion) []HelmFixSuggestion
	}{
		{"unnamed Jobs first", func(job, web HelmFixSuggestion) []HelmFixSuggestion { return []HelmFixSuggestion{job, web} }},
		{"named Deployment first", func(job, web HelmFixSuggestion) []HelmFixSuggestion { return []HelmFixSuggestion{web, job} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useScanReportRedactor(t)
			chartDir := writeAmbiguousJobsChart(t)
			out := filepath.Join(t.TempDir(), "values.yaml")

			err := WriteHelmValuesFile(tt.order(unnamedJobSuggestion(t, chartDir), namedWebSuggestion(t, chartDir)), out, false)
			require.NoError(t, err)

			content, readErr := os.ReadFile(out)
			require.NoError(t, readErr)
			assert.Equal(t, "web:\n  securityContext:\n    allowPrivilegeEscalation: false\n", string(content))
		})
	}
}

// When every suggestion is ambiguous there is nothing to write, and the error
// says why instead of reporting that no key matched.
func TestWriteHelmValuesFile_RefusesWhenOnlyAmbiguousResourcesAreLeft(t *testing.T) {
	useScanReportRedactor(t)
	chartDir := writeAmbiguousJobsChart(t)
	out := filepath.Join(t.TempDir(), "values.yaml")

	err := WriteHelmValuesFile([]HelmFixSuggestion{unnamedJobSuggestion(t, chartDir)}, out, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ambiguous match: found 2 resources matching batch/v1 Job/")
	assert.NoFileExists(t, out)
}

// Leaving out an ambiguous resource must not let the others skip the fidelity
// check: a report from another render is still refused.
func TestWriteHelmValuesFile_StillChecksTheOtherResourcesAgainstTheReport(t *testing.T) {
	useScanReportRedactor(t)
	chartDir := writeAmbiguousJobsChart(t)
	out := filepath.Join(t.TempDir(), "values.yaml")
	web := namedWebSuggestion(t, chartDir)
	web.Resource.Object.(map[string]interface{})["spec"].(map[string]interface{})["template"].(map[string]interface{})["spec"].(map[string]interface{})["containers"].([]interface{})[0].(map[string]interface{})["image"] = "nginx:1.24"

	err := WriteHelmValuesFile([]HelmFixSuggestion{unnamedJobSuggestion(t, chartDir), web}, out, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match the scan report")
	assert.NoFileExists(t, out)
}

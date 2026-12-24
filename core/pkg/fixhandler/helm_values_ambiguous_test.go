package fixhandler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	logger "github.com/kubescape/go-logger"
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

// captureHelmValuesLog returns what is logged until the test ends.
func captureHelmValuesLog(t *testing.T) func() string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	prev := logger.L().GetWriter()
	logger.L().SetWriter(f)
	t.Cleanup(func() {
		logger.L().SetWriter(prev)
		_ = f.Close()
	})
	return func() string {
		b, err := os.ReadFile(f.Name())
		require.NoError(t, err)
		return string(b)
	}
}

// A successful export says which correlated values are missing from the file
// and which are in it without being checked on every resource (#7296).
func TestWriteHelmValuesFile_WarnsAboutAPartialExport(t *testing.T) {
	const jobKey, webKey = "job.securityContext.allowPrivilegeEscalation", "web.securityContext.allowPrivilegeEscalation"
	for _, tt := range []struct {
		name    string
		change  func(job, web *HelmFixSuggestion)
		want    string
		notWant string
	}{
		{
			name:   "key of an ambiguous resource is left out",
			change: func(_, _ *HelmFixSuggestion) {},
			want:   "leaving .Values." + jobKey + " of Job with generateName",
		},
		{
			name:    "ambiguous resource shares a key that is written",
			change:  func(job, _ *HelmFixSuggestion) { job.ValuesPaths = []string{webKey} },
			want:    "for another resource, but was not checked on Job with generateName",
			notWant: "leaving .Values.",
		},
		{
			name: "key that does not change the resource is left out",
			change: func(job, web *HelmFixSuggestion) {
				*job = *web
				job.ValuesPaths = []string{jobKey}
			},
			want: "leaving .Values." + jobKey + " of Deployment/web",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useScanReportRedactor(t)
			chartDir := writeAmbiguousJobsChart(t)
			out := filepath.Join(t.TempDir(), "values.yaml")
			job, web := unnamedJobSuggestion(t, chartDir), namedWebSuggestion(t, chartDir)
			tt.change(&job, &web)
			logged := captureHelmValuesLog(t)

			require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{job, web}, out, false))

			content, err := os.ReadFile(out)
			require.NoError(t, err)
			assert.Equal(t, "web:\n  securityContext:\n    allowPrivilegeEscalation: false\n", string(content))
			assert.Contains(t, logged(), tt.want)
			assert.NotContains(t, logged(), "leaving .Values."+webKey)
			if tt.notWant != "" {
				assert.NotContains(t, logged(), tt.notWant)
			}
		})
	}
}

// Resources that differ only in namespace each get their own warning.
func TestWriteHelmValuesFile_WarnsPerNamespace(t *testing.T) {
	const jobKey = "job.securityContext.allowPrivilegeEscalation"
	useScanReportRedactor(t)
	chartDir := writeAmbiguousJobsChart(t)
	suggestions := []HelmFixSuggestion{namedWebSuggestion(t, chartDir)}
	for _, ns := range []string{"blue", "green"} {
		require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", ns+".yaml"), []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: `+ns+`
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
		s := namedWebSuggestion(t, chartDir)
		s.TemplateFile = "templates/" + ns + ".yaml"
		s.ValuesPaths = []string{jobKey}
		s.Resource.GetObject()["metadata"].(map[string]interface{})["namespace"] = ns
		suggestions = append(suggestions, s)
	}
	logged := captureHelmValuesLog(t)

	require.NoError(t, WriteHelmValuesFile(suggestions, filepath.Join(t.TempDir(), "values.yaml"), false))

	assert.Contains(t, logged(), "leaving .Values."+jobKey+" of Deployment/web in namespace blue out of")
	assert.Contains(t, logged(), "leaving .Values."+jobKey+" of Deployment/web in namespace green out of")
}

// Without a file there is nothing to say about its content.
func TestWriteHelmValuesFile_NoWarningWhenTheWriteFails(t *testing.T) {
	useScanReportRedactor(t)
	chartDir := writeAmbiguousJobsChart(t)
	// The parent of the destination is a file, so the write fails.
	out := filepath.Join(chartDir, "Chart.yaml", "values.yaml")
	logged := captureHelmValuesLog(t)

	require.ErrorContains(t, WriteHelmValuesFile([]HelmFixSuggestion{unnamedJobSuggestion(t, chartDir), namedWebSuggestion(t, chartDir)}, out, false), "failed to create Helm values directory")

	assert.Empty(t, logged())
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

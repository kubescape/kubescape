package fixhandler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useScanReportRedactor installs the scan's own redaction, as core does for
// kubescape fix, and restores the previous one when the test ends.
func useScanReportRedactor(t *testing.T) {
	t.Helper()
	previous := reportRedactor
	SetReportRedactor(opaprocessor.RedactForReport)
	t.Cleanup(func() { reportRedactor = previous })
}

// writeFidelityChart writes a one-template chart whose container is privileged
// through .Values.securityContext.privileged.
func writeFidelityChart(t *testing.T, container string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: shop\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("securityContext:\n  privileged: true\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
	template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
` + container + `        securityContext:
          privileged: {{ .Values.securityContext.privileged }}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "web.yaml"), []byte(template), 0600))
	return dir
}

// reportResource builds the report resource from the JSON a scan wrote for the
// chart's Deployment: the containers are passed in exactly as kubescape scan
// --format json recorded them.
func reportResource(t *testing.T, containers string) *reporthandling.Resource {
	t.Helper()
	var object map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(`{
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {"name": "web"},
		"spec": {
			"selector": {"matchLabels": {"app": "web"}},
			"template": {
				"metadata": {"labels": {"app": "web"}},
				"spec": {"containers": `+containers+`}
			}
		}
	}`), &object))
	return &reporthandling.Resource{Object: object}
}

func privilegedFixSuggestion(chartDir string, resource *reporthandling.Resource) HelmFixSuggestion {
	return HelmFixSuggestion{
		ChartName:    "shop",
		ChartPath:    chartDir,
		Resource:     resource,
		TemplateFile: "templates/web.yaml",
		ValuesPaths:  []string{"securityContext.privileged"},
		FixPaths:     []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
	}
}

// The report holds each resource as the scan cleaned it, so a render that
// matches the scan must still verify after that cleaning: each case pairs a
// chart container with the container kubescape scan wrote for it.
func TestWriteHelmValuesFile_AcceptsTheScanCleanedReport(t *testing.T) {
	tests := []struct {
		name      string
		container string
		reported  string
	}{
		{
			name: "a container without resources gains an empty resources object",
			container: `      - name: app
        image: nginx:1.25
`,
			reported: `[{"name": "app", "image": "nginx:1.25", "resources": {}, "securityContext": {"privileged": true}}]`,
		},
		{
			name: "resource quantities are written in canonical form",
			container: `      - name: app
        image: nginx:1.25
        resources:
          limits: {cpu: 0.5, memory: 1073741824}
          requests: {cpu: 1, memory: 256Mi}
`,
			reported: `[{"name": "app", "image": "nginx:1.25", "resources": {"limits": {"cpu": "500m", "memory": "1073741824"}, "requests": {"cpu": "1", "memory": "256Mi"}}, "securityContext": {"privileged": true}}]`,
		},
		{
			name: "env references are masked and envFrom entries collapse into one",
			container: `      - name: app
        image: nginx:1.25
        env:
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef: {name: db, key: password}
        - name: MODE
          value: production
        envFrom:
        - configMapRef: {name: app-config}
        - secretRef: {name: app-secrets}
`,
			reported: `[{"name": "app", "image": "nginx:1.25", "envFrom": [{"prefix": "XXXXXX"}], "env": [{"name": "DB_PASSWORD", "value": "XXXXXX"}, {"name": "MODE", "value": "XXXXXX"}], "resources": {}, "securityContext": {"privileged": true}}]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useScanReportRedactor(t)
			chartDir := writeFidelityChart(t, tt.container)
			out := filepath.Join(t.TempDir(), "values.yaml")

			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, reportResource(t, tt.reported))}, out, false)
			require.NoError(t, err)

			content, readErr := os.ReadFile(out)
			require.NoError(t, readErr)
			assert.Equal(t, "securityContext:\n  privileged: false\n", string(content))
		})
	}
}

// Cleaning the render the way the scan cleaned the report must not hide a real
// difference: a report made from another render is still refused.
func TestWriteHelmValuesFile_StillRefusesAReportFromAnotherRender(t *testing.T) {
	tests := []struct {
		name     string
		reported string
	}{
		{
			name:     "another image",
			reported: `[{"name": "app", "image": "nginx:1.24", "resources": {}, "securityContext": {"privileged": true}}]`,
		},
		{
			name:     "another resource limit",
			reported: `[{"name": "app", "image": "nginx:1.25", "resources": {"limits": {"cpu": "250m"}}, "securityContext": {"privileged": true}}]`,
		},
		{
			name:     "another number of env vars",
			reported: `[{"name": "app", "image": "nginx:1.25", "env": [{"name": "MODE", "value": "XXXXXX"}, {"name": "EXTRA", "value": "XXXXXX"}], "resources": {}, "securityContext": {"privileged": true}}]`,
		},
	}
	container := `      - name: app
        image: nginx:1.25
        resources:
          limits: {cpu: 0.5}
        env:
        - name: MODE
          value: production
`
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useScanReportRedactor(t)
			chartDir := writeFidelityChart(t, container)
			out := filepath.Join(t.TempDir(), "values.yaml")

			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, reportResource(t, tt.reported))}, out, false)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "does not match the scan report")
			_, statErr := os.Stat(out)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

// The cleaning is applied to a copy of the render, never to the report.
func TestAsReportedResourceLeavesTheReportUntouched(t *testing.T) {
	useScanReportRedactor(t)
	resource := reportResource(t, `[{"name": "app", "image": "nginx:1.25", "env": [{"name": "MODE", "value": "XXXXXX"}], "resources": {}}]`)
	before, err := json.Marshal(resource.Object)
	require.NoError(t, err)

	chartDir := writeFidelityChart(t, `      - name: app
        image: nginx:1.25
        env:
        - name: MODE
          value: production
`)
	require.NoError(t, verifyHelmRenderFidelity(privilegedFixSuggestion(chartDir, resource)))

	after, err := json.Marshal(resource.Object)
	require.NoError(t, err)
	assert.JSONEq(t, string(before), string(after))
}

// A report from an older kubescape can hold a value of aws configure set that is
// masked today. It still matches its chart, and an error never prints the value.
func TestWriteHelmValuesFile_OldReportWithAnAWSSecret(t *testing.T) {
	const secret = "fake"
	for _, tt := range []struct {
		name, reported, rendered string
		wantErr                  bool
	}{
		{"same script", "aws configure set aws_secret_access_key " + secret + " && aws s3 ls", "aws configure set aws_secret_access_key " + secret + " && aws s3 ls", false},
		{"another command", "aws configure set aws_secret_access_key " + secret + " && aws s3 ls", "aws configure set aws_secret_access_key " + secret + " && aws s3 rm", true},
		{"added option", "aws configure set aws_secret_access_key " + secret + " && aws s3 ls", "aws configure set aws_secret_access_key " + secret + " --profile ci && aws s3 ls", true},
		{"report masks more than today", "mytool XXXXXX --region a", "mytool " + secret + " --region b", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useScanReportRedactor(t)
			chartDir := writeFidelityChart(t, "      - name: app\n        image: nginx:1.25\n        command: [\"sh\", \"-c\", \""+tt.rendered+"\"]\n")
			resource := reportResource(t, `[{"name": "app", "image": "nginx:1.25", "command": ["sh", "-c", "`+tt.reported+`"], "resources": {}, "securityContext": {"privileged": true}}]`)

			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, resource)}, filepath.Join(t.TempDir(), "values.yaml"), false)
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "does not match the scan report")
			assert.NotContains(t, err.Error(), secret)
		})
	}
}

package fixhandler

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useRedactor installs redact as the fix report redactor and restores the
// previous one when the test ends.
func useRedactor(t *testing.T, redact func(map[string]interface{})) {
	t.Helper()
	previous := reportRedactor
	SetReportRedactor(redact)
	t.Cleanup(func() { reportRedactor = previous })
}

// useScanReportRedactor installs the scan's own redaction, as core does for
// kubescape fix, and restores the previous one when the test ends.
func useScanReportRedactor(t *testing.T) {
	t.Helper()
	useRedactor(t, opaprocessor.RedactForReport)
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

// A report from an older kubescape can hold a password that is masked today. It
// still matches its chart, and an error never prints the password.
func TestWriteHelmValuesFile_ReportWithASecretMaskedSince(t *testing.T) {
	const secret = "fake"
	for _, tt := range []struct {
		name, image string
		wantErr     bool
	}{
		{"same chart", "nginx:1.25", false},
		{"another chart", "nginx:1.24", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useScanReportRedactor(t)
			command := `["etcdctl", "--user", "root:` + secret + `", "get", "/"]`
			chartDir := writeFidelityChart(t, "      - name: app\n        image: nginx:1.25\n        command: "+command+"\n")
			resource := reportResource(t, `[{"name": "app", "image": "`+tt.image+`", "command": `+command+`, "resources": {}, "securityContext": {"privileged": true}}]`)
			out := filepath.Join(t.TempDir(), "values.yaml")

			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, resource)}, out, false)
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "does not match the scan report")
			assert.NotContains(t, err.Error(), secret)
		})
	}
}

// Only the masked password is skipped in the comparison: the rest of a script
// must still match the chart.
func TestWriteHelmValuesFile_ComparesTheTextAroundAMask(t *testing.T) {
	const secret = "fake"
	for _, tt := range []struct {
		name, reported, rendered string
		wantErr                  bool
	}{
		{"old report, same script", "etcdctl --user root:" + secret + " --endpoints=http://old get /", "etcdctl --user root:" + secret + " --endpoints=http://old get /", false},
		{"old report, another endpoint", "etcdctl --user root:" + secret + " --endpoints=http://old get /", "etcdctl --user root:" + secret + " --endpoints=http://new get /", true},
		{"old report, added option", "etcdctl --user root:" + secret + " get /", "etcdctl --user root:" + secret + " --prefix get /", true},
		{"new report, added option", "etcdctl --user root:XXXXXX get /", "etcdctl --user root:" + secret + " --prefix get /", true},
		{"new report, same script", "etcdctl --user root:XXXXXX --endpoints=http://old get /", "etcdctl --user root:" + secret + " --endpoints=http://old get /", false},
		{"new report, another endpoint", "etcdctl --user root:XXXXXX --endpoints=http://old get /", "etcdctl --user root:" + secret + " --endpoints=http://new get /", true},
		{"report masks more than today", "mytool XXXXXX --endpoints=http://old", "mytool " + secret + " --endpoints=http://new", true},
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

// The cleaning is applied to a copy of the render and of the report, never to
// the report itself.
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

// A command masked whole matches any other command. A script with many
// arithmetic comparisons stays in the report, so a change to it is still found.
func TestVerifyHelmRenderFidelity_ArithmeticComparisons(t *testing.T) {
	useScanReportRedactor(t)
	script := strings.Repeat("((i<(n+1))); ", 300)
	container := func(script string) string {
		return `      - name: app
        image: nginx
        command: ["bash", "-c", "` + script + `"]
`
	}
	// The report holds the script as the scan cleans it.
	scanned := reportResource(t, `[{"name":"app","image":"nginx","command":["bash","-c","`+script+`echo original"],"resources":{},"securityContext":{"privileged":true}}]`)
	reported, err := asReportedResource(scanned.Object.(map[string]interface{}))
	require.NoError(t, err)
	scanned.Object = reported

	require.NoError(t, verifyHelmRenderFidelity(privilegedFixSuggestion(writeFidelityChart(t, container(script+"echo original")), scanned)))
	err = verifyHelmRenderFidelity(privilegedFixSuggestion(writeFidelityChart(t, container(script+"echo changed")), scanned))
	require.ErrorContains(t, err, "containers[0].command[2]")
}

// Older scanners wrote the literal lftp input. The same chart must still
// export, but masking a password must not hide changes to the rest of a script.
func TestWriteHelmValuesFile_LftpReportCompatibility(t *testing.T) {
	useScanReportRedactor(t)
	for _, tt := range []struct {
		name     string
		password string
		changed  bool
	}{
		{"older report", "fake", false},
		{"current report", "XXXXXX", false},
		{"older report with changed command", "fake", true},
		{"current report with changed command", "XXXXXX", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resource := reportResource(t, `[{"name":"app","image":"nginx","command":["sh","-c"],"args":["echo 'user demo `+tt.password+`' | lftp; echo original"],"resources":{},"securityContext":{"privileged":true}}]`)
			before := deepCopyMap(resource.Object.(map[string]interface{}))
			suffix := "original"
			if tt.changed {
				suffix = "changed"
			}
			chartDir := writeFidelityChart(t, `      - name: app
        image: nginx
        command: ["sh", "-c"]
        args: ["echo 'user demo fake' | lftp; echo `+suffix+`"]
`)
			out := filepath.Join(t.TempDir(), "values.yaml")
			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, resource)}, out, false)
			assert.Equal(t, before, resource.Object)
			if tt.changed {
				require.ErrorContains(t, err, "containers[0].args[0]")
				assert.NotContains(t, err.Error(), "fake")
				assert.NotContains(t, err.Error(), "original")
				assert.NotContains(t, err.Error(), "changed")
				assert.NoFileExists(t, out)
				return
			}
			require.NoError(t, err)
			content, err := os.ReadFile(out)
			require.NoError(t, err)
			assert.Equal(t, "securityContext:\n  privileged: false\n", string(content))
		})
	}
}

// Masking a password must not hide where the command writes its output.
func TestWriteHelmValuesFile_RedirectionAfterAPassword(t *testing.T) {
	useScanReportRedactor(t)
	for _, tt := range []struct {
		name, scanned, rendered string
		// refused is part of the error when no values file may be written.
		refused string
	}{
		{"same descriptor", "mysql -pfake>&1 app", "mysql -pfake>&1 app", ""},
		{"another descriptor", "mysql -pfake>&1 app", "mysql -pfake>&2 app", "value differs"},
		{"another file", "mysql -pfake>a app", "mysql -pfake>b app", "value differs"},
		{"another here-string", "mysql -pfake>&2<<<one", "mysql -pfake>&2<<<two", "is masked in the report"},
		{"another here-string after the password", "mysql -pfake<<<one", "mysql -pfake<<<two", "is masked in the report"},
		{"another here-string as the password", "tool --password <<< one", "tool --password <<< two", "is masked in the report"},
		{"another here-string in a heredoc", "bash <<EOF\\nmysql -pfake>&2<<<one\\nEOF", "bash <<EOF\\nmysql -pfake>&2<<<two\\nEOF", "is masked in the report"},
		{"another descriptor in a heredoc", "bash <<EOF\\nmysql -pfake>&1\\nEOF", "bash <<EOF\\nmysql -pfake>&2\\nEOF", "is masked in the report"},
		{"here-string removed", "mysql -pfake<<<one", "mysql -pfake", "is masked in the report"},
		{"here-string added", "mysql -pfake", "mysql -pfake<<<one", "value differs"},
		{"same quoted password with <<<", "mysql -p'a<<<fake' app", "mysql -p'a<<<fake' app", ""},
		// The report can't tell whether a masked here-string is the same.
		{"same here-string", "mysql -pfake>&2<<<one", "mysql -pfake>&2<<<one", "is masked in the report"},
		{"another here-string that is not masked", "mysql -pfake app <<<one", "mysql -pfake app <<<two", "value differs"},
		{"same here-string that is not masked", "mysql -pfake app <<<one", "mysql -pfake app <<<one", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The report holds what the scan writes for the scanned chart.
			resource := reportResource(t, `[{"name":"app","image":"nginx","command":["sh","-c"],"args":["`+tt.scanned+`"],"resources":{},"securityContext":{"privileged":true}}]`)
			reported, err := asReportedResource(resource.Object.(map[string]interface{}))
			require.NoError(t, err)
			data, err := json.Marshal(reported)
			require.NoError(t, err)
			require.NotContains(t, string(data), "fake")
			resource.Object = reported

			chartDir := writeFidelityChart(t, `      - name: app
        image: nginx
        command: ["sh", "-c"]
        args: ["`+tt.rendered+`"]
`)
			out := filepath.Join(t.TempDir(), "values.yaml")
			err = WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, resource)}, out, false)
			if tt.refused != "" {
				require.ErrorContains(t, err, "containers[0].args[0]: ")
				require.ErrorContains(t, err, tt.refused)
				assert.NoFileExists(t, out)
				return
			}
			require.NoError(t, err)
			assert.FileExists(t, out)
		})
	}
}

// Only a command that a shell reads can have its input masked. The same text in
// another field must not stop the export.
func TestWriteHelmValuesFile_MaskedInputOnlyInShellCommands(t *testing.T) {
	useScanReportRedactor(t)
	const masked = ": the input or a redirection of a command is masked in the report"
	shell := func(script string) string { return `["sh", "-c", "` + script + `"]` }
	for _, tt := range []struct {
		name string
		// field is put into the chart, with scanned and then rendered for %s.
		field, scanned, rendered string
		annotation               bool
		refused                  string
	}{
		{name: "same annotation with the text of a masked here-string", annotation: true, field: "note: %s", scanned: `"<<<XXXXXX"`},
		{name: "same annotation with the text of a masked redirection", annotation: true, field: "note: %s", scanned: `"XXXXXX>XXXXXX"`},
		{name: "same annotation with a here-string and a password", annotation: true, field: "note: %s", scanned: `"<<<XXXXXX https://me:fake@example.com"`},
		{name: "changed annotation", annotation: true, field: "note: %s", scanned: `"<<<XXXXXX one"`, rendered: `"<<<XXXXXX two"`, refused: "annotations.note: value differs"},
		{name: "same environment variable name", field: "env: [{name: %s, value: a}]", scanned: `"<<<XXXXXX"`},
		{name: "same working directory", field: "workingDir: %s", scanned: `"/<<<XXXXXX"`},
		{name: "changed working directory", field: "workingDir: %s", scanned: `"/<<<XXXXXX"`, rendered: `"/<<<other"`, refused: "workingDir: value differs"},
		{name: "same argument of a command without a shell", field: "command: %s", scanned: `["curl", "-d", "<<<XXXXXX", "https://example.com"]`},
		{name: "changed argument of a command without a shell", field: "command: %s", scanned: `["curl", "-d", "<<<XXXXXX one", "https://example.com"]`, rendered: `["curl", "-d", "<<<XXXXXX two", "https://example.com"]`, refused: "command[2]: value differs"},
		{name: "same here-string in a command", field: "command: %s", scanned: shell("mysql -pfake<<<one"), refused: "containers[0].command[2]" + masked},
		{name: "another here-string in a command", field: "command: %s", scanned: shell("mysql -pfake<<<one"), rendered: shell("mysql -pfake<<<two"), refused: "containers[0].command[2]" + masked},
		{name: "another here-string in a probe", field: "livenessProbe: {exec: {command: %s}}", scanned: shell("mysql -pfake<<<one"), rendered: shell("mysql -pfake<<<two"), refused: "livenessProbe.exec.command[2]" + masked},
		{name: "another here-string in a lifecycle hook", field: "lifecycle: {preStop: {exec: {command: %s}}}", scanned: shell("mysql -pfake<<<one"), rendered: shell("mysql -pfake<<<two"), refused: "preStop.exec.command[2]" + masked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			chart := func(value string) string {
				field := strings.Replace(tt.field, "%s", value, 1)
				if !tt.annotation {
					return writeFidelityChart(t, "      - name: app\n        image: nginx\n        "+field+"\n")
				}
				dir := writeFidelityChart(t, "      - name: app\n        image: nginx\n")
				path := filepath.Join(dir, "templates", "web.yaml")
				data, err := os.ReadFile(path)
				require.NoError(t, err)
				changed := strings.Replace(string(data), "  name: web\n", "  name: web\n  annotations:\n    "+field+"\n", 1)
				require.NotEqual(t, string(data), changed)
				require.NoError(t, os.WriteFile(path, []byte(changed), 0600)) // #nosec G703 -- the path is in the temporary folder of the test
				return dir
			}
			resource := scanReportFromChart(t, chart(tt.scanned), opaprocessor.RedactForReport)
			// Each chart has its own temporary folder.
			delete(resource.Object.(map[string]interface{}), "sourcePath")
			data, err := json.Marshal(resource.Object)
			require.NoError(t, err)
			require.NotContains(t, string(data), "fake")
			require.Contains(t, string(data), "XXXXXX")

			rendered := tt.rendered
			if rendered == "" {
				rendered = tt.scanned
			}
			out := filepath.Join(t.TempDir(), "values.yaml")
			err = WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chart(rendered), resource)}, out, false)
			if tt.refused != "" {
				require.ErrorContains(t, err, tt.refused)
				assert.NoFileExists(t, out)
				return
			}
			require.NoError(t, err)
			assert.FileExists(t, out)
		})
	}
}

var (
	pre7215CurlOutputLookalike = regexp.MustCompile(`-sEreport:[^\s"']+`)
	pre7215CurlUserLookalike   = regexp.MustCompile(`-busername=[^\s"']+`)
)

func replaceContainerArg(obj map[string]interface{}, oldSubstr, newSubstr string) {
	raw, err := json.Marshal(obj)
	if err != nil {
		return
	}
	var normalized map[string]interface{}
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return
	}
	spec, _ := normalized["spec"].(map[string]interface{})
	tmpl, _ := spec["template"].(map[string]interface{})
	podSpec, _ := tmpl["spec"].(map[string]interface{})
	containers, _ := podSpec["containers"].([]interface{})
	for _, c := range containers {
		cm, ok := c.(map[string]interface{})
		if !ok {
			continue
		}
		for _, field := range []string{"command", "args"} {
			items, ok := cm[field].([]interface{})
			if !ok {
				continue
			}
			for i, item := range items {
				if s, ok := item.(string); ok {
					items[i] = strings.ReplaceAll(s, oldSubstr, newSubstr)
				}
			}
		}
	}
	for k := range obj {
		delete(obj, k)
	}
	for k, v := range normalized {
		obj[k] = v
	}
}

// pre7215ReportRedactor models a Kubescape redactor from before #7215: it runs
// the current report redactor and additionally over-masks the non-secret curl
// lookalike arguments that #7215 stopped masking.
//
// In the new-report/old-fix tests below, installing this modeled redactor into
// the current comparator exercises a fix binary that carries this comparator
// (for example, a backport to a pre-#7215 release or a future redaction
// relaxation); an unmodified binary built before this comparator change still
// runs the old comparator.
func pre7215ReportRedactor(obj map[string]interface{}) {
	opaprocessor.RedactForReport(obj)
	raw, err := json.Marshal(obj)
	if err != nil {
		return
	}
	var normalized map[string]interface{}
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return
	}
	maskLookalike := func(s string) string {
		s = pre7215CurlOutputLookalike.ReplaceAllString(s, "-sEreport:XXXXXX")
		s = pre7215CurlUserLookalike.ReplaceAllString(s, "-bXXXXXX")
		return s
	}
	spec, _ := normalized["spec"].(map[string]interface{})
	tmpl, _ := spec["template"].(map[string]interface{})
	podSpec, _ := tmpl["spec"].(map[string]interface{})
	containers, _ := podSpec["containers"].([]interface{})
	for _, c := range containers {
		cm, ok := c.(map[string]interface{})
		if !ok {
			continue
		}
		for _, field := range []string{"command", "args"} {
			items, ok := cm[field].([]interface{})
			if !ok {
				continue
			}
			for i, item := range items {
				if s, ok := item.(string); ok {
					items[i] = maskLookalike(s)
				}
			}
		}
	}
	for k := range obj {
		delete(obj, k)
	}
	for k, v := range normalized {
		obj[k] = v
	}
}

// scanReportFromChart renders the Deployment in chartDir, cleans it with redact
// just as kubescape scan does before writing the report JSON, and returns the
// resulting report resource.
func scanReportFromChart(t *testing.T, chartDir string, redact func(map[string]interface{})) *reporthandling.Resource {
	t.Helper()
	stub := &reporthandling.Resource{
		Object: map[string]interface{}{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]interface{}{"name": "web"},
		},
	}
	s := privilegedFixSuggestion(chartDir, stub)
	rendered, err := renderChartWithOverrides(s, nil)
	require.NoError(t, err)
	obj, err := findRenderedResource(rendered, s)
	require.NoError(t, err)
	redact(obj)
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	var reported map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &reported))
	return &reporthandling.Resource{Object: reported}
}

// End-to-end regression for #7443: a report produced by a newer Kubescape
// version (preserving non-secret curl arguments such as -sEreport:v2 after
// #7215) must still pass fidelity verification when an older fix binary masks
// those rendered values, as long as the chart inputs are unchanged.
func TestWriteHelmValuesFile_CrossVersionRedactionUnchangedChart(t *testing.T) {
	tests := []struct {
		name               string
		container          string
		reportRedactor     func(map[string]interface{})
		fixRedactor        func(map[string]interface{})
		expectReportSubstr string
	}{
		{
			name: "new report with modeled stricter fix accepts unchanged curl -o lookalike filename",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:v2", "https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"-sEreport:v2"`,
		},
		{
			name: "new report with modeled stricter fix accepts unchanged curl -u lookalike username",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-u", "-busername=team", "https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"-busername=team"`,
		},
		{
			name: "new report with modeled stricter fix accepts shell command with both masked secret and preserved lookalike",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"curl -u alice:XXXXXX -o -sEreport:v2 https://example.com"`,
		},
		{
			name: "new report with modeled stricter fix accepts shell command with normalized Authorization header without space and preserved lookalike",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'Authorization:fake' -o -sEreport:v2 https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"curl -H 'Authorization: XXXXXX' -o -sEreport:v2 https://example.com"`,
		},
		{
			name: "new report with modeled stricter fix accepts shell command with normalized Authorization header with extra whitespace and preserved lookalike",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'Authorization:  Bearer fake' -o -sEreport:v2 https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"curl -H 'Authorization: XXXXXX' -o -sEreport:v2 https://example.com"`,
		},
		{
			name: "old report with new fix accepts unchanged curl -o lookalike filename",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:v2", "https://example.com"]
`,
			reportRedactor:     pre7215ReportRedactor,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"-sEreport:XXXXXX"`,
		},
		{
			name: "old report with new fix accepts unchanged curl -u lookalike username",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-u", "-busername=team", "https://example.com"]
`,
			reportRedactor:     pre7215ReportRedactor,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"-bXXXXXX"`,
		},
		{
			name: "old report with new fix accepts shell command with both masked secret and old over-masked lookalike",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			reportRedactor:     pre7215ReportRedactor,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"curl -u alice:XXXXXX -o -sEreport:XXXXXX https://example.com"`,
		},
		{
			name: "new report with modeled stricter fix accepts quoted git config extraheader value alongside preserved lookalike",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["git -c http.extraheader='Authorization: Bearer fake' fetch && curl -o -sEreport:v2 https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"git -c http.extraheader=Authorization: XXXXXX fetch && curl -o -sEreport:v2 https://example.com"`,
		},
		{
			name: "new report with modeled stricter fix accepts whole-quoted git config extraheader alongside preserved lookalike",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["git -c 'http.https://git.example.com/a b/.extraheader=Authorization: Bearer fake' fetch && curl -o -sEreport:v2 https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"git -c 'http.https://git.example.com/a b/.extraheader=Authorization: XXXXXX' fetch && curl -o -sEreport:v2 https://example.com"`,
		},
		{
			name: "old report with new fix accepts compatible narrower partial redaction inside one curl -u argument",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-u", "-busername=team:fake", "https://example.com"]
`,
			reportRedactor:     pre7215ReportRedactor,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"-bXXXXXX"`,
		},
		{
			name: "new report with modeled stricter fix accepts compatible narrower partial redaction inside one curl -u argument",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-u", "-busername=team:fake", "https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"-busername=team:XXXXXX"`,
		},
		{
			name: "old report with new fix accepts unchanged output filename containing literal XXXXXX",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:prefixXXXXXXsuffix", "https://example.com"]
`,
			reportRedactor:     pre7215ReportRedactor,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"-sEreport:XXXXXX"`,
		},
		{
			name: "new report with modeled stricter fix accepts partially quoted username alongside preserved lookalike",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u 'alice':fake -o -sEreport:v2 https://example.com"]
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        pre7215ReportRedactor,
			expectReportSubstr: `"curl -u 'alice:XXXXXX' -o -sEreport:v2 https://example.com"`,
		},
		{
			name: "old report with new fix accepts spaced value inside a single quoted argument",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'X-Custom: Bearer spaced value' https://example.com"]
`,
			reportRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				replaceContainerArg(obj, "Bearer spaced value", "XXXXXX")
			},
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"curl -H 'X-Custom: XXXXXX' https://example.com"`,
		},
		{
			name: "old report with new fix accepts spaced value inside a standalone header argument",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-H", "X-Custom: Bearer spaced value", "https://example.com"]
`,
			reportRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				replaceContainerArg(obj, "Bearer spaced value", "XXXXXX")
			},
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"X-Custom: XXXXXX"`,
		},
		{
			name: "old report with new fix accepts unchanged nested command substitution",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['echo "$(curl -u alice:fake -o -sEreport:v2 https://example.com)"']
`,
			reportRedactor:     pre7215ReportRedactor,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `-sEreport:XXXXXX`,
		},
		{
			name: "old report with new fix accepts spaced value inside quoted argument nested in command substitution",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['echo "$(curl -H "X-Custom: Bearer spaced value" https://example.com)"']
`,
			reportRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				replaceContainerArg(obj, "Bearer spaced value", "XXXXXX")
			},
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `X-Custom: XXXXXX`,
		},
		{
			name: "old report with new fix preserves literal IFS expansion in direct argv",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:v2${IFS}backup", "https://example.com"]
`,
			reportRedactor:     pre7215ReportRedactor,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"-sEreport:XXXXXX"`,
		},
		{
			name: "old report with new fix preserves literal semicolon in direct argv",
			container: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:v2;backup", "https://example.com"]
`,
			reportRedactor:     pre7215ReportRedactor,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"-sEreport:XXXXXX"`,
		},
		{
			name: "old report with new fix preserves single-quoted IFS expansion in shell script",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -o '-sEreport:v2${IFS}backup' https://example.com"]
`,
			reportRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				replaceContainerArg(obj, "v2${IFS}backup", "XXXXXX")
			},
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `'-sEreport:XXXXXX'`,
		},
		{
			name: "old report with new fix preserves double-quoted IFS expansion in shell script",
			container: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['curl -o "-sEreport:v2${IFS}backup" https://example.com']
`,
			reportRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				replaceContainerArg(obj, "v2${IFS}backup", "XXXXXX")
			},
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `\"-sEreport:XXXXXX\"`,
		},
		{
			name: "same version accepts unchanged image containing literal XXXXXX",
			container: `      - name: app
        image: example/app:vXXXXXX
`,
			reportRedactor:     opaprocessor.RedactForReport,
			fixRedactor:        opaprocessor.RedactForReport,
			expectReportSubstr: `"example/app:vXXXXXX"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chartDir := writeFidelityChart(t, tt.container)
			report := scanReportFromChart(t, chartDir, tt.reportRedactor)
			var reportBuf bytes.Buffer
			enc := json.NewEncoder(&reportBuf)
			enc.SetEscapeHTML(false)
			require.NoError(t, enc.Encode(report.Object))
			require.Contains(t, reportBuf.String(), tt.expectReportSubstr)

			useRedactor(t, tt.fixRedactor)
			out := filepath.Join(t.TempDir(), "values.yaml")

			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, report)}, out, false)
			require.NoError(t, err)

			content, readErr := os.ReadFile(out)
			require.NoError(t, readErr)
			assert.Equal(t, "securityContext:\n  privileged: false\n", string(content))
		})
	}
}

// Cross-version redaction compatibility must not weaken fidelity verification:
// a rendered-side placeholder is never an unconditional wildcard, and unmasked
// segments of a report-side placeholder must still match the chart render.
func TestWriteHelmValuesFile_CrossVersionRedactionRefusesChangedChart(t *testing.T) {
	tests := []struct {
		name           string
		scannedChart   string
		renderedChart  string
		reportRedactor func(map[string]interface{})
		fixRedactor    func(map[string]interface{})
		expectErrPath  string
	}{
		{
			name: "new report with modeled stricter fix rejects changed curl -o filename even when fix masks both to XXXXXX",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:v2", "https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:v3", "https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].command[2]",
		},
		{
			name: "new report with modeled stricter fix rejects changed curl -u username lookalike",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-u", "-busername=team", "https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-u", "-busername=other", "https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].command[2]",
		},
		{
			name: "new report with modeled stricter fix rejects changed lookalike inside shell script with real secret",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v3 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed URL inside shell script with real secret",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://other.example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects extra flag inserted after masked secret in shell script",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake --insecure -o -sEreport:v2 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "literal XXXXXX in rendered chart without redaction does not match different report string",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:v2", "https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:XXXXXX", "https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].command[2]",
		},
		{
			name: "old report with new fix rejects changed unmasked prefix on curl -o filename",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEreport:v2", "https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-o", "-sEother:v2", "https://example.com"]
`,
			reportRedactor: pre7215ReportRedactor,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].command[2]",
		},
		{
			name: "old report with new fix rejects changed URL inside shell script",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://other.example.com"]
`,
			reportRedactor: pre7215ReportRedactor,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed filename beside normalized Authorization header",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'Authorization:fake' -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'Authorization:fake' -o -sEreport:v3 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed URL beside normalized Authorization header",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'Authorization:fake' -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'Authorization:fake' -o -sEreport:v2 https://other.example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed header name beside normalized Authorization header",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'Authorization:fake' -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'X-Api-Key:fake' -o -sEreport:v2 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "same version rejects extra flag inserted beside masked credential",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake --insecure -o -sEreport:v2 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "old report with new fix rejects extra flag inserted beside masked credential",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake --verbose -o -sEreport:v2 https://example.com"]
`,
			reportRedactor: pre7215ReportRedactor,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "old report with new fix rejects overlapping prefix and suffix on partial placeholder",
			scannedChart: `      - name: app
        image: nginx:1.25
        args: ["aXXXXXXa"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        args: ["a"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed filename beside quoted git config extraheader",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["git -c http.extraheader='Authorization: Bearer fake' fetch && curl -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["git -c http.extraheader='Authorization: Bearer fake' fetch && curl -o -sEreport:v3 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed header name in quoted git config extraheader",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["git -c http.extraheader='Authorization: Bearer fake' fetch && curl -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["git -c http.extraheader='X-Api-Key: Bearer fake' fetch && curl -o -sEreport:v2 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed username in narrower curl -u redaction",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-u", "-busername=team:fake", "https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["curl", "-u", "-busername=other:fake", "https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].command[2]",
		},
		{
			name: "old report with new fix rejects extra flag inserted after narrower curl -u redaction in shell script",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u -busername=team:fake -o -sEreport:prefixXXXXXXsuffix https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u -busername=team:fake --verbose -o -sEreport:prefixXXXXXXsuffix https://example.com"]
`,
			reportRedactor: pre7215ReportRedactor,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "old report with new fix rejects extra flag inserted after unquoted masked lookalike without XXXXXX in fill",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -o -sEreport:v2 --insecure https://example.com"]
`,
			reportRedactor: pre7215ReportRedactor,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "old report with new fix rejects quote breakout inserting extra flag after single-quoted masked header",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'X-Custom: Bearer spaced value' https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -H 'X-Custom: Bearer' --insecure 'x' https://example.com"]
`,
			reportRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				replaceContainerArg(obj, "Bearer spaced value", "XXXXXX")
			},
			fixRedactor:   opaprocessor.RedactForReport,
			expectErrPath: "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed username in partially quoted credential",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u 'alice':fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u 'bob':fake -o -sEreport:v2 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "new report with modeled stricter fix rejects changed filename beside partially quoted credential",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u 'alice':fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u 'alice':fake -o -sEreport:v3 https://example.com"]
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    pre7215ReportRedactor,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "same version rejects extra flag inserted inside double-quoted command substitution",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['echo "$(curl -u alice:fake -o -sEreport:v2 https://example.com)"']
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['echo "$(curl -u alice:fake --insecure -o -sEreport:v2 https://example.com)"']
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "old report with new fix rejects extra flag inserted inside double-quoted command substitution",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['echo "$(curl -u alice:fake -o -sEreport:v2 https://example.com)"']
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['echo "$(curl -u alice:fake --insecure -o -sEreport:v2 https://example.com)"']
`,
			reportRedactor: pre7215ReportRedactor,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "same version rejects extra flag inserted inside double-quoted backtick command substitution",
			scannedChart: "      - name: app\n" +
				"        image: nginx:1.25\n" +
				"        command: [\"sh\", \"-c\"]\n" +
				"        args: ['echo \"`curl -u alice:fake -o -sEreport:v2 https://example.com`\"']\n",
			renderedChart: "      - name: app\n" +
				"        image: nginx:1.25\n" +
				"        command: [\"sh\", \"-c\"]\n" +
				"        args: ['echo \"`curl -u alice:fake --insecure -o -sEreport:v2 https://example.com`\"']\n",
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "old report with new fix rejects quote breakout inside double-quoted command substitution",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['echo "$(curl -H "X-Custom: Bearer spaced value" https://example.com)"']
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['echo "$(curl -H "X-Custom: Bearer" --insecure "x" https://example.com)"']
`,
			reportRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				replaceContainerArg(obj, "Bearer spaced value", "XXXXXX")
			},
			fixRedactor:   opaprocessor.RedactForReport,
			expectErrPath: "containers[0].args[0]",
		},
		{
			name: "same version rejects changed command when render exceeds 256-substitution limit and collapses to XXXXXX",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -u alice:fake -o -sEreport:v2 https://example.com"]
`,
			renderedChart: "      - name: app\n" +
				"        image: nginx:1.25\n" +
				"        command: [\"sh\", \"-c\"]\n" +
				"        args: [\"curl -u alice:fake" + strings.Repeat("$(true)", 257) + " --insecure -o -sEreport:v2 https://example.com\"]\n",
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "old report with new fix rejects unquoted IFS expansion inserting extra flag in shell script",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -o -sEreport:v2 https://example.com"]
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ["curl -o -sEreport:v2${IFS}--insecure https://example.com"]
`,
			reportRedactor: pre7215ReportRedactor,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].args[0]",
		},
		{
			name: "old report with new fix rejects double-quoted positional-args expansion in shell script",
			scannedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['curl -H "X-Custom: Bearer spaced value" https://example.com']
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        command: ["sh", "-c"]
        args: ['curl -H "X-Custom: Bearer $@" https://example.com']
`,
			reportRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				replaceContainerArg(obj, "Bearer spaced value", "XXXXXX")
			},
			fixRedactor:   opaprocessor.RedactForReport,
			expectErrPath: "containers[0].args[0]",
		},
		{
			name: "same version rejects changed container image when scanned image contains literal XXXXXX",
			scannedChart: `      - name: app
        image: example/app:vXXXXXX
`,
			renderedChart: `      - name: app
        image: example/app:vother
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].image",
		},
		{
			name: "same version rejects changed container image when scanned image is literal XXXXXX",
			scannedChart: `      - name: app
        image: XXXXXX
`,
			renderedChart: `      - name: app
        image: nginx:1.25
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].image",
		},
		{
			name: "same version rejects changed env var name containing literal XXXXXX",
			scannedChart: `      - name: app
        image: nginx:1.25
        env:
        - name: TOKEN_XXXXXX
          value: secret
`,
			renderedChart: `      - name: app
        image: nginx:1.25
        env:
        - name: TOKEN_OTHER
          value: secret
`,
			reportRedactor: opaprocessor.RedactForReport,
			fixRedactor:    opaprocessor.RedactForReport,
			expectErrPath:  "containers[0].env[0].name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chartDir := writeFidelityChart(t, tt.scannedChart)
			report := scanReportFromChart(t, chartDir, tt.reportRedactor)

			// Update the chart template in place to simulate changed chart inputs
			// on the same chart directory without changing sourcePath metadata.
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
` + tt.renderedChart + `        securityContext:
          privileged: {{ .Values.securityContext.privileged }}
`
			require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", "web.yaml"), []byte(template), 0600))

			useRedactor(t, tt.fixRedactor)
			out := filepath.Join(t.TempDir(), "values.yaml")

			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, report)}, out, false)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "does not match the scan report")
			assert.Contains(t, err.Error(), tt.expectErrPath)
			assert.NotContains(t, err.Error(), "https://other.example.com")
			assert.NotContains(t, err.Error(), "https://example.com")
			_, statErr := os.Stat(out)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func TestWriteHelmValuesFile_LongRepeatedPlaceholderFailsQuickly(t *testing.T) {
	longFail := "p" + strings.Repeat("a", 60000) + ";"
	longPass := "p" + strings.Repeat("a", 60000)

	writeAnnotatedChart := func(t *testing.T, note string) string {
		t.Helper()
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: shop\nversion: 0.1.0\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("securityContext:\n  privileged: true\n"), 0600))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
		template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  annotations:
    note: ` + `"` + note + `"` + `
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: app
        image: nginx:1.25
        securityContext:
          privileged: {{ .Values.securityContext.privileged }}
`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "web.yaml"), []byte(template), 0600))
		return dir
	}

	reportWithNote := func(t *testing.T, note string) *reporthandling.Resource {
		t.Helper()
		res := reportResource(t, `[{"name": "app", "image": "nginx:1.25", "securityContext": {"privileged": true}}]`)
		obj := res.Object.(map[string]interface{})
		meta := obj["metadata"].(map[string]interface{})
		meta["annotations"] = map[string]interface{}{"note": note}
		return res
	}

	tests := []struct {
		name         string
		reportNote   string
		renderedNote string
		fixRedactor  func(map[string]interface{})
		expectErr    bool
	}{
		{
			name:         "single middle literal with 60k repeated alignments fails quickly",
			reportNote:   "pXXXXXXaXXXXXX",
			renderedNote: longFail,
			fixRedactor:  opaprocessor.RedactForReport,
			expectErr:    true,
		},
		{
			name:         "multiple middle literals with 60k repeated alignments fail quickly",
			reportNote:   "pXXXXXXaXXXXXXaXXXXXXaXXXXXX",
			renderedNote: longFail,
			fixRedactor:  opaprocessor.RedactForReport,
			expectErr:    true,
		},
		{
			name:         "raw redactor normalization with multiple middle literals fails quickly",
			reportNote:   "pXXXXXXaXXXXXXaXXXXXXz",
			renderedNote: longFail,
			fixRedactor: func(obj map[string]interface{}) {
				opaprocessor.RedactForReport(obj)
				if meta, ok := obj["metadata"].(map[string]interface{}); ok {
					if ann, ok := meta["annotations"].(map[string]interface{}); ok {
						ann["note"] = "pXXXXXX"
					}
				}
			},
			expectErr: true,
		},
		{
			name:         "long matching repeated alignment succeeds quickly",
			reportNote:   "pXXXXXXaXXXXXX",
			renderedNote: longPass,
			fixRedactor:  opaprocessor.RedactForReport,
			expectErr:    false,
		},
		{
			name:         "many adjacent placeholders fail closed quickly",
			reportNote:   "p" + strings.Repeat("XXXXXX", 10000) + "z",
			renderedNote: "p" + strings.Repeat("y", 60000) + "z",
			fixRedactor:  opaprocessor.RedactForReport,
			expectErr:    true,
		},
		{
			name:         "many non-empty middle literals exceeding work budget fail closed quickly",
			reportNote:   "p" + strings.Repeat("XXXXXXa", 200) + "z",
			renderedNote: "p" + strings.Repeat("a", 60000) + "z",
			fixRedactor:  opaprocessor.RedactForReport,
			expectErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chartDir := writeAnnotatedChart(t, tt.renderedNote)
			report := reportWithNote(t, tt.reportNote)
			useRedactor(t, tt.fixRedactor)
			out := filepath.Join(t.TempDir(), "values.yaml")

			start := time.Now()
			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedFixSuggestion(chartDir, report)}, out, false)
			elapsed := time.Since(start)
			assert.Less(t, elapsed, 5*time.Second, "matching %d-byte annotation took %v", len(tt.renderedNote), elapsed)

			if tt.expectErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "does not match the scan report")
				assert.Contains(t, err.Error(), "annotations.note")
				_, statErr := os.Stat(out)
				require.ErrorIs(t, statErr, os.ErrNotExist)
			} else {
				require.NoError(t, err)
				content, readErr := os.ReadFile(out)
				require.NoError(t, readErr)
				assert.Equal(t, "securityContext:\n  privileged: false\n", string(content))
			}
		})
	}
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

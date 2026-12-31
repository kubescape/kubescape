package fixhandler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// writeHelmValuesTestChart creates a minimal chart whose container
// securityContext is driven by values, so correlated overrides can be
// re-rendered and verified.
func writeHelmValuesTestChart(t *testing.T) (string, *reporthandling.Resource) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("securityContext:\n  readOnlyRootFilesystem: false\n  runAsNonRoot: false\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
	template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            readOnlyRootFilesystem: {{ .Values.securityContext.readOnlyRootFilesystem }}
            runAsNonRoot: {{ .Values.securityContext.runAsNonRoot }}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(template), 0600))
	resource := &reporthandling.Resource{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "web"},
	}}
	return dir, resource
}

func TestCorrelateFixPathsWithValues(t *testing.T) {
	fixPaths := []armotypes.FixPath{
		{
			Path:  "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem",
			Value: "true",
		},
		{
			Path:  "spec.template.spec.containers[0].securityContext.privileged",
			Value: "false",
		},
		{
			Path:  "spec.replicas",
			Value: "2",
		},
	}

	candidateValues := []string{
		"securityContext.readOnlyRootFilesystem",
		".Values.replicaCount",
		"image.tag",
		"podSecurityContext.privileged",
		"securityContext.privileged",
		"privileged",
	}

	correlated := CorrelateFixPathsWithValues(fixPaths, candidateValues)
	// Must match securityContext.readOnlyRootFilesystem and securityContext.privileged.
	// Must NOT match podSecurityContext.privileged (pod-level anchor / unmatched trailing parent).
	// Must NOT match .Values.replicaCount or bare "privileged" (single-segment ambiguous candidates).
	require.Len(t, correlated, 2)

	assert.Equal(t, "securityContext.readOnlyRootFilesystem", correlated[0].ValuesPath)
	assert.Equal(t, "true", correlated[0].Value)

	assert.Equal(t, "securityContext.privileged", correlated[1].ValuesPath)
	assert.Equal(t, "false", correlated[1].Value)
}

func TestCorrelateFixPathsWithValues_ConflictingValuesExcluded(t *testing.T) {
	fixPaths := []armotypes.FixPath{
		{
			Path:  "spec.template.spec.containers[0].securityContext.privileged",
			Value: "false",
		},
		{
			Path:  "spec.template.spec.containers[1].securityContext.privileged",
			Value: "true",
		},
	}

	candidateValues := []string{
		"securityContext.privileged",
	}

	correlated := CorrelateFixPathsWithValues(fixPaths, candidateValues)
	// Conflicting values for the same ValuesPath must be excluded, not silently overwritten
	assert.Empty(t, correlated)
}

func TestGenerateProposedValuesYAML(t *testing.T) {
	correlated := []CorrelatedValueFix{
		{
			ValuesPath: "securityContext.readOnlyRootFilesystem",
			Value:      "true",
		},
		{
			ValuesPath: "securityContext.runAsNonRoot",
			Value:      "true",
		},
		{
			ValuesPath: "replicaCount",
			Value:      "3",
		},
	}

	yamlStr, err := GenerateProposedValuesYAML(correlated)
	require.NoError(t, err)
	assert.NotEmpty(t, yamlStr)

	var parsed struct {
		ReplicaCount    int `yaml:"replicaCount"`
		SecurityContext struct {
			ReadOnlyRootFilesystem bool `yaml:"readOnlyRootFilesystem"`
			RunAsNonRoot           bool `yaml:"runAsNonRoot"`
		} `yaml:"securityContext"`
	}

	require.NoError(t, yaml.Unmarshal([]byte(yamlStr), &parsed))
	assert.Equal(t, 3, parsed.ReplicaCount)
	assert.True(t, parsed.SecurityContext.ReadOnlyRootFilesystem)
	assert.True(t, parsed.SecurityContext.RunAsNonRoot)
}

func TestPrintHelmSuggestions_UncorrelatedCandidatesPreserved(t *testing.T) {
	s := HelmFixSuggestion{
		ChartName:    "mychart",
		ChartPath:    "/charts/mychart",
		TemplateFile: "templates/deployment.yaml",
		ValuesPaths:  []string{"securityContext.readOnlyRootFilesystem", "replicaCount"},
		FixPaths: []armotypes.FixPath{
			{
				Path:  "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem",
				Value: "true",
			},
			{
				Path:  "spec.replicas",
				Value: "3",
			},
		},
	}

	h := &FixHandler{}
	output := h.formatHelmSuggestions([]HelmFixSuggestion{s})

	// Correlated section should appear for the correlated fix path
	assert.Contains(t, output, "Correlated .Values edits:")
	assert.Contains(t, output, "- .Values.securityContext.readOnlyRootFilesystem = true")
	assert.Contains(t, output, "readOnlyRootFilesystem: true")

	// Because spec.replicas was not correlated, candidate .Values list must NOT be hidden
	assert.Contains(t, output, "Candidate .Values keys referenced by this template:")
	assert.Contains(t, output, "- .Values.replicaCount")
	assert.False(t, strings.Contains(output, "- .Values.securityContext.readOnlyRootFilesystem\n\tEdit"),
		"already correlated keys should not be duplicated in candidate list")
}

// A fix under any of a pod spec's container lists is container-scoped: it is
// matched to the container-level key, never to a pod-level one, even when both
// share the trailing segments.
func TestCorrelateFixPathsWithValues_ContainerListsAvoidPodLevelKeys(t *testing.T) {
	candidates := []string{"pod.securityContext.runAsNonRoot", "securityContext.runAsNonRoot"}
	for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
		t.Run(list, func(t *testing.T) {
			fixPaths := []armotypes.FixPath{{
				Path:  "spec.template.spec." + list + "[0].securityContext.runAsNonRoot",
				Value: "true",
			}}
			correlated := CorrelateFixPathsWithValues(fixPaths, candidates)
			require.Len(t, correlated, 1)
			assert.Equal(t, "securityContext.runAsNonRoot", correlated[0].ValuesPath)
		})
	}
}

func TestWriteHelmValuesFile_WritesCorrelatedOnly(t *testing.T) {
	chartDir, resource := writeHelmValuesTestChart(t)
	path := filepath.Join(t.TempDir(), "proposed-values.yaml")

	suggestions := []HelmFixSuggestion{{
		ChartName:    "mychart",
		ChartPath:    chartDir,
		Resource:     resource,
		TemplateFile: "templates/deployment.yaml",
		ValuesPaths:  []string{"securityContext.readOnlyRootFilesystem", "replicaCount"},
		FixPaths: []armotypes.FixPath{
			{Path: "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", Value: "true"},
			{Path: "spec.replicas", Value: "3"},
		},
	}}

	require.NoError(t, WriteHelmValuesFile(suggestions, path, false))

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "readOnlyRootFilesystem: true")
	assert.NotContains(t, string(raw), "replicas")
	assert.NotContains(t, string(raw), "replicaCount")
}

func TestWriteHelmValuesFile_NoCorrelatedWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proposed-values.yaml")

	suggestions := []HelmFixSuggestion{{
		ChartName:   "mychart",
		ValuesPaths: []string{"replicaCount"},
		FixPaths:    []armotypes.FixPath{{Path: "spec.replicas", Value: "3"}},
	}}

	err := WriteHelmValuesFile(suggestions, path, false)
	require.ErrorContains(t, err, "no correlated Helm values")
	_, statErr := os.Stat(path)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestWriteHelmValuesFile_ConflictingValuesRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proposed-values.yaml")

	suggestions := []HelmFixSuggestion{
		{
			ValuesPaths: []string{"securityContext.privileged"},
			FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
		},
		{
			ValuesPaths: []string{"securityContext.privileged"},
			FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[1].securityContext.privileged", Value: "true"}},
		},
	}

	err := WriteHelmValuesFile(suggestions, path, false)
	require.ErrorContains(t, err, "conflicting correlated values")
	_, statErr := os.Stat(path)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestWriteHelmValuesFile_RefusesMixedChartScopes(t *testing.T) {
	dir := t.TempDir()
	helmChart := "testchart"
	root := HelmFixSuggestion{
		ChartName:   helmChart,
		ValuesScope: "",
		FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
		ValuesPaths: []string{".Values.securityContext.runAsNonRoot"},
	}
	dep := HelmFixSuggestion{
		ChartName:   helmChart,
		ValuesScope: "charts/worker",
		FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
		ValuesPaths: []string{".Values.securityContext.runAsNonRoot"},
	}
	out := filepath.Join(dir, "values.yaml")
	err := WriteHelmValuesFile([]HelmFixSuggestion{root, dep}, out, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "more than one chart scope")
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatalf("mixed-scope export must not write a file, stat err = %v", statErr)
	}
}

func TestWriteHelmValuesFile_SameScopeDeduplicates(t *testing.T) {
	chartDir, resource := writeHelmValuesTestChart(t)
	s := HelmFixSuggestion{
		ChartName:   "testchart",
		ChartPath:   chartDir,
		Resource:    resource,
		FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
		ValuesPaths: []string{".Values.securityContext.runAsNonRoot"},
	}
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{s, s}, out, false))
	content, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Contains(t, string(content), "runAsNonRoot: true")
}

func TestHelmValuesScope(t *testing.T) {
	tests := []struct {
		name     string
		chart    string
		template string
		want     string
	}{
		{"chart root template", "/src/mychart", "/src/mychart/templates/deployment.yaml", ""},
		{"dependency template", "/src/mychart", "/src/mychart/charts/worker/templates/pod.yaml", "charts/worker"},
		{"nested dependency", "/src/mychart", "/src/mychart/charts/a/charts/b/templates/pod.yaml", "charts/a/charts/b"},
		{"repo-relative template path", "charts/mychart", "charts/mychart/charts/worker/templates/pod.yaml", "charts/worker"},
		{"repo-relative path against absolute root", "/src/mychart", "charts/mychart/charts/worker/templates/pod.yaml", "charts/worker"},
		{"path without templates segment", "/src/mychart", "/src/mychart/charts/worker/values.yaml", ""},
		{"empty chart path", "", "templates/deployment.yaml", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, helmValuesScope(tc.chart, tc.template))
		})
	}
}

// The write must replace a symlink at the destination instead of following it,
// so a link swapped in after the destination check cannot redirect the values.
func TestWriteHelmValuesFile_ReplacesSymlinkInsteadOfFollowingIt(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yaml")
	require.NoError(t, os.WriteFile(target, []byte("original: true\n"), 0600))
	link := filepath.Join(dir, "values.yaml")
	require.NoError(t, os.Symlink(target, link))
	chartDir, resource := writeHelmValuesTestChart(t)

	s := HelmFixSuggestion{
		ChartName:   "testchart",
		ChartPath:   chartDir,
		Resource:    resource,
		FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
		ValuesPaths: []string{".Values.securityContext.runAsNonRoot"},
	}
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{s}, link, true))

	targetContent, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "original: true\n", string(targetContent), "the link target must be untouched")

	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.Zero(t, info.Mode()&os.ModeSymlink, "the destination must be a regular file after the write")
	content, err := os.ReadFile(link)
	require.NoError(t, err)
	assert.Contains(t, string(content), "runAsNonRoot: true")
}

func TestWriteHelmValuesFile_RefusesMultipleCharts(t *testing.T) {
	dir := t.TempDir()
	fix := func(chart string) HelmFixSuggestion {
		return HelmFixSuggestion{
			ChartPath:   filepath.Join(dir, chart),
			ChartName:   chart,
			FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
			ValuesPaths: []string{".Values.securityContext.runAsNonRoot"},
		}
	}
	out := filepath.Join(dir, "values.yaml")
	err := WriteHelmValuesFile([]HelmFixSuggestion{fix("app"), fix("worker")}, out, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "more than one chart")
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatalf("multi-chart export must not write a file, stat err = %v", statErr)
	}
}

// One fix path matching two keys equally must stay a list of alternatives and
// never be correlated to both values.
func TestCorrelateFixPathsWithValues_TieStaysAlternatives(t *testing.T) {
	correlated := CorrelateFixPathsWithValues(
		[]armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
		[]string{"controller.securityContext.runAsNonRoot", "webhook.securityContext.runAsNonRoot"},
	)
	assert.Empty(t, correlated)
}

// A strictly longer suffix match is chosen over a shorter one.
func TestCorrelateFixPathsWithValues_UniqueBestMatchWins(t *testing.T) {
	correlated := CorrelateFixPathsWithValues(
		[]armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
		[]string{"containers.securityContext.runAsNonRoot", "securityContext.runAsNonRoot"},
	)
	require.Len(t, correlated, 1)
	assert.Equal(t, "containers.securityContext.runAsNonRoot", correlated[0].ValuesPath)
}

// A conflict between two fix paths in one suggestion must refuse the export
// instead of being dropped before the writer sees it.
func TestWriteHelmValuesFile_ConflictingValuesInOneSuggestionRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proposed-values.yaml")
	suggestion := HelmFixSuggestion{
		ValuesPaths: []string{"securityContext.privileged"},
		FixPaths: []armotypes.FixPath{
			{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"},
			{Path: "spec.template.spec.containers[1].securityContext.privileged", Value: "true"},
		},
	}
	err := WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, path, false)
	require.ErrorContains(t, err, "conflicting correlated values")
	_, statErr := os.Stat(path)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestWriteHelmValuesFile_RefusesExistingWithoutConsent(t *testing.T) {
	chartDir, resource := writeHelmValuesTestChart(t)
	path := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, os.WriteFile(path, []byte("original: true\n"), 0600))

	suggestion := HelmFixSuggestion{
		ChartPath:   chartDir,
		Resource:    resource,
		ValuesPaths: []string{"securityContext.runAsNonRoot"},
		FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
	}
	err := WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, path, false)
	require.ErrorContains(t, err, "already exists")
	content, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	assert.Equal(t, "original: true\n", string(content), "the existing file must survive")

	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, path, true))
	content, readErr = os.ReadFile(path)
	require.NoError(t, readErr)
	assert.Contains(t, string(content), "runAsNonRoot: true")
}

// A key that suffix-matches a fix path but does not produce the fix when
// rendered is dropped, not written.
func TestWriteHelmValuesFile_DropsUnverifiedKey(t *testing.T) {
	chartDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "values.yaml"), []byte("securityContext:\n  runAsNonRoot: false\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(chartDir, "templates"), 0755))
	template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  annotations:
    unused: "{{ .Values.securityContext.runAsNonRoot }}"
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            runAsNonRoot: false
`
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", "deployment.yaml"), []byte(template), 0600))
	resource := &reporthandling.Resource{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "web"},
	}}
	path := filepath.Join(t.TempDir(), "values.yaml")
	suggestion := HelmFixSuggestion{
		ChartPath:   chartDir,
		Resource:    resource,
		ValuesPaths: []string{"securityContext.runAsNonRoot"},
		FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
	}
	err := WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, path, false)
	require.ErrorContains(t, err, "no correlated Helm values")
	_, statErr := os.Stat(path)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestWriteHelmValuesFile_NestsDependencyScopeUnderDependencyKey(t *testing.T) {
	parent := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(parent, "Chart.yaml"), []byte("apiVersion: v2\nname: parent\nversion: 0.1.0\ndependencies:\n  - name: worker\n    version: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "values.yaml"), []byte("worker:\n  securityContext:\n    runAsNonRoot: false\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(parent, "charts", "worker", "templates"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "charts", "worker", "Chart.yaml"), []byte("apiVersion: v2\nname: worker\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "charts", "worker", "values.yaml"), []byte("securityContext:\n  runAsNonRoot: false\n"), 0600))
	template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            runAsNonRoot: {{ .Values.securityContext.runAsNonRoot }}
`
	require.NoError(t, os.WriteFile(filepath.Join(parent, "charts", "worker", "templates", "worker.yaml"), []byte(template), 0600))
	resource := &reporthandling.Resource{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "worker"},
	}}
	suggestion := HelmFixSuggestion{
		ChartPath:   parent,
		Resource:    resource,
		ValuesScope: "charts/worker",
		ValuesPaths: []string{"securityContext.runAsNonRoot"},
		FixPaths:    []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"}},
	}
	path := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, path, false))
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, yaml.Unmarshal(content, &parsed))
	worker, ok := parsed["worker"].(map[string]interface{})
	require.True(t, ok, "dependency values must be nested under the dependency key:\n%s", content)
	securityContext, ok := worker["securityContext"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, true, securityContext["runAsNonRoot"])
}

// Two keys can pass alone and still undo each other when combined: the
// template derives runAsNonRoot from readOnlyRootFilesystem, so setting both
// makes runAsNonRoot false again. Only the key that verifies in the combined
// render may be published.
func TestWriteHelmValuesFile_RejectsKeyThatFailsWhenCombined(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("securityContext:\n  readOnlyRootFilesystem: false\n  runAsNonRoot: false\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
	template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            readOnlyRootFilesystem: {{ .Values.securityContext.readOnlyRootFilesystem }}
            runAsNonRoot: {{ and .Values.securityContext.runAsNonRoot (not .Values.securityContext.readOnlyRootFilesystem) }}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(template), 0600))
	resource := &reporthandling.Resource{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "web"},
	}}
	suggestion := HelmFixSuggestion{
		ChartPath:   dir,
		Resource:    resource,
		ValuesPaths: []string{"securityContext.readOnlyRootFilesystem", "securityContext.runAsNonRoot"},
		FixPaths: []armotypes.FixPath{
			{Path: "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", Value: "true"},
			{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"},
		},
	}
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, out, false))
	content, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Contains(t, string(content), "readOnlyRootFilesystem: true")
	assert.NotContains(t, string(content), "runAsNonRoot: true", "a key that breaks another key in the combined render must not be published")
}

// Two containers can correlate to the same values key. Verification must check
// every fix path, not only the first: a template that keeps the second
// container false must not publish the key.
func TestWriteHelmValuesFile_VerifiesEveryFixPathForDeduplicatedKey(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("otherEnabled: false\nsecurityContext:\n  runAsNonRoot: false\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
	template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            runAsNonRoot: {{ .Values.securityContext.runAsNonRoot }}
        - name: sidecar
          image: nginx
          securityContext:
            runAsNonRoot: {{ and .Values.securityContext.runAsNonRoot .Values.otherEnabled }}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(template), 0600))
	resource := &reporthandling.Resource{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "web"},
	}}
	suggestion := HelmFixSuggestion{
		ChartPath:        dir,
		TemplateFile:     "templates/deployment.yaml",
		Resource:         resource,
		ValuesPaths:      []string{"securityContext.runAsNonRoot"},
		HelmValueOptions: cautils.HelmValueOptions{Values: []string{"otherEnabled=false"}},
		FixPaths: []armotypes.FixPath{
			{Path: "spec.template.spec.containers[0].securityContext.runAsNonRoot", Value: "true"},
			{Path: "spec.template.spec.containers[1].securityContext.runAsNonRoot", Value: "true"},
		},
	}
	out := filepath.Join(t.TempDir(), "values.yaml")
	err := WriteHelmValuesFile([]HelmFixSuggestion{suggestion}, out, false)
	require.ErrorContains(t, err, "no correlated Helm values")
	_, statErr := os.Stat(out)
	require.ErrorIs(t, statErr, os.ErrNotExist, "a key whose second fix path stays false must not be published")
}

// Even when both branches render identically before the override, the fix
// options cannot prove which branch the scan used. Without the scan's --set,
// the export must refuse instead of verifying against the wrong branch.
func TestWriteHelmValuesFile_RefusesAmbiguousBaselineWithDivergentOverride(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("mode: development\nsecurityContext:\n  privileged: true\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
	template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            privileged: {{ if eq .Values.mode "production" }}true{{ else }}{{ .Values.securityContext.privileged }}{{ end }}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(template), 0600))
	resource := &reporthandling.Resource{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "web"},
		"spec": map[string]interface{}{
			"template": map[string]interface{}{
				"spec": map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{
							"name":            "app",
							"image":           "nginx",
							"securityContext": map[string]interface{}{"privileged": true},
						},
					},
				},
			},
		},
	}}
	makeSuggestion := func(options cautils.HelmValueOptions) HelmFixSuggestion {
		return HelmFixSuggestion{
			ChartPath:        dir,
			TemplateFile:     "templates/deployment.yaml",
			Resource:         resource,
			ValuesPaths:      []string{"securityContext.privileged"},
			HelmValueOptions: options,
			FixPaths:         []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
		}
	}
	out := filepath.Join(t.TempDir(), "values.yaml")
	err := WriteHelmValuesFile([]HelmFixSuggestion{makeSuggestion(cautils.HelmValueOptions{})}, out, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "scan-time value cannot be established")
	_, statErr := os.Stat(out)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// With the scan's --set the input is known, but the production branch still
	// renders privileged true, so the override does not verify and is dropped.
	err = WriteHelmValuesFile([]HelmFixSuggestion{makeSuggestion(cautils.HelmValueOptions{Values: []string{"mode=production"}})}, out, false)
	require.ErrorContains(t, err, "no correlated Helm values")
}

// The scan rendered the chart with --set mode=production. Without the same
// option, the baseline render does not reproduce the report resource, so the
// export refuses before verifying overrides against a different chart branch.
func TestWriteHelmValuesFile_RequiresMatchingScanRenderOptions(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("mode: development\nsecurityContext:\n  privileged: true\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
	template := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: {{ if eq .Values.mode "production" }}3{{ else }}1{{ end }}
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            privileged: {{ .Values.securityContext.privileged }}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(template), 0600))
	// The report was produced by the production render (replicas 3, privileged true).
	resource := &reporthandling.Resource{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "web"},
		"spec": map[string]interface{}{
			"replicas": float64(3),
			"template": map[string]interface{}{
				"spec": map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{
							"name":            "app",
							"image":           "nginx",
							"securityContext": map[string]interface{}{"privileged": true},
						},
					},
				},
			},
		},
	}}
	makeSuggestion := func(options cautils.HelmValueOptions) HelmFixSuggestion {
		return HelmFixSuggestion{
			ChartPath:        dir,
			Resource:         resource,
			ValuesPaths:      []string{"securityContext.privileged"},
			HelmValueOptions: options,
			FixPaths:         []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
		}
	}
	out := filepath.Join(t.TempDir(), "values.yaml")
	err := WriteHelmValuesFile([]HelmFixSuggestion{makeSuggestion(cautils.HelmValueOptions{})}, out, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match the scan report")
	_, statErr := os.Stat(out)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	// Supplying the scan's --set makes the baseline match and the override verify.
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{makeSuggestion(cautils.HelmValueOptions{Values: []string{"mode=production"}})}, out, false))
	content, readErr := os.ReadFile(out)
	require.NoError(t, readErr)
	assert.Contains(t, string(content), "privileged: false")
}

// A conditional that reads a value through index or through a chart helper
// cannot be mapped to a concrete .Values path, so scan-time inputs cannot be
// established from the fix options. The export must fail closed instead of
// verifying an override against a different branch that renders the same
// baseline resource.
func TestWriteHelmValuesFile_RefusesIndirectAndHelperValuesAccess(t *testing.T) {
	makeResource := func() *reporthandling.Resource {
		return &reporthandling.Resource{Object: map[string]interface{}{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]interface{}{"name": "web"},
			"spec": map[string]interface{}{
				"template": map[string]interface{}{
					"spec": map[string]interface{}{
						"containers": []interface{}{
							map[string]interface{}{
								"name":            "app",
								"image":           "nginx",
								"securityContext": map[string]interface{}{"privileged": true},
							},
						},
					},
				},
			},
		}}
	}
	cases := []struct {
		name     string
		helpers  string
		template string
	}{
		{
			name:     "index lookup",
			template: "privileged: {{ if eq (index .Values \"mode\") \"production\" }}true{{ else }}{{ .Values.securityContext.privileged }}{{ end }}",
		},
		{
			name:     "helper include",
			template: "privileged: {{ include \"mychart.privileged\" . }}",
			helpers:  "{{- define \"mychart.privileged\" -}}{{- if eq (index .Values \"mode\") \"production\" -}}true{{- else -}}{{ .Values.securityContext.privileged }}{{- end -}}{{- end -}}",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("mode: development\nsecurityContext:\n  privileged: true\n"), 0600))
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
			if tc.helpers != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "_helpers.tpl"), []byte(tc.helpers), 0600))
			}
			template := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx\n          securityContext:\n            " + tc.template + "\n"
			require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(template), 0600))
			makeSuggestion := func(options cautils.HelmValueOptions) HelmFixSuggestion {
				return HelmFixSuggestion{
					ChartPath:        dir,
					TemplateFile:     "templates/deployment.yaml",
					Resource:         makeResource(),
					ValuesPaths:      []string{"securityContext.privileged"},
					HelmValueOptions: options,
					FixPaths:         []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
				}
			}
			out := filepath.Join(t.TempDir(), "values.yaml")
			err := WriteHelmValuesFile([]HelmFixSuggestion{makeSuggestion(cautils.HelmValueOptions{})}, out, false)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "scan-time value cannot be established")
			_, statErr := os.Stat(out)
			require.ErrorIs(t, statErr, os.ErrNotExist)

			// With the scan's --set the input is established, but the
			// production branch still renders privileged true, so the
			// override does not verify and is dropped.
			err = WriteHelmValuesFile([]HelmFixSuggestion{makeSuggestion(cautils.HelmValueOptions{Values: []string{"mode=production"}})}, out, false)
			require.ErrorContains(t, err, "no correlated Helm values")
			_, statErr = os.Stat(out)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

// A conditional that branches on a template variable cannot have its
// scan-time value established from the Helm options supplied to fix, even
// when an assignment appears to bind it to a .Values read, because the
// assignment is not itself a conditional and is not validated.
func TestWriteHelmValuesFile_RefusesVariableBasedConditions(t *testing.T) {
	makeResource := func() *reporthandling.Resource {
		return &reporthandling.Resource{Object: map[string]interface{}{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]interface{}{"name": "web"},
			"spec": map[string]interface{}{
				"template": map[string]interface{}{
					"spec": map[string]interface{}{
						"containers": []interface{}{
							map[string]interface{}{
								"name":            "app",
								"image":           "nginx",
								"securityContext": map[string]interface{}{"privileged": true},
							},
						},
					},
				},
			},
		}}
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("mode: development\nsecurityContext:\n  privileged: true\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
	template := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx\n          securityContext:\n            privileged: {{ $mode := .Values.mode }}{{ if eq $mode \"production\" }}true{{ else }}{{ .Values.securityContext.privileged }}{{ end }}\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(template), 0600))

	makeSuggestion := func(options cautils.HelmValueOptions) HelmFixSuggestion {
		return HelmFixSuggestion{
			ChartPath:        dir,
			TemplateFile:     "templates/deployment.yaml",
			Resource:         makeResource(),
			ValuesPaths:      []string{"securityContext.privileged"},
			HelmValueOptions: options,
			FixPaths:         []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
		}
	}

	for _, opts := range []cautils.HelmValueOptions{{}, {Values: []string{"mode=production"}}} {
		out := filepath.Join(t.TempDir(), "values.yaml")
		err := WriteHelmValuesFile([]HelmFixSuggestion{makeSuggestion(opts)}, out, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "scan-time value cannot be established")
		_, statErr := os.Stat(out)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	}
}

// A conditional that branches on .Capabilities depends on the scan's
// --kube-version/--api-versions, which fix cannot set and the report does not
// record. With identical baselines the capability branch can diverge after an
// override, so the export must fail closed.
func TestWriteHelmValuesFile_RefusesCapabilityBasedConditions(t *testing.T) {
	makeResource := func() *reporthandling.Resource {
		return &reporthandling.Resource{Object: map[string]interface{}{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]interface{}{"name": "web"},
			"spec": map[string]interface{}{
				"template": map[string]interface{}{
					"spec": map[string]interface{}{
						"containers": []interface{}{
							map[string]interface{}{
								"name":            "app",
								"image":           "nginx",
								"securityContext": map[string]interface{}{"privileged": true},
							},
						},
					},
				},
			},
		}}
	}
	cases := []struct {
		name       string
		helpers    string
		template   string
		scanOption cautils.HelmValueOptions
	}{
		{
			name:       "kube version conditional",
			template:   "privileged: {{ if semverCompare \">=1.26-0\" .Capabilities.KubeVersion.Version }}true{{ else }}{{ .Values.securityContext.privileged }}{{ end }}",
			scanOption: cautils.HelmValueOptions{KubeVersion: "1.29"},
		},
		{
			name:       "api versions conditional",
			template:   "privileged: {{ if .Capabilities.APIVersions.Has \"gateway.networking.k8s.io/v1\" }}true{{ else }}{{ .Values.securityContext.privileged }}{{ end }}",
			scanOption: cautils.HelmValueOptions{APIVersions: []string{"gateway.networking.k8s.io/v1"}},
		},
		{
			name:       "helper capability conditional",
			helpers:    "{{- define \"mychart.privileged\" -}}{{- if semverCompare \">=1.26-0\" .Capabilities.KubeVersion.Version -}}true{{- else -}}{{ .Values.securityContext.privileged }}{{- end -}}{{- end -}}",
			template:   "privileged: {{ include \"mychart.privileged\" . }}",
			scanOption: cautils.HelmValueOptions{KubeVersion: "1.29"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: mychart\nversion: 0.1.0\n"), 0600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("securityContext:\n  privileged: true\n"), 0600))
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0755))
			if tc.helpers != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "_helpers.tpl"), []byte(tc.helpers), 0600))
			}
			template := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx\n          securityContext:\n            " + tc.template + "\n"
			require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(template), 0600))
			makeSuggestion := func(options cautils.HelmValueOptions) HelmFixSuggestion {
				return HelmFixSuggestion{
					ChartPath:        dir,
					TemplateFile:     "templates/deployment.yaml",
					Resource:         makeResource(),
					ValuesPaths:      []string{"securityContext.privileged"},
					HelmValueOptions: options,
					FixPaths:         []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
				}
			}

			// Both the scan render and the default fix render start at
			// privileged true, but the override only changes the default
			// branch and leaves the scan's 1.29 render true.
			scanSuggestion := makeSuggestion(tc.scanOption)
			baseline, err := renderChartWithOverrides(scanSuggestion, nil)
			require.NoError(t, err)
			require.NoError(t, checkFixPathOnRendered(scanSuggestion, baseline, CorrelatedValueFix{ValuesPath: "securityContext.privileged", Value: "true", FixPath: scanSuggestion.FixPaths[0].Path}))
			diverged, err := renderChartWithOverrides(scanSuggestion, map[string]string{"securityContext.privileged": "false"})
			require.NoError(t, err)
			require.Error(t, checkFixPathOnRendered(scanSuggestion, diverged, CorrelatedValueFix{ValuesPath: "securityContext.privileged", Value: "false", FixPath: scanSuggestion.FixPaths[0].Path}))

			for _, opts := range []cautils.HelmValueOptions{{}, tc.scanOption} {
				out := filepath.Join(t.TempDir(), "values.yaml")
				err := WriteHelmValuesFile([]HelmFixSuggestion{makeSuggestion(opts)}, out, false)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "branches on Kubernetes capabilities")
				_, statErr := os.Stat(out)
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}
		})
	}
}

func TestVerifyTemplateInputsEstablished_RejectsTraversalAndSymlink(t *testing.T) {
	base := t.TempDir()
	chartDir := filepath.Join(base, "chart")
	templatesDir := filepath.Join(chartDir, "templates")
	require.NoError(t, os.MkdirAll(templatesDir, 0o755))

	outsideFile := filepath.Join(base, "outside.yaml")
	require.NoError(t, os.WriteFile(outsideFile, []byte("{{- if .Values.secretFlag }}\nkind: ConfigMap\n{{- end }}\n"), 0o600))

	symlinkTemplate := filepath.Join(templatesDir, "escape.yaml")
	require.NoError(t, os.Symlink(outsideFile, symlinkTemplate))

	t.Run("relative path traversal outside chart", func(t *testing.T) {
		err := verifyTemplateInputsEstablished(HelmFixSuggestion{
			ChartPath:    chartDir,
			TemplateFile: "../outside.yaml",
		}, map[string]bool{})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "secretFlag")
	})

	t.Run("symlink escaping chart", func(t *testing.T) {
		err := verifyTemplateInputsEstablished(HelmFixSuggestion{
			ChartPath:    chartDir,
			TemplateFile: "templates/escape.yaml",
		}, map[string]bool{})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "secretFlag")
	})
}

func TestWriteHelmValuesFile_IgnoresManualOnlySuggestions(t *testing.T) {
	chartDir, resource := writeHelmValuesTestChart(t)
	path := filepath.Join(t.TempDir(), "proposed-values.yaml")

	suggestions := []HelmFixSuggestion{
		{
			ChartName:      "other",
			ChartPath:      filepath.Join(chartDir, "other"),
			ManualFixPaths: []armotypes.FixPath{{Path: "spec.externalName", Value: "<your-name>"}},
		},
		{
			ChartName:    "mychart",
			ChartPath:    chartDir,
			Resource:     resource,
			TemplateFile: "templates/deployment.yaml",
			ValuesPaths:  []string{"securityContext.readOnlyRootFilesystem"},
			FixPaths:     []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", Value: "true"}},
		},
	}

	require.NoError(t, WriteHelmValuesFile(suggestions, path, false))

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "readOnlyRootFilesystem: true")
	assert.NotContains(t, string(raw), "externalName")
}

package fixhandler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// An umbrella chart renders its own templates and its dependencies'
// templates in one release. Helm provenance records each template relative to
// the chart that owns it, and the values for a dependency are read from the
// parent's values under the dependency's key. These tests cover exporting
// --output-helm-values for such a chart.

// privilegedDeployment is a template whose container's privileged flag comes
// from .Values.securityContext.privileged. extra is inserted before the
// container list, for conditionals and helper calls.
func privilegedDeployment(name, extra string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ` + name + `
spec:
  template:
    spec:
` + extra + `      containers:
        - name: app
          image: nginx
          securityContext:
            privileged: {{ .Values.securityContext.privileged }}
`
}

// writeChartFiles writes files (slash-separated paths relative to dir).
func writeChartFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
	}
}

const (
	parentChartYAML = "apiVersion: v2\nname: shop\nversion: 0.1.0\ndependencies:\n  - name: worker\n    version: 0.1.0\n"
	workerChartYAML = "apiVersion: v2\nname: worker\nversion: 0.1.0\n"
)

func deploymentResource(name string) *reporthandling.Resource {
	return &reporthandling.Resource{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": name},
	}}
}

// privilegedSuggestion is the suggestion fix builds for a privileged
// container in the Deployment name, rendered from templateFile in scope.
func privilegedSuggestion(chart, scope, templateFile, name string) HelmFixSuggestion {
	return HelmFixSuggestion{
		ChartPath:    chart,
		ChartName:    "shop",
		Resource:     deploymentResource(name),
		TemplateFile: templateFile,
		ValuesScope:  scope,
		ValuesPaths:  []string{"securityContext.privileged"},
		FixPaths:     []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
	}
}

func readValuesFile(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, yaml.Unmarshal(content, &parsed), "%s", content)
	return parsed
}

// umbrellaChart has a privileged Deployment in the parent chart and one in
// its worker dependency, each reading .Values.securityContext.privileged in
// its own chart.
func umbrellaChart(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeChartFiles(t, dir, map[string]string{
		"Chart.yaml":                           parentChartYAML,
		"values.yaml":                          "securityContext:\n  privileged: true\nworker:\n  securityContext:\n    privileged: true\n",
		"templates/web.yaml":                   privilegedDeployment("web", ""),
		"charts/worker/Chart.yaml":             workerChartYAML,
		"charts/worker/values.yaml":            "securityContext:\n  privileged: false\n",
		"charts/worker/templates/worker.yaml":  privilegedDeployment(`{{ include "worker.fullname" . }}`, ""),
		"charts/worker/templates/_helpers.tpl": "{{- define \"worker.fullname\" -}}\nworker\n{{- end -}}\n",
	})
	return dir
}

func TestWriteHelmValuesFile_ParentAndDependencyShareOneFile(t *testing.T) {
	chart := umbrellaChart(t)
	web := privilegedSuggestion(chart, "", "templates/web.yaml", "web")
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")

	// Both orders: the combined render must not depend on which suggestion
	// comes first.
	for name, suggestions := range map[string][]HelmFixSuggestion{
		"parent first":     {web, worker},
		"dependency first": {worker, web},
	} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, WriteHelmValuesFile(suggestions, out, false))
			assert.Equal(t, map[string]interface{}{
				"securityContext": map[string]interface{}{"privileged": false},
				"worker": map[string]interface{}{
					"securityContext": map[string]interface{}{"privileged": false},
				},
			}, readValuesFile(t, out))
		})
	}
}

// The written file must actually fix both workloads when the parent release
// is rendered with it, which is how the user applies it (helm ... -f file).
func TestWriteHelmValuesFile_ParentAndDependencyFileFixesTheRelease(t *testing.T) {
	chart := umbrellaChart(t)
	web := privilegedSuggestion(chart, "", "templates/web.yaml", "web")
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{web, worker}, out, false))

	root := web
	root.HelmValueOptions.ValueFiles = []string{out}
	rendered, err := renderChartWithOverrides(root, nil)
	require.NoError(t, err)
	for _, s := range []HelmFixSuggestion{web, worker} {
		obj, err := findRenderedResource(rendered, s)
		require.NoError(t, err)
		got, ok := lookupYAMLPath(obj, "spec.template.spec.containers[0].securityContext.privileged")
		require.True(t, ok)
		assert.Equal(t, false, got, "%s must render unprivileged with the written file", s.Resource.GetName())
	}
}

// A root key and a dependency key with the same local name are different
// values: one may verify while the other does not, and only the one that
// verifies is written.
func TestWriteHelmValuesFile_ParentAndDependencyKeysWithTheSameLocalNameStayApart(t *testing.T) {
	chart := umbrellaChart(t)
	// The worker template no longer reads the key, so setting it cannot fix
	// the worker; the parent key still fixes web.
	writeChartFiles(t, chart, map[string]string{
		"charts/worker/templates/worker.yaml": `apiVersion: apps/v1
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
            privileged: true
`,
	})
	web := privilegedSuggestion(chart, "", "templates/web.yaml", "web")
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{worker, web}, out, false))
	assert.Equal(t, map[string]interface{}{
		"securityContext": map[string]interface{}{"privileged": false},
	}, readValuesFile(t, out))
}

// A chart with no templates of its own, only dependencies, is the common
// umbrella layout. Provenance names the dependency's template relative to
// the dependency ("templates/worker.yaml"), so it must be read there.
func TestWriteHelmValuesFile_ReadsTheDependencyTemplateInItsOwnChart(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                          parentChartYAML,
		"values.yaml":                         "worker:\n  securityContext:\n    privileged: true\n",
		"charts/worker/Chart.yaml":            workerChartYAML,
		"charts/worker/values.yaml":           "securityContext:\n  privileged: false\n",
		"charts/worker/templates/worker.yaml": privilegedDeployment("worker", ""),
	})
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{worker}, out, false))
	assert.Equal(t, map[string]interface{}{
		"worker": map[string]interface{}{
			"securityContext": map[string]interface{}{"privileged": false},
		},
	}, readValuesFile(t, out))
}

// When the parent has a template with the same file name as the dependency's
// (templates/deployment.yaml in both is typical), the dependency's template
// must be inspected, not the parent's.
func TestWriteHelmValuesFile_InspectsTheDependencyTemplateNotTheParents(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":  parentChartYAML,
		"values.yaml": "securityContext:\n  privileged: false\nworker:\n  securityContext:\n    privileged: true\n",
		// The parent's own template branches on a value nobody set; it has
		// nothing to do with the worker.
		"templates/deployment.yaml":               privilegedDeployment("web", "{{- if .Values.debug }}\n      hostPID: true\n{{- end }}\n"),
		"charts/worker/Chart.yaml":                workerChartYAML,
		"charts/worker/values.yaml":               "securityContext:\n  privileged: false\n",
		"charts/worker/templates/deployment.yaml": privilegedDeployment("worker", ""),
	})
	worker := privilegedSuggestion(chart, "charts/worker", "templates/deployment.yaml", "worker")
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{worker}, out, false))
	assert.Equal(t, map[string]interface{}{
		"worker": map[string]interface{}{
			"securityContext": map[string]interface{}{"privileged": false},
		},
	}, readValuesFile(t, out))
}

// The other direction: a conditional in the dependency's own template must
// still be found and refused, even when the parent's same-named template has
// none.
func TestWriteHelmValuesFile_StillRefusesAnUnestablishedBranchInTheDependencyTemplate(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                              parentChartYAML,
		"values.yaml":                             "securityContext:\n  privileged: false\nworker:\n  securityContext:\n    privileged: true\n",
		"templates/deployment.yaml":               privilegedDeployment("web", ""),
		"charts/worker/Chart.yaml":                workerChartYAML,
		"charts/worker/values.yaml":               "securityContext:\n  privileged: false\n",
		"charts/worker/templates/deployment.yaml": privilegedDeployment("worker", "{{- if .Values.debug }}\n      hostPID: true\n{{- end }}\n"),
	})
	worker := privilegedSuggestion(chart, "charts/worker", "templates/deployment.yaml", "worker")
	out := filepath.Join(t.TempDir(), "values.yaml")
	err := WriteHelmValuesFile([]HelmFixSuggestion{worker}, out, false)
	require.ErrorContains(t, err, ".Values.worker.debug")
	require.ErrorContains(t, err, `"charts/worker/templates/deployment.yaml"`)
	_, statErr := os.Stat(out)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

// A dependency template that includes its own named template (the
// "<chart>.fullname" helper every generated chart has) must be inspectable:
// Helm shares named templates across the parent and its dependencies.
func TestWriteHelmValuesFile_DependencyTemplateMayIncludeItsOwnHelper(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                           parentChartYAML,
		"values.yaml":                          "worker:\n  securityContext:\n    privileged: true\n",
		"charts/worker/Chart.yaml":             workerChartYAML,
		"charts/worker/values.yaml":            "securityContext:\n  privileged: false\n",
		"charts/worker/templates/worker.yaml":  privilegedDeployment(`{{ include "worker.fullname" . }}`, ""),
		"charts/worker/templates/_helpers.tpl": "{{- define \"worker.fullname\" -}}\nworker\n{{- end -}}\n",
	})
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{worker}, out, false))
	assert.Equal(t, map[string]interface{}{
		"worker": map[string]interface{}{
			"securityContext": map[string]interface{}{"privileged": false},
		},
	}, readValuesFile(t, out))
}

// A helper whose condition reads a value nobody set is still refused when it
// is defined in a dependency.
func TestWriteHelmValuesFile_StillRefusesADependencyHelperOnAnUnestablishedValue(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                           parentChartYAML,
		"values.yaml":                          "worker:\n  securityContext:\n    privileged: true\n",
		"charts/worker/Chart.yaml":             workerChartYAML,
		"charts/worker/values.yaml":            "securityContext:\n  privileged: false\n",
		"charts/worker/templates/worker.yaml":  privilegedDeployment("worker", "{{- if include \"worker.hostPID\" . }}\n      hostPID: true\n{{- end }}\n"),
		"charts/worker/templates/_helpers.tpl": "{{- define \"worker.hostPID\" -}}\n{{ .Values.debug }}\n{{- end -}}\n",
	})
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	out := filepath.Join(t.TempDir(), "values.yaml")
	err := WriteHelmValuesFile([]HelmFixSuggestion{worker}, out, false)
	require.ErrorContains(t, err, "indirect lookup or helper call")
	_, statErr := os.Stat(out)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestWriteHelmValuesFile_StillRefusesTwoChartRoots(t *testing.T) {
	first := umbrellaChart(t)
	second := umbrellaChart(t)
	out := filepath.Join(t.TempDir(), "values.yaml")
	err := WriteHelmValuesFile([]HelmFixSuggestion{
		privilegedSuggestion(first, "", "templates/web.yaml", "web"),
		privilegedSuggestion(second, "charts/worker", "templates/worker.yaml", "worker"),
	}, out, false)
	require.ErrorContains(t, err, "more than one chart")
	_, statErr := os.Stat(out)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestWriteHelmValuesFile_RefusesAScopeOutsideTheChartsTree(t *testing.T) {
	chart := umbrellaChart(t)
	for _, scope := range []string{"charts/../..", "charts/worker/..", "../worker", "charts", "charts/worker/templates", `charts/..\..`} {
		t.Run(scope, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "values.yaml")
			err := WriteHelmValuesFile([]HelmFixSuggestion{privilegedSuggestion(chart, scope, "templates/worker.yaml", "worker")}, out, false)
			require.ErrorContains(t, err, "not a charts/<name> path")
			_, statErr := os.Stat(out)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

// workerWithHelperBranch is a chart whose worker template branches on the
// helper called name, which files must define.
func workerWithHelperBranch(t *testing.T, name string, files map[string]string) HelmFixSuggestion {
	t.Helper()
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                          parentChartYAML,
		"values.yaml":                         "worker:\n  securityContext:\n    privileged: true\n",
		"charts/worker/Chart.yaml":            workerChartYAML,
		"charts/worker/values.yaml":           "securityContext:\n  privileged: false\n",
		"charts/worker/templates/worker.yaml": privilegedDeployment("worker", "{{- if include \""+name+"\" . }}\n      hostPID: true\n{{- end }}\n"),
	})
	writeChartFiles(t, chart, files)
	return privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
}

func requireHelmFixRefused(t *testing.T, suggestions []HelmFixSuggestion, want string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.ErrorContains(t, WriteHelmValuesFile(suggestions, out, false), want)
	_, statErr := os.Stat(out)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

// Helm removes a disabled dependency before it renders, so the helper the
// worker runs is its own, whatever the disabled api chart defines.
func TestWriteHelmValuesFile_IgnoresHelpersOfADisabledDependency(t *testing.T) {
	const (
		chartYAML = "apiVersion: v2\nname: shop\nversion: 0.1.0\ndependencies:\n  - name: api\n    version: 0.1.0\n    condition: api.enabled\n  - name: worker\n    version: 0.1.0\n"
		constant  = `{{- define "shared.flag" -}}{{- end -}}`
		branching = `{{- define "shared.flag" -}}{{- if .Values.debug -}}true{{- end -}}{{- end -}}`
	)
	files := func(api, worker string) map[string]string {
		return map[string]string{
			"Chart.yaml":                          chartYAML,
			"values.yaml":                         "api:\n  enabled: false\nworker:\n  securityContext:\n    privileged: true\n",
			"charts/api/Chart.yaml":               "apiVersion: v2\nname: api\nversion: 0.1.0\n",
			"charts/api/templates/_shared.tpl":    api,
			"charts/worker/templates/_shared.tpl": worker,
		}
	}
	t.Run("the enabled helper branches", func(t *testing.T) {
		requireHelmFixRefused(t, []HelmFixSuggestion{workerWithHelperBranch(t, "shared.flag", files(constant, branching))}, "indirect lookup or helper call")
	})
	t.Run("only the disabled helper branches", func(t *testing.T) {
		worker := workerWithHelperBranch(t, "shared.flag", files(branching, constant))
		// The scan may have enabled api.
		requireHelmFixRefused(t, []HelmFixSuggestion{worker}, ".Values.api.enabled")

		worker.HelmValueOptions.Values = []string{"api.enabled=false"}
		require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{worker}, filepath.Join(t.TempDir(), "values.yaml"), false))
	})
}

// A helper body goes on after an if inside it ends.
func TestWriteHelmValuesFile_InspectsAHelperPastANestedEnd(t *testing.T) {
	worker := workerWithHelperBranch(t, "worker.hostPID", map[string]string{
		"charts/worker/templates/_helpers.tpl": `{{- define "worker.hostPID" -}}{{- if .Values.enabled }}true{{- end }}{{- if .Values.debug }}true{{- end }}{{- end -}}`,
	})
	worker.HelmValueOptions.Values = []string{"worker.enabled=false"}
	requireHelmFixRefused(t, []HelmFixSuggestion{worker}, "indirect lookup or helper call")

	worker.HelmValueOptions.Values = []string{"worker.enabled=false", "worker.debug=false"}
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{worker}, filepath.Join(t.TempDir(), "values.yaml"), false))
}

// A helper may include itself, or another that includes it, under a condition
// that ends the recursion.
func TestWriteHelmValuesFile_RecursiveHelper(t *testing.T) {
	for name, helper := range map[string]string{
		"itself":      `{{- define "worker.h" -}}{{- if .Values.debug }}{{ include "worker.h" . }}{{- end }}{{- end -}}`,
		"another one": `{{- define "worker.h" -}}{{ include "worker.g" . }}{{- end -}}{{- define "worker.g" -}}{{- if .Values.debug }}{{ include "worker.h" . }}{{- end }}{{- end -}}`,
	} {
		t.Run(name, func(t *testing.T) {
			worker := workerWithHelperBranch(t, "worker.h", map[string]string{"charts/worker/templates/_helpers.tpl": helper})
			requireHelmFixRefused(t, []HelmFixSuggestion{worker}, "indirect lookup or helper call")

			worker.HelmValueOptions.Values = []string{"worker.debug=false"}
			require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{worker}, filepath.Join(t.TempDir(), "values.yaml"), false))
		})
	}
}

// The worker's key fixes nothing, so it is dropped, and the file does not set
// the value the parent template branches on.
func TestWriteHelmValuesFile_RefusesABranchOnADroppedKey(t *testing.T) {
	chart := umbrellaChart(t)
	writeChartFiles(t, chart, map[string]string{
		"templates/web.yaml": privilegedDeployment("web", "{{- if .Values.worker.securityContext.privileged }}\n      hostPID: true\n{{- end }}\n"),
		"charts/worker/templates/worker.yaml": `apiVersion: apps/v1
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
            privileged: true
`,
	})
	web := privilegedSuggestion(chart, "", "templates/web.yaml", "web")
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	requireHelmFixRefused(t, []HelmFixSuggestion{web, worker}, ".Values.worker.securityContext.privileged")

	// The option states the scan's value, so the branch is established.
	web.HelmValueOptions.Values = []string{"worker.securityContext.privileged=true"}
	worker.HelmValueOptions = web.HelmValueOptions
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{web, worker}, out, false))
	assert.Equal(t, map[string]interface{}{
		"securityContext": map[string]interface{}{"privileged": false},
	}, readValuesFile(t, out))
}

// Helm copies the parent's globals over the dependency's, so only the parent's
// key says what the worker read during the scan.
func TestWriteHelmValuesFile_DependencyGlobalIsSetByTheParent(t *testing.T) {
	chart := umbrellaChart(t)
	writeChartFiles(t, chart, map[string]string{
		"values.yaml": "global:\n  useA: true\nsecurityContext:\n  privileged: false\nworker:\n  securityContext:\n    privileged: true\n",
		"charts/worker/templates/worker.yaml": strings.Replace(privilegedDeployment("worker", ""), "{{ .Values.securityContext.privileged }}",
			"{{ if or .Values.securityContext.privileged .Values.global.useA }}{{ .Values.securityContext.privileged }}{{ else }}true{{ end }}", 1),
	})
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")

	worker.HelmValueOptions.Values = []string{"worker.global.useA=true"}
	requireHelmFixRefused(t, []HelmFixSuggestion{worker}, ".Values.global.useA")

	worker.HelmValueOptions.Values = []string{"global.useA=true"}
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{worker}, filepath.Join(t.TempDir(), "values.yaml"), false))
}

// The override disables api, whose constant helper wins until then, and the
// worker's helper of the same name takes its place.
func TestWriteHelmValuesFile_InspectsTheHelperTheOverrideSelects(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":  "apiVersion: v2\nname: shop\nversion: 0.1.0\ndependencies:\n  - name: api\n    version: 0.1.0\n    condition: securityContext.privileged\n  - name: worker\n    version: 0.1.0\n",
		"values.yaml": "securityContext:\n  privileged: true\n",
		"templates/web.yaml": strings.Replace(privilegedDeployment("web", ""), "{{ .Values.securityContext.privileged }}",
			`{{ if include "shared.flag" . }}{{ .Values.securityContext.privileged }}{{ else }}true{{ end }}`, 1),
		"charts/api/Chart.yaml":               "apiVersion: v2\nname: api\nversion: 0.1.0\n",
		"charts/api/templates/_shared.tpl":    `{{- define "shared.flag" -}}true{{- end -}}`,
		"charts/worker/Chart.yaml":            workerChartYAML,
		"charts/worker/templates/_shared.tpl": `{{- define "shared.flag" -}}{{- if not .Values.debug -}}true{{- end -}}{{- end -}}`,
	})
	web := privilegedSuggestion(chart, "", "templates/web.yaml", "web")
	requireHelmFixRefused(t, []HelmFixSuggestion{web}, "indirect lookup or helper call")

	web.HelmValueOptions.Values = []string{"debug=false"}
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{web}, filepath.Join(t.TempDir(), "values.yaml"), false))
}

// Passed a dependency's context, a helper reads the dependency's values, so
// the parent's key of the same name establishes nothing.
func TestWriteHelmValuesFile_RefusesABranchOnASubchartContext(t *testing.T) {
	for name, extra := range map[string]string{
		"helper": "{{- if include \"worker.hostPID\" .Subcharts.worker }}\n      hostPID: true\n{{- end }}\n",
		"value":  "{{- if .Subcharts.worker.Values.debug }}\n      hostPID: true\n{{- end }}\n",
		"dict":   "{{- if include \"worker.hostPID\" (dict \"Values\" .Values.worker) }}\n      hostPID: true\n{{- end }}\n",
		"with":   "{{- with .Subcharts.worker }}{{- if include \"worker.hostPID\" . }}\n      hostPID: true\n{{- end }}{{- end }}\n",
	} {
		t.Run(name, func(t *testing.T) {
			chart := umbrellaChart(t)
			writeChartFiles(t, chart, map[string]string{
				"templates/web.yaml":                 privilegedDeployment("web", extra),
				"charts/worker/templates/_debug.tpl": `{{- define "worker.hostPID" -}}{{- if .Values.debug }}true{{- end }}{{- end -}}`,
			})
			web := privilegedSuggestion(chart, "", "templates/web.yaml", "web")
			web.HelmValueOptions.Values = []string{"debug=false", "worker.other=true"}
			requireHelmFixRefused(t, []HelmFixSuggestion{web}, "indirect lookup or helper call")
		})
	}
}

// Helm keeps a dependency's global that is a map when the parent's is not one.
func TestWriteHelmValuesFile_DependencyGlobalOfAnotherType(t *testing.T) {
	chart := umbrellaChart(t)
	writeChartFiles(t, chart, map[string]string{
		"values.yaml": "securityContext:\n  privileged: false\nworker:\n  securityContext:\n    privileged: true\n  global:\n    useA: {}\n",
		"charts/worker/templates/worker.yaml": strings.Replace(privilegedDeployment("worker", ""), "{{ .Values.securityContext.privileged }}",
			"{{ if or .Values.securityContext.privileged (not .Values.global.useA) }}{{ .Values.securityContext.privileged }}{{ else }}true{{ end }}", 1),
	})
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	worker.HelmValueOptions.Values = []string{"global.useA=false"}
	requireHelmFixRefused(t, []HelmFixSuggestion{worker}, ".Values.global.useA")
}

// The override disables the worker, and the parent renders a workload with the
// same name and an unprivileged container in its place.
func TestWriteHelmValuesFile_IgnoresAReplacementFromAnotherTemplate(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                          "apiVersion: v2\nname: shop\nversion: 0.1.0\ndependencies:\n  - name: worker\n    version: 0.1.0\n    condition: worker.securityContext.privileged\n",
		"values.yaml":                         "worker:\n  securityContext:\n    privileged: true\n",
		"templates/fallback.yaml":             "{{- if not .Values.worker.securityContext.privileged }}\n" + strings.Replace(privilegedDeployment("worker", ""), "{{ .Values.securityContext.privileged }}", "false", 1) + "{{- end }}\n",
		"charts/worker/Chart.yaml":            workerChartYAML,
		"charts/worker/templates/worker.yaml": privilegedDeployment("worker", ""),
	})
	requireHelmFixRefused(t, []HelmFixSuggestion{privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")}, "no correlated Helm values to write")
}

// The chart is rendered several times, and stdin can be read only once.
func TestWriteHelmValuesFile_RefusesValuesFromStdin(t *testing.T) {
	web := privilegedSuggestion(umbrellaChart(t), "", "templates/web.yaml", "web")
	web.HelmValueOptions.ValueFiles = []string{"-"}
	requireHelmFixRefused(t, []HelmFixSuggestion{web}, "standard input")
	for _, value := range []string{"a=x.txt,debug=-", "debug={x.txt,-}"} {
		web.HelmValueOptions.ValueFiles, web.HelmValueOptions.FileValues = nil, []string{value}
		requireHelmFixRefused(t, []HelmFixSuggestion{web}, "standard input")
	}
}

// Only the file source counts, not a file name that ends in "=-".
func TestWriteHelmValuesFile_SetFileNameThatEndsLikeStdin(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.WriteFile("values=-", []byte("text"), 0600))
	web := privilegedSuggestion(umbrellaChart(t), "", "templates/web.yaml", "web")
	web.HelmValueOptions.FileValues = []string{"debug=./values=-"}
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{web}, filepath.Join(t.TempDir(), "values.yaml"), false))
}

// Helm merges a global that is a map with the dependency's own, so the parent's
// key does not say what the worker read during the scan.
func TestWriteHelmValuesFile_RefusesABranchOnAGlobalMapInADependency(t *testing.T) {
	chart := umbrellaChart(t)
	writeChartFiles(t, chart, map[string]string{
		"charts/worker/templates/worker.yaml": strings.Replace(privilegedDeployment("worker", ""), "{{ .Values.securityContext.privileged }}",
			"{{ if or .Values.securityContext.privileged (not .Values.global.flags) }}{{ .Values.securityContext.privileged }}{{ else }}true{{ end }}", 1),
	})
	values := filepath.Join(t.TempDir(), "globals.yaml")
	require.NoError(t, os.WriteFile(values, []byte("global:\n  flags: {}\n"), 0600))
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	worker.HelmValueOptions.ValueFiles = []string{values}
	requireHelmFixRefused(t, []HelmFixSuggestion{worker}, ".Values.global.flags")
}

// Which definition of a helper Helm uses depends on the enabled dependencies.
// With the wrong one, the file would be written although the scanned release
// stays privileged.
func TestWriteHelmValuesFile_HelperOfADependencyThatMayBeDisabled(t *testing.T) {
	const (
		flag   = `{{- define "shared.flag" -}}true{{- end -}}`
		noFlag = `{{- define "shared.flag" -}}{{- end -}}`
	)
	chartWith := func(t *testing.T, dependency string, files map[string]string) HelmFixSuggestion {
		chart := t.TempDir()
		writeChartFiles(t, chart, map[string]string{
			"Chart.yaml":  "apiVersion: v2\nname: shop\nversion: 0.1.0\ndependencies:\n  - name: api\n    version: 0.1.0\n" + dependency + "  - name: worker\n    version: 0.1.0\n",
			"values.yaml": "securityContext:\n  privileged: true\n",
			"templates/web.yaml": strings.Replace(privilegedDeployment("web", ""), "{{ .Values.securityContext.privileged }}",
				`{{ if or .Values.securityContext.privileged (include "shared.flag" .) }}{{ .Values.securityContext.privileged }}{{ else }}true{{ end }}`, 1),
			"charts/api/Chart.yaml":               "apiVersion: v2\nname: api\nversion: 0.1.0\n",
			"charts/api/templates/_shared.tpl":    flag,
			"charts/worker/Chart.yaml":            workerChartYAML,
			"charts/worker/templates/_shared.tpl": noFlag,
		})
		writeChartFiles(t, chart, files)
		return privilegedSuggestion(chart, "", "templates/web.yaml", "web")
	}
	written := func(t *testing.T, s HelmFixSuggestion) {
		t.Helper()
		require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{s}, filepath.Join(t.TempDir(), "values.yaml"), false))
	}

	t.Run("condition", func(t *testing.T) {
		web := chartWith(t, "    condition: api.enabled\n", nil)
		requireHelmFixRefused(t, []HelmFixSuggestion{web}, ".Values.api.enabled")
		web.HelmValueOptions.Values = []string{"api.enabled=true"}
		written(t, web)
	})
	t.Run("tag", func(t *testing.T) {
		web := chartWith(t, "    tags: [backend, extra]\n", nil)
		web.HelmValueOptions.Values = []string{"tags.extra=false"}
		requireHelmFixRefused(t, []HelmFixSuggestion{web}, ".Values.tags.backend")
		web.HelmValueOptions.Values = []string{"tags.backend=true"}
		written(t, web)
	})
	t.Run("condition before tag", func(t *testing.T) {
		web := chartWith(t, "    condition: api.enabled\n    tags: [backend]\n", nil)
		web.HelmValueOptions.Values = []string{"tags.backend=true"}
		requireHelmFixRefused(t, []HelmFixSuggestion{web}, ".Values.api.enabled")
	})
	t.Run("alias", func(t *testing.T) {
		web := chartWith(t, "    alias: backend\n    condition: backend.enabled\n", nil)
		requireHelmFixRefused(t, []HelmFixSuggestion{web}, ".Values.backend.enabled")
	})
	t.Run("dependency of a dependency", func(t *testing.T) {
		web := chartWith(t, "", map[string]string{
			"charts/api/Chart.yaml":                         "apiVersion: v2\nname: api\nversion: 0.1.0\ndependencies:\n  - name: common\n    version: 0.1.0\n    condition: common.enabled\n",
			"charts/api/templates/_shared.tpl":              "",
			"charts/api/charts/common/Chart.yaml":           "apiVersion: v2\nname: common\nversion: 0.1.0\n",
			"charts/api/charts/common/templates/_flags.tpl": flag,
		})
		requireHelmFixRefused(t, []HelmFixSuggestion{web}, ".Values.api.common.enabled")
	})
	t.Run("the same definition everywhere", func(t *testing.T) {
		written(t, chartWith(t, "    condition: api.enabled\n", map[string]string{"charts/worker/templates/_shared.tpl": flag}))
	})
	t.Run("the parent's definition wins", func(t *testing.T) {
		written(t, chartWith(t, "    condition: api.enabled\n", map[string]string{"templates/_shared.tpl": `{{- define "shared.flag" -}}yes{{- end -}}`}))
	})
	t.Run("an empty definition that never wins", func(t *testing.T) {
		web := chartWith(t, "    condition: api.enabled\n", map[string]string{
			"charts/worker/templates/_shared.tpl": flag,
			"charts/z/Chart.yaml":                 "apiVersion: v2\nname: z\nversion: 0.1.0\n",
			"charts/z/templates/_shared.tpl":      noFlag,
		})
		written(t, web)
	})
	t.Run("a disabled dependency that does not parse", func(t *testing.T) {
		web := chartWith(t, "    condition: api.enabled\n", map[string]string{
			"charts/worker/templates/_shared.tpl": flag,
			"charts/api/templates/broken.yaml":    "{{ if }}",
		})
		web.HelmValueOptions.Values = []string{"api.enabled=false"}
		written(t, web)
	})
	t.Run("no helper and a dependency that does not parse", func(t *testing.T) {
		written(t, chartWith(t, "    condition: api.enabled\n", map[string]string{
			"values.yaml":                      "securityContext:\n  privileged: true\napi:\n  enabled: false\n",
			"templates/web.yaml":               privilegedDeployment("web", ""),
			"charts/api/templates/broken.yaml": "{{ if }}",
		}))
	})
	t.Run("a disabled dependency whose values do not merge", func(t *testing.T) {
		web := chartWith(t, "    condition: api.enabled\n", map[string]string{
			"charts/worker/templates/_shared.tpl": flag,
			"charts/api/values.yaml":              "sub: none\n",
			"charts/api/charts/sub/Chart.yaml":    "apiVersion: v2\nname: sub\nversion: 0.1.0\n",
		})
		web.HelmValueOptions.Values = []string{"api.enabled=false", "api.sub.x=1"}
		written(t, web)
	})
	t.Run("no other definition", func(t *testing.T) {
		written(t, chartWith(t, "    condition: api.enabled\n", map[string]string{"charts/worker/templates/_shared.tpl": ""}))
	})
}

// The worker's own key disables the worker, so it is dropped. That must not
// keep the parent's key out of the file.
func TestWriteHelmValuesFile_KeyThatDisablesItsDependency(t *testing.T) {
	chart := umbrellaChart(t)
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                          "apiVersion: v2\nname: shop\nversion: 0.1.0\ndependencies:\n  - name: worker\n    version: 0.1.0\n    condition: worker.securityContext.privileged\n",
		"charts/worker/templates/worker.yaml": privilegedDeployment("worker", "{{- if .Values.global.useA }}\n      hostPID: true\n{{- end }}\n"),
	})
	web := privilegedSuggestion(chart, "", "templates/web.yaml", "web")
	worker := privilegedSuggestion(chart, "charts/worker", "templates/worker.yaml", "worker")
	web.HelmValueOptions.Values = []string{"global.useA=true"}
	worker.HelmValueOptions = web.HelmValueOptions
	out := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, WriteHelmValuesFile([]HelmFixSuggestion{web, worker}, out, false))
	assert.Equal(t, map[string]interface{}{
		"securityContext": map[string]interface{}{"privileged": false},
	}, readValuesFile(t, out))
}

// A key can enable a template that renders the same resource again. Which of
// the two is deployed is not known, so the key is not verified.
func TestWriteHelmValuesFile_KeyThatAddsAResourceWithTheSameIdentity(t *testing.T) {
	chart := umbrellaChart(t)
	writeChartFiles(t, chart, map[string]string{
		"templates/other.yaml": "{{ if not .Values.securityContext.privileged }}\n" +
			strings.Replace(privilegedDeployment("web", ""), "{{ .Values.securityContext.privileged }}", "true", 1) + "\n{{ end }}\n",
	})
	web := privilegedSuggestion(chart, "", "templates/web.yaml", "web")
	requireHelmFixRefused(t, []HelmFixSuggestion{web}, "no correlated Helm values to write")
}

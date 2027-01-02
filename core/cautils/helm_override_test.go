package cautils

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeParentWithUnpackedChild(
	t *testing.T,
	parentValues string,
	childValues string,
	childTemplate string,
) (parentRoot, childRoot, childTemplatePath string) {
	t.Helper()

	parentRoot = filepath.Join(t.TempDir(), "parent")
	childRoot = filepath.Join(parentRoot, "charts", "child")
	require.NoError(t, os.MkdirAll(filepath.Join(childRoot, "templates"), 0o755))

	writeManifestFixture(t, parentRoot, "Chart.yaml", `apiVersion: v2
name: parent
version: 0.1.0
dependencies:
  - name: child
    version: 0.1.0
`)
	writeManifestFixture(t, parentRoot, "values.yaml", parentValues)
	writeManifestFixture(t, childRoot, "Chart.yaml", `apiVersion: v2
name: child
version: 0.1.0
`)
	writeManifestFixture(t, childRoot, "values.yaml", childValues)
	childTemplatePath = writeManifestFixture(t, filepath.Join(childRoot, "templates"), "service.yaml", childTemplate)
	return parentRoot, childRoot, childTemplatePath
}

func requireServicePort(t *testing.T, workloads map[string][]workloadinterface.IMetadata, sourcePath string, expected int) {
	t.Helper()

	require.Len(t, workloads[sourcePath], 1)
	spec, ok := workloads[sourcePath][0].GetObject()["spec"].(map[string]any)
	require.True(t, ok)
	ports, ok := spec["ports"].([]any)
	require.True(t, ok)
	require.Len(t, ports, 1)
	port, ok := ports[0].(map[string]any)
	require.True(t, ok)
	require.EqualValues(t, expected, port["port"])
}

func TestLoadResourcesFromHelmCharts_PreservesParentSubchartValues(t *testing.T) {
	tests := []struct {
		name      string
		valueOpts HelmValueOptions
		wantPort  int
	}{
		{
			name:     "parent values file",
			wantPort: 443,
		},
		{
			name:      "nested set override",
			valueOpts: HelmValueOptions{Values: []string{"child.port=8443"}},
			wantPort:  8443,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parentRoot, childRoot, servicePath := writeParentWithUnpackedChild(
				t,
				"child:\n  port: 443\n",
				"port: 80\n",
				`apiVersion: v1
kind: Service
metadata:
  name: child
spec:
  ports:
    - port: {{ .Values.port }}
`,
			)

			workloads, charts, renderedCharts, err := LoadResourcesFromHelmCharts(
				context.Background(), parentRoot, tt.valueOpts,
			)
			require.NoError(t, err)
			require.ElementsMatch(t, []string{parentRoot, childRoot}, renderedCharts)
			requireServicePort(t, workloads, servicePath, tt.wantPort)
			require.Equal(t, "parent", charts[servicePath].Name,
				"the parent chart should own its dependency's rendered template")
			require.Equal(t, parentRoot, charts[servicePath].Path)
		})
	}
}

func TestLoadResourcesFromHelmCharts_DoesNotReintroduceParentSuppressedSubchartOutput(t *testing.T) {
	parentRoot, childRoot, servicePath := writeParentWithUnpackedChild(
		t,
		"child:\n  enabled: false\n",
		"enabled: true\n",
		`{{- if .Values.enabled }}
apiVersion: v1
kind: Service
metadata:
  name: child
spec:
  ports:
    - port: 80
{{- end }}
`,
	)

	workloads, charts, renderedCharts, err := LoadResourcesFromHelmCharts(
		context.Background(), parentRoot, HelmValueOptions{},
	)

	require.NoError(t, err)
	require.ElementsMatch(t, []string{parentRoot, childRoot}, renderedCharts)
	require.NotContains(t, workloads, servicePath,
		"a standalone child render must not recreate output suppressed by its parent values")
	require.NotContains(t, charts, servicePath)
}

func TestLoadResourcesFromHelmCharts_RendersUnrelatedTopLevelCharts(t *testing.T) {
	repoRoot := t.TempDir()
	chartRoots := []string{
		filepath.Join(repoRoot, "first"),
		filepath.Join(repoRoot, "nested", "second"),
	}
	templatePaths := make([]string, 0, len(chartRoots))

	for i, chartRoot := range chartRoots {
		require.NoError(t, os.MkdirAll(filepath.Join(chartRoot, "templates"), 0o755))
		chartName := []string{"first", "second"}[i]
		writeManifestFixture(t, chartRoot, "Chart.yaml", "apiVersion: v2\nname: "+chartName+"\nversion: 0.1.0\n")
		templatePaths = append(templatePaths, writeManifestFixture(
			t,
			filepath.Join(chartRoot, "templates"),
			"configmap.yaml",
			"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: "+chartName+"\n",
		))
	}

	workloads, charts, renderedCharts, err := LoadResourcesFromHelmCharts(
		context.Background(), repoRoot, HelmValueOptions{},
	)

	require.NoError(t, err)
	require.ElementsMatch(t, chartRoots, renderedCharts)
	for i, sourcePath := range templatePaths {
		require.Len(t, workloads[sourcePath], 1)
		require.Equal(t, chartRoots[i], charts[sourcePath].Path)
	}
}

func TestLoadResourcesFromHelmCharts_FailsWhenParentRenderFails(t *testing.T) {
	parentRoot, _, _ := writeParentWithUnpackedChild(
		t,
		"child:\n  port: 443\n",
		"port: 80\n",
		`apiVersion: v1
kind: Service
metadata:
  name: child
spec:
  ports:
    - port: {{ .Values.port }}
`,
	)
	require.NoError(t, os.MkdirAll(filepath.Join(parentRoot, "templates"), 0o755))
	writeManifestFixture(t, filepath.Join(parentRoot, "templates"), "broken.yaml", "{{ if }}\n")

	workloads, charts, renderedCharts, err := LoadResourcesFromHelmCharts(
		context.Background(), parentRoot, HelmValueOptions{},
	)

	require.ErrorIs(t, err, ErrHelmRenderFailed,
		"a parent that fails to render must fail the load even when its child renders")
	require.Nil(t, workloads)
	require.Nil(t, charts)
	require.Nil(t, renderedCharts)
}

func TestLoadResourcesFromHelmCharts_RendersChildExcludedFromParentByHelmignore(t *testing.T) {
	parentRoot, childRoot, servicePath := writeParentWithUnpackedChild(
		t,
		"child:\n  port: 443\n",
		"port: 80\n",
		`apiVersion: v1
kind: Service
metadata:
  name: child
spec:
  ports:
    - port: {{ .Values.port }}
`,
	)
	writeManifestFixture(t, parentRoot, ".helmignore", "charts/child\n")
	parentChart, err := NewHelmChart(parentRoot)
	require.NoError(t, err)
	require.Empty(t, parentChart.chart.Dependencies(),
		"the ignored child must not be present in the parent's loaded dependency graph")

	workloads, charts, renderedCharts, err := LoadResourcesFromHelmCharts(
		context.Background(), parentRoot, HelmValueOptions{},
	)

	require.NoError(t, err)
	require.ElementsMatch(t, []string{parentRoot, childRoot}, renderedCharts)
	requireServicePort(t, workloads, servicePath, 80)
	require.Equal(t, "child", charts[servicePath].Name,
		"a child excluded from the parent loader is not owned by that render")
	require.Equal(t, childRoot, charts[servicePath].Path)
	_, statErr := os.Stat(filepath.Join(parentRoot, "charts", "child-0.1.0.tgz"))
	require.ErrorIs(t, statErr, os.ErrNotExist,
		"the fixture must remain an unpacked-child test without a generated archive")
}

func TestHelmChartOwnsUnpackedDependency_UsesLoadedGraph(t *testing.T) {
	parentRoot := filepath.Join(t.TempDir(), "parent")
	childRoot := filepath.Join(parentRoot, "charts", "vendor-directory")
	grandchildRoot := filepath.Join(childRoot, "charts", "nested-directory")
	require.NoError(t, os.MkdirAll(grandchildRoot, 0o755))

	writeManifestFixture(t, parentRoot, "Chart.yaml", "apiVersion: v2\nname: parent\nversion: 0.1.0\n")
	writeManifestFixture(t, childRoot, "Chart.yaml", "apiVersion: v2\nname: actual-child-name\nversion: 0.1.0\n")
	writeManifestFixture(t, grandchildRoot, "Chart.yaml", "apiVersion: v2\nname: actual-grandchild-name\nversion: 0.1.0\n")

	parentChart, err := NewHelmChart(parentRoot)
	require.NoError(t, err)
	require.Len(t, parentChart.chart.Dependencies(), 1)
	require.Len(t, parentChart.chart.Dependencies()[0].Dependencies(), 1)
	require.True(t, parentChart.ownsUnpackedDependency(childRoot),
		"ownership must use the loaded file graph instead of assuming directory name equals chart name")
	require.True(t, parentChart.ownsUnpackedDependency(grandchildRoot),
		"ownership must follow more than one loaded dependency edge")
	require.False(t, parentChart.ownsUnpackedDependency(filepath.Join(childRoot, "examples", "chart")))
}

// Helm reads a null in the values it is given as "delete this key", but keeps a
// null that is the chart's own default.
func TestLoadResourcesFromHelmCharts_KeepsNullDefaults(t *testing.T) {
	dir := t.TempDir()
	writeManifestFixture(t, dir, "Chart.yaml", "apiVersion: v2\nname: demo\nversion: 0.1.0\n")
	writeManifestFixture(t, dir, "values.yaml", "zone: null\nname: demo\n")
	writeManifestFixture(t, dir, "values.schema.json", `{"type": "object", "required": ["name"]}`)
	templates := filepath.Join(dir, "templates")
	require.NoError(t, os.Mkdir(templates, 0o700))
	writeManifestFixture(t, templates, "sa.yaml", `{{ if hasKey .Values "zone" }}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {{ .Values.name }}
{{ end }}
`)

	names := func(t *testing.T, opts HelmValueOptions) []string {
		workloads, _, _, err := LoadResourcesFromHelmCharts(context.Background(), dir, opts)
		require.NoError(t, err)
		var names []string
		for _, wls := range workloads {
			for _, wl := range wls {
				names = append(names, wl.GetName())
			}
		}
		return names
	}

	t.Run("no overrides", func(t *testing.T) {
		assert.Equal(t, []string{"demo"}, names(t, HelmValueOptions{}))
	})
	t.Run("override of another key", func(t *testing.T) {
		assert.Equal(t, []string{"other"}, names(t, HelmValueOptions{Values: []string{"name=other"}}))
	})
	t.Run("null override deletes the key", func(t *testing.T) {
		_, _, _, err := LoadResourcesFromHelmCharts(context.Background(), dir, HelmValueOptions{Values: []string{"name=null"}})
		require.ErrorIs(t, err, ErrHelmRenderFailed)
		assert.Contains(t, err.Error(), "missing property 'name'")
	})
	t.Run("default values", func(t *testing.T) {
		chart, err := NewHelmChart(dir)
		require.NoError(t, err)
		workloads, errs := chart.GetWorkloadsWithDefaultValues()
		require.Empty(t, errs)
		assert.Len(t, workloads, 1)
	})
}

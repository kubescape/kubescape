package fixhandler

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Unit tests for helpers added with dependency-scope support. The behaviour
// tests in helm_values_dependency_test.go use only functions that also exist
// on master, so they can be run against it unchanged.

func TestValidValuesScope(t *testing.T) {
	for scope, want := range map[string]bool{
		"":                       true,
		"charts/worker":          true,
		"charts/a/charts/b":      true,
		"charts/my-dep_1.x":      true,
		"charts":                 false,
		"charts/":                false,
		"charts/..":              false,
		"charts/.":               false,
		"charts/a/templates":     false,
		"charts/a/charts":        false,
		"vendor/a":               false,
		"/charts/a":              false,
		`charts/a\b`:             false,
		"charts/C:":              false,
		"charts/a/charts/../../": false,
	} {
		assert.Equal(t, want, validValuesScope(scope), "scope %q", scope)
	}
}

func chartYAML(name, extra string) string {
	return "apiVersion: v2\nname: " + name + "\nversion: 0.1.0\n" + extra
}

func TestChartTemplateHelpers_IncludesDependencyHelpers(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                                      chartYAML("shop", ""),
		"charts/worker/Chart.yaml":                        chartYAML("worker", ""),
		"charts/worker/charts/cache/Chart.yaml":           chartYAML("cache", ""),
		"charts/lib/Chart.yaml":                           chartYAML("lib", "type: library\n"),
		"templates/_helpers.tpl":                          `{{- define "shop.name" -}}shop{{- end -}}`,
		"charts/worker/templates/_helpers.tpl":            `{{- define "worker.name" -}}worker{{- end -}}`,
		"charts/worker/charts/cache/templates/_cache.tpl": `{{- define "cache.name" -}}cache{{- end -}}`,
		"charts/worker/templates/sub/_more.tpl":           `{{- define "worker.more" -}}more{{- end -}}`,
		"charts/lib/templates/_lib.tpl":                   `{{- define "lib.name" -}}lib{{- end -}}`,
		// Helm parses only the partials of a library chart.
		"charts/lib/templates/lib.yaml": `{{- define "lib.ignored" -}}x{{- end -}}`,
		"charts/worker/files/_y.tpl":    `{{- define "y" -}}files{{- end -}}`,
	})
	helpers, err := chartTemplateHelpers(chart, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"shop.name": "shop", "worker.name": "worker", "cache.name": "cache", "worker.more": "more", "lib.name": "lib",
	}, helpers)
}

// Helm parses templates from the deepest path to the shallowest, and at equal
// depth in reverse lexical order; a later definition replaces an earlier one,
// unless it is empty.
func TestChartTemplateHelpers_KeepsTheDefinitionHelmKeeps(t *testing.T) {
	chart := t.TempDir()
	writeChartFiles(t, chart, map[string]string{
		"Chart.yaml":                           chartYAML("shop", ""),
		"charts/worker/Chart.yaml":             chartYAML("worker", ""),
		"charts/api/Chart.yaml":                chartYAML("api", ""),
		"templates/_helpers.tpl":               `{{- define "common.labels" -}}parent{{- end -}}{{- define "common.tie" -}}parent-b{{- end -}}`,
		"templates/_a.tpl":                     `{{- define "common.tie" -}}parent-a{{- end -}}{{- define "common.empty" -}}{{- end -}}`,
		"templates/sub/_deeper.tpl":            `{{- define "common.labels" -}}parent-deeper{{- end -}}`,
		"charts/worker/templates/_helpers.tpl": `{{- define "common.labels" -}}worker{{- end -}}{{- define "dep.tie" -}}worker{{- end -}}{{- define "common.empty" -}}worker{{- end -}}`,
		"charts/api/templates/_helpers.tpl":    `{{- define "dep.tie" -}}api{{- end -}}`,
	})
	helpers, err := chartTemplateHelpers(chart, nil)
	require.NoError(t, err)
	assert.Equal(t, "parent", helpers["common.labels"], "the shallowest file wins")
	assert.Equal(t, "parent-a", helpers["common.tie"], "at equal depth the lexically smallest path wins")
	assert.Equal(t, "api", helpers["dep.tie"], "the same rule applies between dependencies")
	assert.Equal(t, "worker", helpers["common.empty"], "an empty definition replaces nothing")
}

package fixhandler

import (
	"testing"

	"github.com/stretchr/testify/assert"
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

func TestIsChartTemplatePath(t *testing.T) {
	for path, want := range map[string]bool{
		"templates":                          true,
		"templates/_helpers.tpl":             true,
		"templates/sub/x.yaml":               true,
		"charts/worker/templates/x.yaml":     true,
		"charts/a/charts/b/templates/x.yaml": true,
		"charts/templates/templates/x.yaml":  true,
		"charts/worker":                      false,
		"charts/worker/files/x.tpl":          false,
		"charts/_x.tpl":                      false,
		"files/templates/x.tpl":              false,
		"Chart.yaml":                         false,
	} {
		assert.Equal(t, want, isChartTemplatePath(path), "path %q", path)
	}
}

package fixhandler

import (
	"context"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrepareHelmSuggestions_UserValuePaths(t *testing.T) {
	tls := armotypes.FixPath{Path: "spec.tls", Value: "<your-tls-definition>"}
	concrete := armotypes.FixPath{Path: "metadata.annotations.redirect", Value: "true"}

	tests := []struct {
		name           string
		paths          []armotypes.FixPath
		skipUserValues bool
		fixPaths       []armotypes.FixPath
		manualFixPaths []armotypes.FixPath
	}{
		{name: "placeholder only", paths: []armotypes.FixPath{tls}, skipUserValues: true, manualFixPaths: []armotypes.FixPath{tls}},
		{name: "mixed", paths: []armotypes.FixPath{concrete, tls}, skipUserValues: true, fixPaths: []armotypes.FixPath{concrete}, manualFixPaths: []armotypes.FixPath{tls}},
		{name: "user values not skipped", paths: []armotypes.FixPath{concrete, tls}, fixPaths: []armotypes.FixPath{concrete, tls}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := &reporthandling.Resource{
				Object: map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": map[string]any{"name": "web"}},
				Source: &reporthandling.Source{
					FileType:         reporthandling.SourceTypeHelmChart,
					HelmPath:         "/charts/myapp",
					HelmChartName:    "myapp",
					HelmTemplateFile: "templates/ingress.yaml",
					HelmValuesPaths:  []string{"ingress.host"},
				},
			}
			paths := make([]armotypes.PosturePaths, 0, len(tc.paths))
			for _, fp := range tc.paths {
				paths = append(paths, armotypes.PosturePaths{FixPath: fp})
			}
			h, err := NewFixHandlerMock()
			require.NoError(t, err)
			h.fixInfo.SkipUserValues = tc.skipUserValues
			h.reportObj = &reporthandlingv2.PostureReport{
				Resources: []reporthandling.Resource{*res},
				Results: []resourcesresults.Result{{
					ResourceID:  res.GetID(),
					RawResource: res,
					AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
						ControlID: "C-0263",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
							Name:   "ensure_that_tls_is_configured",
							Status: apis.StatusFailed,
							Paths:  paths,
						}},
					}},
				}},
			}

			suggestions := h.PrepareHelmSuggestions(context.TODO())
			require.Len(t, suggestions, 1)
			assert.Equal(t, tc.fixPaths, suggestions[0].FixPaths)
			assert.Equal(t, tc.manualFixPaths, suggestions[0].ManualFixPaths)
			assert.Len(t, ExportableHelmSuggestions(suggestions), min(len(tc.fixPaths), 1))

			out := h.formatHelmSuggestions(suggestions)
			assert.Contains(t, out, "Chart: myapp (/charts/myapp)")
			assert.Contains(t, out, "Template: templates/ingress.yaml")
			assert.Contains(t, out, "spec.tls = <your-tls-definition>")
			assert.Contains(t, out, ".Values.ingress.host")
			assert.Equal(t, len(tc.manualFixPaths) > 0, strings.Contains(out, "or the template itself if none of them sets the field"))
			assert.Equal(t, len(tc.fixPaths) > 0, strings.Contains(out, "Required changes (rendered-YAML paths):"))
			assert.Equal(t, len(tc.manualFixPaths) > 0, strings.Contains(out, "Changes that need your own value"))
		})
	}
}

package mcpserver

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExplainControl_AutoFixAvailableForARemovableField(t *testing.T) {
	ks := newExplainTestServer(t)
	for name, test := range map[string]struct {
		apiVersion, kind, path string
		want                   bool
		hostProcess            bool
	}{
		"removable field":       {"apps/v1", "Deployment", "spec.template.spec.hostNetwork", true, false},
		"field a setting needs": {"apps/v1", "Deployment", "spec.template.spec.hostNetwork", false, true},
		"other field":           {"apps/v1", "Deployment", "spec.template.spec.volumes[0]", false, false},
		"custom resource":       {"example.com/v1", "Sandbox", "spec.template.spec.hostNetwork", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			res := remediationClusterResource(test.kind, "nginx", "default")
			res.GetObject()["apiVersion"] = test.apiVersion
			res.GetObject()["sourcePath"] = "deploy.yaml:0"
			if test.hostProcess {
				res.GetObject()["spec"] = map[string]any{"template": map[string]any{"spec": map[string]any{
					"hostNetwork":     true,
					"securityContext": map[string]any{"windowsOptions": map[string]any{"hostProcess": true}},
				}}}
			}
			res.IMetadata = nil
			res.ResourceID = res.GetID()
			res.Source = &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: dir, RelativePath: "deploy.yaml"}
			ctrl := remediationFailedControl("C-0041", "HostNetwork access", resourcesresults.ResourceAssociatedRule{
				Name: "host-network-access", Status: apis.StatusFailed, Paths: []armotypes.PosturePaths{{DeletePath: test.path}},
			})
			report := remediationClusterReport([]resourcesresults.Result{remediationClusterResult(res, ctrl)}, res)
			report.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
			report.Metadata.ContextMetadata.ClusterContextMetadata = nil
			report.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}

			callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
				"control_id":  "C-0041",
				"report_path": writeRemediationReport(t, dir, report, nil),
			})
			require.NoError(t, err)
			require.False(t, callRes.IsError, toolResultText(t, callRes))

			var resp explainControlResponse
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
			assert.Equal(t, test.want, resp.AutoFixAvailable)
		})
	}
}

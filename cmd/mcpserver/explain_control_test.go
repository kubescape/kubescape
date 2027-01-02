package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const explainFixtureFramework = `{
  "name": "fixture",
  "controls": [
    {
      "controlID": "C-0017",
      "name": "Immutable container filesystem",
      "description": "Mutable container filesystem can be abused to inject malicious code or data into containers. Use immutable (read-only) filesystem to limit potential attacks.",
      "remediation": "Set the filesystem of the container to read-only when possible (pod securityContext, readOnlyRootFilesystem: true).",
      "baseScore": 3.0,
      "attributes": {
        "controlTypeTags": ["security", "compliance", "smartRemediation"]
      }
    },
    {
      "controlID": "C-0041",
      "name": "HostNetwork access",
      "description": "Containers should not share the host network namespace.",
      "remediation": "Do not set hostNetwork to true.",
      "baseScore": 7.0,
      "attributes": {
        "controlTypeTags": ["security"]
      }
    },
    {
      "controlID": "C-0050",
      "name": "Rule with fixPath comments but no smartRemediation",
      "description": "A control whose rule mentions fixPath in comments or empty list.",
      "baseScore": 5.0,
      "rules": [
        {
          "name": "rule-no-smart-rem",
          "rule": "# this rule does not have fixPath\nfixPaths: []"
        }
      ]
    },
    {
      "controlID": "C-0101",
      "id": "X-1",
      "name": "First ambiguous control",
      "baseScore": 5.0
    },
    {
      "controlID": "C-0102",
      "id": "X-1",
      "name": "Second ambiguous control",
      "baseScore": 5.0
    }
  ]
}`

func cautilsSummaryWith(frameworks map[string][]string) reportsummary.SummaryDetails {
	summary := reportsummary.SummaryDetails{}
	for name, ids := range frameworks {
		controls := reportsummary.ControlSummaries{}
		for _, id := range ids {
			controls[id] = reportsummary.ControlSummary{ControlID: id}
		}
		summary.Frameworks = append(summary.Frameworks, reportsummary.FrameworkSummary{Name: name, Controls: controls})
	}
	return summary
}

func newExplainTestServer(t *testing.T) *KubescapeMcpserver {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fw.json")
	require.NoError(t, os.WriteFile(path, []byte(explainFixtureFramework), 0o600))
	ks := &KubescapeMcpserver{s: server.NewMCPServer("kubescape-test", "test")}
	registerTools(ks)
	ks.startPolicyLoad(func() getter.IPolicyGetter { return getter.NewLoadPolicy([]string{path}) })
	return ks
}

func TestExplainControl_Registered(t *testing.T) {
	ksServer := &KubescapeMcpserver{s: server.NewMCPServer("kubescape-test", "test")}
	registerTools(ksServer)

	resp := ksServer.s.HandleMessage(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	raw, err := json.Marshal(resp)
	require.NoError(t, err)

	var listed struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				InputSchema struct {
					Properties map[string]any `json:"properties"`
					Required   []string       `json:"required"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &listed))

	var found bool
	for _, tool := range listed.Result.Tools {
		if tool.Name == "explain_control" {
			found = true
			assert.NotEmpty(t, tool.Description)
			assert.Contains(t, tool.InputSchema.Properties, "control_id")
			assert.Contains(t, tool.InputSchema.Properties, "path")
			assert.Contains(t, tool.InputSchema.Properties, "report_path")
			assert.Contains(t, tool.InputSchema.Properties, "base_path")
			assert.Contains(t, tool.InputSchema.Required, "control_id")
			assert.NotContains(t, tool.InputSchema.Required, "path")
			assert.NotContains(t, tool.InputSchema.Required, "report_path")
			break
		}
	}
	assert.True(t, found, "explain_control tool was not registered")
}

func TestExplainControl_ArgumentValidation(t *testing.T) {
	ks := newExplainTestServer(t)

	t.Run("missing control_id", func(t *testing.T) {
		res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{})
		require.NoError(t, err)
		assert.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), "control_id argument is required")
	})

	t.Run("empty control_id", func(t *testing.T) {
		res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{"control_id": "   "})
		require.NoError(t, err)
		assert.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), "control_id argument is required and cannot be empty")
	})

	t.Run("mutually exclusive path and report_path", func(t *testing.T) {
		res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"path":        "/some/manifest.yaml",
			"report_path": "/some/report.json",
		})
		require.NoError(t, err)
		assert.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), "mutually exclusive")
	})

	t.Run("path and base_path disallowed", func(t *testing.T) {
		res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id": "C-0017",
			"path":       "/some/manifest.yaml",
			"base_path":  "/some/base",
		})
		require.NoError(t, err)
		assert.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), "base_path applies only with report_path")
	})

	t.Run("base_path without report_path disallowed", func(t *testing.T) {
		res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id": "C-0017",
			"base_path":  "/some/base",
		})
		require.NoError(t, err)
		assert.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), "base_path applies only with report_path")
	})
}

func TestExplainControl_UnknownControl(t *testing.T) {
	ks := newExplainTestServer(t)

	res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{"control_id": "C-9999"})
	require.NoError(t, err)
	assert.True(t, res.IsError)

	var toolErr ToolError
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &toolErr))
	assert.Equal(t, ErrCodeInvalidArgument, toolErr.Code)
	assert.Equal(t, "control 'C-9999' not found", toolErr.Message)
	assert.Equal(t, "C-9999", toolErr.Details["control_id"])
}

func TestExplainControl_AmbiguousControl(t *testing.T) {
	ks := newExplainTestServer(t)

	res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{"control_id": "X-1"})
	require.NoError(t, err)
	assert.True(t, res.IsError)

	var toolErr ToolError
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &toolErr))
	assert.Equal(t, ErrCodeInvalidArgument, toolErr.Code)
	assert.Contains(t, strings.ToLower(toolErr.Message), "x-1")
	assert.Contains(t, toolErr.Message, "C-0101, C-0102")
}

func TestExplainControl_WithoutScanContext(t *testing.T) {
	ks := newExplainTestServer(t)

	t.Run("auto-fixable control C-0017", func(t *testing.T) {
		res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{"control_id": "c-0017"})
		require.NoError(t, err)
		assert.False(t, res.IsError, toolResultText(t, res))
		require.NotNil(t, res.StructuredContent)
		structured, ok := res.StructuredContent.(explainControlResponse)
		require.True(t, ok)
		assert.Equal(t, "C-0017", structured.ControlID)

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &resp))

		assert.Equal(t, "C-0017", resp.ControlID)
		assert.Equal(t, "Immutable container filesystem", resp.Name)
		assert.Equal(t, "Low", resp.Severity)
		assert.Contains(t, resp.Description, "Mutable container filesystem")
		assert.Contains(t, resp.Remediation, "readOnlyRootFilesystem: true")
		assert.True(t, resp.AutoFixAvailable, "C-0017 carries smartRemediation")
		assert.Nil(t, resp.FailingResources, "failing_resources must be omitted when scan context is not provided")
		assert.NotContains(t, toolResultText(t, res), "failing_resources")
	})

	t.Run("non-fixable control C-0041", func(t *testing.T) {
		res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{"control_id": "C-0041"})
		require.NoError(t, err)
		assert.False(t, res.IsError, toolResultText(t, res))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &resp))

		assert.Equal(t, "C-0041", resp.ControlID)
		assert.Equal(t, "HostNetwork access", resp.Name)
		assert.Equal(t, "High", resp.Severity)
		assert.Contains(t, resp.Description, "host network namespace")
		assert.Contains(t, resp.Remediation, "Do not set hostNetwork to true")
		assert.False(t, resp.AutoFixAvailable, "C-0041 does not have auto-fix")
		assert.Nil(t, resp.FailingResources)
	})

	t.Run("control with fixPath comment but no smartRemediation attribute", func(t *testing.T) {
		res, err := ks.CallTool(context.Background(), "explain_control", map[string]any{"control_id": "C-0050"})
		require.NoError(t, err)
		assert.False(t, res.IsError, toolResultText(t, res))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &resp))

		assert.Equal(t, "C-0050", resp.ControlID)
		assert.False(t, resp.AutoFixAvailable, "comments mentioning fixPath must not cause false-positive auto_fix_available")
	})
}

func TestExplainControl_WithReportScanContext(t *testing.T) {
	ks := newExplainTestServer(t)
	dir := t.TempDir()

	manifestPath := filepath.Join(dir, "deploy.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: nginx\n  namespace: default\n"), 0o600))

	res := remediationClusterResource("Deployment", "nginx", "default")
	res.GetObject()["sourcePath"] = "deploy.yaml:0"
	res.IMetadata = nil
	res.ResourceID = res.GetID()
	res.Source = &reporthandling.Source{
		FileType:     reporthandling.SourceTypeYaml,
		Path:         dir,
		RelativePath: "deploy.yaml",
	}
	rule := resourcesresults.ResourceAssociatedRule{
		Name:   "host-network-access",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{
				FailedPath: "spec.template.spec.hostNetwork",
				FixPath:    armotypes.FixPath{Path: "spec.template.spec.hostNetwork", Value: "false"},
			},
		},
	}
	ctrl := remediationFailedControl("C-0041", "HostNetwork access", rule)
	result := remediationClusterResult(res, ctrl)
	report := remediationClusterReport([]resourcesresults.Result{result}, res)
	report.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
	report.Metadata.ContextMetadata.ClusterContextMetadata = nil
	report.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
	reportPath := writeRemediationReport(t, dir, report, nil)

	t.Run("control with failing resources and paths", func(t *testing.T) {
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0041",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.Equal(t, "C-0041", resp.ControlID)
		assert.Equal(t, "HostNetwork access", resp.Name)
		assert.Equal(t, "High", resp.Severity)
		assert.True(t, resp.AutoFixAvailable, "untagged control with valid fixPath on YAML resource must report auto-fix available from scan")
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)

		failing := (*resp.FailingResources)[0]
		assert.Equal(t, "Deployment", failing.Kind)
		assert.Equal(t, "nginx", failing.Name)
		assert.Equal(t, "default", failing.Namespace)
		assert.Equal(t, "deploy.yaml", failing.FilePath)
		assert.Equal(t, []string{"spec.template.spec.hostNetwork"}, failing.FailedPaths)
	})

	t.Run("untagged control with valid fix on non-YAML resource reports auto-fix unavailable", func(t *testing.T) {
		resHelm := remediationClusterResource("Deployment", "nginx-helm", "default")
		resHelm.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeHelmChart,
			Path:         dir,
			RelativePath: "chart/templates/deploy.yaml",
		}
		resultHelm := remediationClusterResult(resHelm, ctrl)
		reportHelm := remediationClusterReport([]resourcesresults.Result{resultHelm}, resHelm)
		reportHelm.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
		reportHelm.Metadata.ContextMetadata.ClusterContextMetadata = nil
		reportHelm.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
		helmPath := writeRemediationReport(t, dir, reportHelm, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0041",
			"report_path": helmPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.False(t, resp.AutoFixAvailable, "non-YAML resource must not report auto_fix_available even with valid fixPath")
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, []string{"spec.template.spec.hostNetwork"}, (*resp.FailingResources)[0].FailedPaths)
	})

	t.Run("untagged control with valid fix on cluster resource in cluster report reports auto-fix available", func(t *testing.T) {
		resCluster := remediationClusterResource("Deployment", "nginx-cluster", "default")
		resCluster.Source = nil
		resultCluster := remediationClusterResult(resCluster, ctrl)
		reportCluster := remediationClusterReport([]resourcesresults.Result{resultCluster}, resCluster)
		clusterPath := writeRemediationReport(t, dir, reportCluster, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0041",
			"report_path": clusterPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.True(t, resp.AutoFixAvailable, "cluster resource without file source in cluster posture report must report auto-fix available from valid fix path")
	})

	t.Run("untagged control on local resource without sourcePath reports auto-fix unavailable", func(t *testing.T) {
		resNoSP := remediationClusterResource("Deployment", "nginx-no-sp", "default")
		resNoSP.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         dir,
			RelativePath: "deploy.yaml",
		}
		resultNoSP := remediationClusterResult(resNoSP, ctrl)
		reportNoSP := remediationClusterReport([]resourcesresults.Result{resultNoSP}, resNoSP)
		reportNoSP.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
		reportNoSP.Metadata.ContextMetadata.ClusterContextMetadata = nil
		reportNoSP.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
		noSPPath := writeRemediationReport(t, dir, reportNoSP, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0041",
			"report_path": noSPPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.False(t, resp.AutoFixAvailable, "local resource without sourcePath must not report auto_fix_available")
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1, "failing resource must still be returned for manual remediation")
		assert.Equal(t, "nginx-no-sp", (*resp.FailingResources)[0].Name)
	})

	t.Run("tagged control on local resource without sourcePath reports auto-fix unavailable", func(t *testing.T) {
		resNoSP := remediationClusterResource("Deployment", "nginx-no-sp-tagged", "default")
		resNoSP.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         dir,
			RelativePath: "deploy.yaml",
		}
		ctrlTagged := remediationFailedControl("C-0017", "Immutable container filesystem", rule)
		resultNoSP := remediationClusterResult(resNoSP, ctrlTagged)
		reportNoSP := remediationClusterReport([]resourcesresults.Result{resultNoSP}, resNoSP)
		reportNoSP.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
		reportNoSP.Metadata.ContextMetadata.ClusterContextMetadata = nil
		reportNoSP.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
		noSPPath := writeRemediationReport(t, dir, reportNoSP, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": noSPPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.False(t, resp.AutoFixAvailable, "control tag must not override ineligible local resource lacking sourcePath")
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
	})

	t.Run("local resource with path but without sourcePath reports auto-fix unavailable", func(t *testing.T) {
		resPathOnly := remediationClusterResource("Deployment", "nginx-path-only", "default")
		resPathOnly.GetObject()["path"] = "deploy.yaml:0"
		resPathOnly.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         dir,
			RelativePath: "deploy.yaml",
		}
		resultPathOnly := remediationClusterResult(resPathOnly, ctrl)
		reportPathOnly := remediationClusterReport([]resourcesresults.Result{resultPathOnly}, resPathOnly)
		reportPathOnly.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
		reportPathOnly.Metadata.ContextMetadata.ClusterContextMetadata = nil
		reportPathOnly.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
		pathOnlyFile := writeRemediationReport(t, dir, reportPathOnly, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0041",
			"report_path": pathOnlyFile,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.False(t, resp.AutoFixAvailable, "resource with only path and no sourcePath must not report auto_fix_available")
	})

	t.Run("failed paths with equals suffix are normalized and deduplicated", func(t *testing.T) {
		resSuffixed := remediationClusterResource("Deployment", "nginx-suffix", "default")
		resSuffixed.GetObject()["sourcePath"] = "deploy.yaml:0"
		resSuffixed.IMetadata = nil
		resSuffixed.ResourceID = resSuffixed.GetID()
		resSuffixed.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         dir,
			RelativePath: "deploy.yaml",
		}
		ruleSuffixed := resourcesresults.ResourceAssociatedRule{
			Name:   "host-network-access",
			Status: apis.StatusFailed,
			Paths: []armotypes.PosturePaths{
				{
					FailedPath: "spec.template.spec.hostNetwork=true",
					FixPath:    armotypes.FixPath{Path: "spec.template.spec.hostNetwork", Value: "false"},
				},
			},
		}
		ctrlSuffixed := remediationFailedControl("C-0041", "HostNetwork access", ruleSuffixed)
		resultSuffixed := remediationClusterResult(resSuffixed, ctrlSuffixed)
		reportSuffixed := remediationClusterReport([]resourcesresults.Result{resultSuffixed}, resSuffixed)
		reportSuffixed.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
		reportSuffixed.Metadata.ContextMetadata.ClusterContextMetadata = nil
		reportSuffixed.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
		suffixedPath := writeRemediationReport(t, dir, reportSuffixed, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0041",
			"report_path": suffixedPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, []string{"spec.template.spec.hostNetwork"}, (*resp.FailingResources)[0].FailedPaths, "suffix =true must be stripped and path deduplicated against FixPath")
	})

	t.Run("failed paths preserve equals inside quoted path keys", func(t *testing.T) {
		resQuoted := remediationClusterResource("Deployment", "nginx-quoted", "default")
		resQuoted.GetObject()["sourcePath"] = "deploy.yaml:0"
		resQuoted.IMetadata = nil
		resQuoted.ResourceID = resQuoted.GetID()
		resQuoted.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         dir,
			RelativePath: "deploy.yaml",
		}
		ruleQuoted := resourcesresults.ResourceAssociatedRule{
			Name:   "quoted-paths",
			Status: apis.StatusFailed,
			Paths: []armotypes.PosturePaths{
				{
					FailedPath: `spec.options."a=b"=true`,
					FixPath:    armotypes.FixPath{Path: `spec.options."a=b"`, Value: "val"},
				},
				{
					FailedPath: `spec.options."a=c"`,
				},
			},
		}
		ctrlQuoted := remediationFailedControl("C-0041", "HostNetwork access", ruleQuoted)
		resultQuoted := remediationClusterResult(resQuoted, ctrlQuoted)
		reportQuoted := remediationClusterReport([]resourcesresults.Result{resultQuoted}, resQuoted)
		reportQuoted.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
		reportQuoted.Metadata.ContextMetadata.ClusterContextMetadata = nil
		reportQuoted.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
		quotedReportPath := writeRemediationReport(t, dir, reportQuoted, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0041",
			"report_path": quotedReportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, []string{`spec.options."a=b"`, `spec.options."a=c"`}, (*resp.FailingResources)[0].FailedPaths)
	})

	t.Run("whitespace-padded control ID in findings is matched", func(t *testing.T) {
		ctrlPadded := remediationFailedControl(" C-0041 ", "HostNetwork access", rule)
		resultPadded := remediationClusterResult(res, ctrlPadded)
		reportPadded := remediationClusterReport([]resourcesresults.Result{resultPadded}, res)
		reportPadded.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
		reportPadded.Metadata.ContextMetadata.ClusterContextMetadata = nil
		reportPadded.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
		paddedPath := writeRemediationReport(t, dir, reportPadded, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0041",
			"report_path": paddedPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.False(t, resp.NotEvaluated)
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1, "whitespace-padded control ID must match targetControlID")
	})

	t.Run("control outside report scope signals not_evaluated", func(t *testing.T) {
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0050",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.Equal(t, "C-0050", resp.ControlID)
		assert.False(t, resp.AutoFixAvailable)
		assert.True(t, resp.NotEvaluated, "control not in report scope must signal not_evaluated")
		assert.Contains(t, resp.NotEvaluatedReason, "outside report scope")
		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources)
	})

	t.Run("control in scope with no failing resources", func(t *testing.T) {
		reportInScope := remediationClusterReport([]resourcesresults.Result{result}, res)
		reportInScope.SummaryDetails = cautilsSummaryWith(map[string][]string{"NSA": {"C-0041", "C-0050"}})
		inScopePath := writeRemediationReport(t, dir, reportInScope, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0050",
			"report_path": inScopePath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.Equal(t, "C-0050", resp.ControlID)
		assert.False(t, resp.AutoFixAvailable)
		assert.False(t, resp.NotEvaluated, "evaluated control with zero failures must not signal not_evaluated")
		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources)
		assert.Contains(t, toolResultText(t, callRes), `"failing_resources": []`)
	})

	t.Run("report with malformed scan coverage rejected", func(t *testing.T) {
		malformedPath := filepath.Join(dir, "malformed_cov.json")
		malformedJSON := `{"results": [], "scanCoverage": {"degraded": "not-a-bool"}}`
		require.NoError(t, os.WriteFile(malformedPath, []byte(malformedJSON), 0o600))
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": malformedPath,
		})
		require.NoError(t, err)
		assert.True(t, callRes.IsError)
		assert.Contains(t, toolResultText(t, callRes), "invalid scan coverage")
	})

	t.Run("unreadable report_path", func(t *testing.T) {
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": filepath.Join(dir, "non-existent.json"),
		})
		require.NoError(t, err)
		assert.True(t, callRes.IsError)
		assert.Contains(t, toolResultText(t, callRes), "cannot be read")
	})

	t.Run("invalid json in report_path", func(t *testing.T) {
		badPath := filepath.Join(dir, "corrupt.json")
		require.NoError(t, os.WriteFile(badPath, []byte("not-json"), 0o600))
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": badPath,
		})
		require.NoError(t, err)
		assert.True(t, callRes.IsError)
		assert.Contains(t, toolResultText(t, callRes), "not a Kubescape posture report JSON")
	})

	t.Run("report containing empty object rejected", func(t *testing.T) {
		emptyPath := filepath.Join(dir, "empty.json")
		require.NoError(t, os.WriteFile(emptyPath, []byte("{}"), 0o600))
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": emptyPath,
		})
		require.NoError(t, err)
		assert.True(t, callRes.IsError)
		assert.Contains(t, toolResultText(t, callRes), "not a Kubescape posture report JSON")
	})

	t.Run("report containing null rejected", func(t *testing.T) {
		nullPath := filepath.Join(dir, "null.json")
		require.NoError(t, os.WriteFile(nullPath, []byte("null"), 0o600))
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": nullPath,
		})
		require.NoError(t, err)
		assert.True(t, callRes.IsError)
		assert.Contains(t, toolResultText(t, callRes), "not a Kubescape posture report JSON")
	})

	t.Run("report containing unrelated object rejected", func(t *testing.T) {
		unrelatedPath := filepath.Join(dir, "unrelated.json")
		require.NoError(t, os.WriteFile(unrelatedPath, []byte(`{"message": "hello"}`), 0o600))
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": unrelatedPath,
		})
		require.NoError(t, err)
		assert.True(t, callRes.IsError)
		assert.Contains(t, toolResultText(t, callRes), "not a Kubescape posture report JSON")
	})

	t.Run("report containing empty results array is valid", func(t *testing.T) {
		validEmptyPath := filepath.Join(dir, "valid_empty.json")
		require.NoError(t, os.WriteFile(validEmptyPath, []byte(`{"results": []}`), 0o600))
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": validEmptyPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))
		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		assert.Equal(t, "C-0017", resp.ControlID)
		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources)
	})
}

func TestExplainControl_BasePathEnforcement(t *testing.T) {
	ks := newExplainTestServer(t)
	baseDir := t.TempDir()

	resInside := remediationClusterResource("Deployment", "nginx-inside", "default")
	resInside.Source = &reporthandling.Source{
		FileType:     reporthandling.SourceTypeYaml,
		RelativePath: "inside/deploy.yaml",
	}

	resOutside := remediationClusterResource("Deployment", "nginx-outside", "default")
	resOutside.Source = &reporthandling.Source{
		FileType:     reporthandling.SourceTypeYaml,
		RelativePath: "../outside/deploy.yaml",
	}

	rule := resourcesresults.ResourceAssociatedRule{
		Name:   "immutable-container-filesystem",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{FailedPath: "spec.containers[0].securityContext.readOnlyRootFilesystem"},
		},
	}
	ctrl := remediationFailedControl("C-0017", "Immutable container filesystem", rule)

	report := &reporthandlingv2.PostureReport{
		Results: []resourcesresults.Result{
			remediationClusterResult(resInside, ctrl),
			remediationClusterResult(resOutside, ctrl),
		},
		Resources: []reporthandling.Resource{*resInside, *resOutside},
	}
	reportPath := filepath.Join(baseDir, "report.json")
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(reportPath, reportBytes, 0o600))

	t.Run("filters out references escaping base_path and preserves inside references", func(t *testing.T) {
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": reportPath,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1, "escaping resource must be excluded")
		assert.Equal(t, "nginx-inside", (*resp.FailingResources)[0].Name)
		assert.Equal(t, "inside/deploy.yaml", (*resp.FailingResources)[0].FilePath)
		assert.Equal(t, 1, resp.ExcludedResources, "omission count must be reported when resources are excluded")
		assert.Contains(t, resp.Warning, "excluded because file references fall outside base_path")
	})

	t.Run("invalid non-existent base_path", func(t *testing.T) {
		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": reportPath,
			"base_path":   filepath.Join(baseDir, "does-not-exist"),
		})
		require.NoError(t, err)
		assert.True(t, callRes.IsError)
		assert.Contains(t, toolResultText(t, callRes), "cannot be resolved")
	})

	t.Run("resolves RelativePath against recorded source root when checking base_path", func(t *testing.T) {
		outsideDir := t.TempDir()
		resWithSourceRoot := remediationClusterResource("Deployment", "nginx-source-outside", "default")
		resWithSourceRoot.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         outsideDir,
			RelativePath: "deploy.yaml",
		}
		outsideReport := &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{
				remediationClusterResult(resWithSourceRoot, ctrl),
			},
			Resources: []reporthandling.Resource{*resWithSourceRoot},
		}
		outsideReportPath := filepath.Join(baseDir, "outside_root_report.json")
		b, err := json.Marshal(outsideReport)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(outsideReportPath, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": outsideReportPath,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources, "resource whose Source.Path is outside base_path must be excluded")
		assert.Equal(t, 1, resp.ExcludedResources, "omission count must be reported when all resources are excluded")
		assert.Contains(t, resp.Warning, "excluded because file references fall outside base_path")
	})

	t.Run("nil raw resource does not panic with base_path", func(t *testing.T) {
		nilResResult := resourcesresults.Result{
			ResourceID: "no-raw-resource-id",
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				ctrl,
			},
		}
		nilResReport := &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{nilResResult},
		}
		p := filepath.Join(baseDir, "nil_res_report.json")
		b, err := json.Marshal(nilResReport)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(p, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": p,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, "no-raw-resource-id", (*resp.FailingResources)[0].ResourceID)
	})

	t.Run("source with empty paths falls back to sourcePath for base_path check", func(t *testing.T) {
		objOutside := map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "nginx-sourcepath-outside",
				"namespace": "default",
			},
			"sourcePath": filepath.Join(t.TempDir(), "outside.yaml:1"),
		}
		resOutsideSourcePath := reporthandling.NewResource(objOutside)
		resOutsideSourcePath.ResourceID = resOutsideSourcePath.GetID()
		resOutsideSourcePath.Source = &reporthandling.Source{}

		objInside := map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "nginx-sourcepath-inside",
				"namespace": "default",
			},
			"sourcePath": filepath.Join(baseDir, "inside.yaml:1"),
		}
		resInsideSourcePath := reporthandling.NewResource(objInside)
		resInsideSourcePath.ResourceID = resInsideSourcePath.GetID()
		resInsideSourcePath.Source = &reporthandling.Source{}

		reportObj := &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{
				remediationClusterResult(resOutsideSourcePath, ctrl),
				remediationClusterResult(resInsideSourcePath, ctrl),
			},
			Resources: []reporthandling.Resource{*resOutsideSourcePath, *resInsideSourcePath},
		}
		p := filepath.Join(baseDir, "sourcepath_report.json")
		b, err := json.Marshal(reportObj)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(p, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": p,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, "nginx-sourcepath-inside", (*resp.FailingResources)[0].Name)
	})

	t.Run("relative path with symlink traversal escaping base_path is excluded", func(t *testing.T) {
		outsideDir := t.TempDir()
		outsideSymlink := filepath.Join(baseDir, "symlink-outside")
		require.NoError(t, os.Symlink(outsideDir, outsideSymlink))

		resSymlinkEscape := remediationClusterResource("Deployment", "nginx-symlink-escape", "default")
		resSymlinkEscape.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         baseDir,
			RelativePath: "symlink-outside/../victim.yaml",
		}

		symlinkReport := &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{
				remediationClusterResult(resSymlinkEscape, ctrl),
			},
			Resources: []reporthandling.Resource{*resSymlinkEscape},
		}
		p := filepath.Join(baseDir, "symlink_report.json")
		b, err := json.Marshal(symlinkReport)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(p, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": p,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources, "resource whose symlink path escapes base_path must be excluded")
	})

	t.Run("sourcePath file takes precedence over root Path when RelativePath is empty", func(t *testing.T) {
		objManifest := map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "nginx-sourcepath-file",
				"namespace": "default",
			},
			"sourcePath": "manifests/deploy.yaml:0",
		}
		resManifest := reporthandling.NewResource(objManifest)
		resManifest.ResourceID = resManifest.GetID()
		resManifest.Source = &reporthandling.Source{
			FileType: reporthandling.SourceTypeYaml,
			Path:     baseDir,
		}

		manifestReport := &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{
				remediationClusterResult(resManifest, ctrl),
			},
			Resources: []reporthandling.Resource{*resManifest},
		}
		p := filepath.Join(baseDir, "sourcepath_manifest_report.json")
		b, err := json.Marshal(manifestReport)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(p, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": p,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, "manifests/deploy.yaml", (*resp.FailingResources)[0].FilePath, "file_path must name the manifest, not the root directory")
	})

	t.Run("resolves relative references against report scan root before base_path", func(t *testing.T) {
		outsideDir := t.TempDir()
		objScanRoot := map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "nginx-scan-root",
				"namespace": "default",
			},
			"sourcePath": "deploy.yaml:0",
		}
		resScanRoot := reporthandling.NewResource(objScanRoot)
		resScanRoot.ResourceID = resScanRoot.GetID()
		resScanRoot.Source = &reporthandling.Source{
			FileType: reporthandling.SourceTypeYaml,
		}

		scanRootReport := &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ScanMetadata: reporthandlingv2.ScanMetadata{
					ScanningTarget: reporthandlingv2.Directory,
				},
				ContextMetadata: reporthandlingv2.ContextMetadata{
					DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
						BasePath: outsideDir,
					},
				},
			},
			Results: []resourcesresults.Result{
				remediationClusterResult(resScanRoot, ctrl),
			},
			Resources: []reporthandling.Resource{*resScanRoot},
		}
		p := filepath.Join(baseDir, "scan_root_outside_report.json")
		b, err := json.Marshal(scanRootReport)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(p, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": p,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources, "resource whose scan root is outside base_path must be excluded")
	})

	t.Run("preserves relative sub-roots under base_path", func(t *testing.T) {
		subDir := filepath.Join(baseDir, "apps", "web")
		require.NoError(t, os.MkdirAll(subDir, 0o755))
		resSub := remediationClusterResource("Deployment", "nginx-sub", "default")
		resSub.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         subDir,
			RelativePath: "deploy.yaml",
		}
		subReport := &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{
				remediationClusterResult(resSub, ctrl),
			},
			Resources: []reporthandling.Resource{*resSub},
		}
		subReportPath := filepath.Join(baseDir, "sub_report.json")
		b, err := json.Marshal(subReport)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(subReportPath, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": subReportPath,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, "apps/web/deploy.yaml", (*resp.FailingResources)[0].FilePath)
	})

	t.Run("keeps a sub-root whose name starts with dots under base_path", func(t *testing.T) {
		subDir := filepath.Join(baseDir, "..cache", "nested")
		require.NoError(t, os.MkdirAll(subDir, 0o755))
		resSub := remediationClusterResource("Deployment", "nginx-dots", "default")
		resSub.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         subDir,
			RelativePath: "deploy.yaml",
		}
		subReport := &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{
				remediationClusterResult(resSub, ctrl),
			},
			Resources: []reporthandling.Resource{*resSub},
		}
		subReportPath := filepath.Join(baseDir, "dots_report.json")
		b, err := json.Marshal(subReport)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(subReportPath, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": subReportPath,
			"base_path":   baseDir,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, "..cache/nested/deploy.yaml", (*resp.FailingResources)[0].FilePath)
	})

	t.Run("returns forward slashes without base_path too", func(t *testing.T) {
		// A directory scan records the path with the OS separator.
		resNative := remediationClusterResource("Deployment", "nginx-native", "default")
		resNative.Source = &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			RelativePath: filepath.Join("apps", "web", "deploy.yaml"),
		}
		nativeReport := &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{
				remediationClusterResult(resNative, ctrl),
			},
			Resources: []reporthandling.Resource{*resNative},
		}
		nativeReportPath := filepath.Join(baseDir, "native_report.json")
		b, err := json.Marshal(nativeReport)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(nativeReportPath, b, 0o600))

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": nativeReportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1)
		assert.Equal(t, "apps/web/deploy.yaml", (*resp.FailingResources)[0].FilePath)
	})
}

func TestExplainControl_WithPathScanContext(t *testing.T) {
	ks := newExplainTestServer(t)

	res := remediationClusterResource("Deployment", "nginx", "prod")
	rule := resourcesresults.ResourceAssociatedRule{
		Name:   "immutable-container-filesystem",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{
				FailedPath: "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem",
			},
		},
	}
	ctrl := remediationFailedControl("C-0017", "Immutable container filesystem", rule)
	result := remediationClusterResult(res, ctrl)
	report := remediationClusterReport([]resourcesresults.Result{result}, res)
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)

	orig := iacScanReportFn
	t.Cleanup(func() { iacScanReportFn = orig })
	iacScanReportFn = func(_ *KubescapeMcpserver, _ context.Context, path string, controlIDs []string) (*iacScanOutcome, error) {
		assert.Equal(t, "/manifest.yaml", path)
		assert.Equal(t, []string{"C-0017"}, controlIDs)
		return &iacScanOutcome{ReportJSON: reportBytes}, nil
	}

	callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
		"control_id": "C-0017",
		"path":       "/manifest.yaml",
	})
	require.NoError(t, err)
	assert.False(t, callRes.IsError, toolResultText(t, callRes))

	var resp explainControlResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

	assert.Equal(t, "C-0017", resp.ControlID)
	require.NotNil(t, resp.FailingResources)
	require.Len(t, *resp.FailingResources, 1)
	assert.Equal(t, "Deployment", (*resp.FailingResources)[0].Kind)
	assert.Equal(t, "nginx", (*resp.FailingResources)[0].Name)
	assert.Equal(t, "prod", (*resp.FailingResources)[0].Namespace)
	assert.Equal(t, []string{"spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem"}, (*resp.FailingResources)[0].FailedPaths)
	assert.False(t, resp.Degraded)
	assert.False(t, resp.NotEvaluated)
}

func TestExplainControl_IncompleteScanCoverage(t *testing.T) {
	ks := newExplainTestServer(t)

	report := &reporthandlingv2.PostureReport{Results: []resourcesresults.Result{}}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)

	orig := iacScanReportFn
	t.Cleanup(func() { iacScanReportFn = orig })

	t.Run("path scan degraded with control in not evaluated controls", func(t *testing.T) {
		iacScanReportFn = func(_ *KubescapeMcpserver, _ context.Context, path string, controlIDs []string) (*iacScanOutcome, error) {
			return &iacScanOutcome{
				ReportJSON: reportBytes,
				Degraded:   true,
				NotEvaluatedControls: []cautils.NotEvaluatedControl{
					{
						ControlID: "C-0017",
						Reason:    "OPA evaluation timed out",
					},
				},
			}, nil
		}

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id": "C-0017",
			"path":       "/manifest.yaml",
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.Equal(t, "C-0017", resp.ControlID)
		assert.True(t, resp.Degraded)
		assert.True(t, resp.NotEvaluated)
		assert.Equal(t, "OPA evaluation timed out", resp.NotEvaluatedReason)
		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources)
	})

	t.Run("report scan with ScanCoverage carrying not evaluated controls", func(t *testing.T) {
		dir := t.TempDir()
		cov := &cautils.ScanCoverage{
			Degraded: true,
			NotEvaluatedControls: []cautils.NotEvaluatedControl{
				{
					ControlID: "C-0017",
					Reason:    "OPA evaluation timed out",
				},
			},
		}
		path := writeRemediationReport(t, dir, report, cov)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": path,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		assert.Equal(t, "C-0017", resp.ControlID)
		assert.True(t, resp.Degraded)
		assert.True(t, resp.NotEvaluated)
		assert.Equal(t, "OPA evaluation timed out", resp.NotEvaluatedReason)
	})
}

func TestExplainControl_DeleteAndReviewPathsIncluded(t *testing.T) {
	ks := newExplainTestServer(t)
	dir := t.TempDir()

	res := remediationClusterResource("Deployment", "nginx", "default")
	rule := resourcesresults.ResourceAssociatedRule{
		Name:   "host-network",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{DeletePath: "spec.hostNetwork"},
			{ReviewPath: "spec.containers[0].env"},
		},
	}
	ctrl := remediationFailedControl("C-0041", "HostNetwork access", rule)
	result := remediationClusterResult(res, ctrl)
	report := remediationClusterReport([]resourcesresults.Result{result}, res)
	reportPath := writeRemediationReport(t, dir, report, nil)

	callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
		"control_id":  "C-0041",
		"report_path": reportPath,
	})
	require.NoError(t, err)
	assert.False(t, callRes.IsError, toolResultText(t, callRes))

	var resp explainControlResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

	require.NotNil(t, resp.FailingResources)
	require.Len(t, *resp.FailingResources, 1)
	assert.Equal(t, []string{"spec.containers[0].env", "spec.hostNetwork"}, (*resp.FailingResources)[0].FailedPaths)
	assert.False(t, resp.AutoFixAvailable, "fix removes fields from manifest files only")
}

func TestExplainControl_ExceptionAware(t *testing.T) {
	ks := newExplainTestServer(t)
	dir := t.TempDir()

	res := remediationClusterResource("Deployment", "nginx", "default")
	exceptedRule := resourcesresults.ResourceAssociatedRule{
		Name:   "rule-excepted",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{
				FailedPath: "spec.containers[0].securityContext.readOnlyRootFilesystem",
				FixPath:    armotypes.FixPath{Path: "spec.containers[0].securityContext.readOnlyRootFilesystem", Value: "true"},
			},
		},
		Exception: []armotypes.PostureExceptionPolicy{
			{
				PortalBase:      armotypes.PortalBase{Name: "nsa-exception"},
				Actions:         []armotypes.PostureExceptionPolicyActions{armotypes.Disable},
				PosturePolicies: []armotypes.PosturePolicy{{FrameworkName: "NSA", ControlID: "C-0017"}},
			},
		},
	}
	ctrl := remediationFailedControl("C-0017", "Immutable container filesystem", exceptedRule)
	result := remediationClusterResult(res, ctrl)
	report := remediationClusterReport([]resourcesresults.Result{result}, res)

	t.Run("excepted in only scanned framework is excluded", func(t *testing.T) {
		report.SummaryDetails = cautilsSummaryWith(map[string][]string{"NSA": {"C-0017"}})
		reportPath := writeRemediationReport(t, dir, report, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources, "fully excepted control must have no failing resources")
	})

	t.Run("excepted in one framework but failing in another remains failing", func(t *testing.T) {
		report.SummaryDetails = cautilsSummaryWith(map[string][]string{"NSA": {"C-0017"}, "MITRE": {"C-0017"}})
		reportPath := writeRemediationReport(t, dir, report, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		require.NotNil(t, resp.FailingResources)
		assert.Len(t, *resp.FailingResources, 1, "control still failing in MITRE must be included")
	})

	t.Run("excepted in framework is excluded when finding has non-canonical control ID", func(t *testing.T) {
		ctrlNonCanonical := remediationFailedControl("c-0017", "Immutable container filesystem", exceptedRule)
		resultNonCanonical := remediationClusterResult(res, ctrlNonCanonical)
		reportNonCanonical := remediationClusterReport([]resourcesresults.Result{resultNonCanonical}, res)
		reportNonCanonical.SummaryDetails = cautilsSummaryWith(map[string][]string{"NSA": {"C-0017"}})
		reportPath := writeRemediationReport(t, dir, reportNonCanonical, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources, "fully excepted control must have no failing resources even when finding has non-canonical control ID")
	})

	t.Run("excepted in framework is excluded when finding has unpadded control ID", func(t *testing.T) {
		ctrlUnpadded := remediationFailedControl("C-017", "Immutable container filesystem", exceptedRule)
		resultUnpadded := remediationClusterResult(res, ctrlUnpadded)
		reportUnpadded := remediationClusterReport([]resourcesresults.Result{resultUnpadded}, res)
		reportUnpadded.SummaryDetails = cautilsSummaryWith(map[string][]string{"NSA": {"C-0017"}})
		reportPath := writeRemediationReport(t, dir, reportUnpadded, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources, "fully excepted control must have no failing resources even when finding has unpadded control ID")
	})

	t.Run("FailedRules applies framework exceptions when finding has unpadded control ID", func(t *testing.T) {
		failingRule := resourcesresults.ResourceAssociatedRule{
			Name:   "rule-still-failing",
			Status: apis.StatusFailed,
			Paths: []armotypes.PosturePaths{
				{
					FailedPath: "spec.containers[0].securityContext.privileged",
				},
			},
		}
		ctrlMultiRule := remediationFailedControl("C-017", "Immutable container filesystem", exceptedRule, failingRule)
		resultMultiRule := remediationClusterResult(res, ctrlMultiRule)
		reportMultiRule := remediationClusterReport([]resourcesresults.Result{resultMultiRule}, res)
		reportMultiRule.SummaryDetails = cautilsSummaryWith(map[string][]string{"NSA": {"C-0017"}})
		reportPath := writeRemediationReport(t, dir, reportMultiRule, nil)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0017",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		assert.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

		require.NotNil(t, resp.FailingResources)
		require.Len(t, *resp.FailingResources, 1, "resource must be failing due to non-excepted rule")
		assert.Equal(t, []string{"spec.containers[0].securityContext.privileged"}, (*resp.FailingResources)[0].FailedPaths, "excepted rule path must be excluded by FailedRules even with unpadded control ID")
	})
}

func TestCanonicalControlIDFromSummary(t *testing.T) {
	summary := &reportsummary.SummaryDetails{
		Controls: reportsummary.ControlSummaries{
			"C-0017": reportsummary.ControlSummary{ControlID: "C-0017"},
		},
		Frameworks: []reportsummary.FrameworkSummary{
			{
				Name: "NSA",
				Controls: reportsummary.ControlSummaries{
					"C-0041": reportsummary.ControlSummary{ControlID: "C-0041"},
				},
			},
		},
	}

	assert.Equal(t, "C-0017", canonicalControlIDFromSummary(summary, "c-0017"))
	assert.Equal(t, "C-0017", canonicalControlIDFromSummary(summary, "C-017"))
	assert.Equal(t, "C-0017", canonicalControlIDFromSummary(summary, "C-0017"))
	assert.Equal(t, "C-0041", canonicalControlIDFromSummary(summary, "c-0041"))
	assert.Equal(t, "C-0041", canonicalControlIDFromSummary(summary, "C-041"))
	assert.Equal(t, "C-9999", canonicalControlIDFromSummary(summary, "C-9999"))
	assert.Equal(t, "C-0017", canonicalControlIDFromSummary(nil, "C-0017"))
}

func TestExplainScanKey_DistinctFromVerifyScanKey(t *testing.T) {
	explainKey := explainScanKey("/path/manifest.yaml", "C-0017")
	verifyKey := verifyScanKey("/path/manifest.yaml", []string{"C-0017"})

	assert.NotEqual(t, explainKey, verifyKey)
	assert.Contains(t, explainKey, "explain_control:")
	assert.Contains(t, verifyKey, "verify_remediation:")

	keyRev1 := explainScanKey("/path/manifest.yaml", "C-0017", "rev1")
	keyRev2 := explainScanKey("/path/manifest.yaml", "C-0017", "rev2")
	assert.NotEqual(t, keyRev1, keyRev2, "different revisions must yield distinct scan keys")
	assert.Equal(t, keyRev1, explainScanKey("/path/manifest.yaml", "C-0017", "rev1"), "same revision must yield identical key")
}

func TestExplainControl_InvalidFixPathNotReportedAsAutoFix(t *testing.T) {
	ks := newExplainTestServer(t)
	dir := t.TempDir()

	res := remediationClusterResource("Deployment", "nginx", "default")
	res.GetObject()["sourcePath"] = "deploy.yaml:0"
	res.IMetadata = nil
	res.ResourceID = res.GetID()
	res.Source = &reporthandling.Source{
		FileType:     reporthandling.SourceTypeYaml,
		Path:         dir,
		RelativePath: "deploy.yaml",
	}
	rule := resourcesresults.ResourceAssociatedRule{
		Name:   "host-network",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{
				FailedPath: "spec.hostNetwork",
				FixPath:    armotypes.FixPath{Path: "spec..hostNetwork", Value: "false"}, // invalid syntax
			},
		},
	}
	ctrl := remediationFailedControl("C-0041", "HostNetwork access", rule)
	result := remediationClusterResult(res, ctrl)
	report := remediationClusterReport([]resourcesresults.Result{result}, res)
	report.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
	report.Metadata.ContextMetadata.ClusterContextMetadata = nil
	report.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
	reportPath := writeRemediationReport(t, dir, report, nil)

	callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
		"control_id":  "C-0041",
		"report_path": reportPath,
	})
	require.NoError(t, err)
	assert.False(t, callRes.IsError, toolResultText(t, callRes))

	var resp explainControlResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

	assert.False(t, resp.AutoFixAvailable, "invalid fix path must not report auto_fix_available")

	// Ensure valid syntax on the same fixture enables auto-fix, proving syntax check was the decider.
	ruleValid := resourcesresults.ResourceAssociatedRule{
		Name:   "host-network",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{
				FailedPath: "spec.hostNetwork",
				FixPath:    armotypes.FixPath{Path: "spec.hostNetwork", Value: "false"},
			},
		},
	}
	ctrlValid := remediationFailedControl("C-0041", "HostNetwork access", ruleValid)
	resultValid := remediationClusterResult(res, ctrlValid)
	reportValid := remediationClusterReport([]resourcesresults.Result{resultValid}, res)
	reportValid.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
	reportValid.Metadata.ContextMetadata.ClusterContextMetadata = nil
	reportValid.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
	validReportPath := writeRemediationReport(t, dir, reportValid, nil)

	callResValid, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
		"control_id":  "C-0041",
		"report_path": validReportPath,
	})
	require.NoError(t, err)
	assert.False(t, callResValid.IsError, toolResultText(t, callResValid))

	var respValid explainControlResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callResValid)), &respValid))
	assert.True(t, respValid.AutoFixAvailable, "valid fix path on eligible YAML resource must report auto_fix_available")
}

func TestExplainControl_PosturePathsResourceIDFiltering(t *testing.T) {
	ks := newExplainTestServer(t)
	dir := t.TempDir()

	res := remediationClusterResource("Deployment", "nginx", "default")
	res.GetObject()["sourcePath"] = "deploy.yaml:0"
	res.IMetadata = nil
	res.ResourceID = res.GetID()
	res.Source = &reporthandling.Source{
		FileType:     reporthandling.SourceTypeYaml,
		Path:         dir,
		RelativePath: "deploy.yaml",
	}
	resID := res.GetID()

	rule := resourcesresults.ResourceAssociatedRule{
		Name:   "host-network",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{
				ResourceID: "other-resource-id",
				FailedPath: "spec.otherResourcePath",
				FixPath:    armotypes.FixPath{Path: "spec.hostNetwork", Value: "true"},
			},
			{
				ResourceID: resID,
				FailedPath: "spec.matchingResourcePath",
			},
		},
	}
	ctrl := remediationFailedControl("C-0041", "HostNetwork access", rule)
	result := remediationClusterResult(res, ctrl)
	report := remediationClusterReport([]resourcesresults.Result{result}, res)
	report.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
	report.Metadata.ContextMetadata.ClusterContextMetadata = nil
	report.Metadata.ContextMetadata.DirectoryContextMetadata = &reporthandlingv2.DirectoryContextMetadata{BasePath: dir}
	reportPath := writeRemediationReport(t, dir, report, nil)

	callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
		"control_id":  "C-0041",
		"report_path": reportPath,
	})
	require.NoError(t, err)
	assert.False(t, callRes.IsError, toolResultText(t, callRes))

	var resp explainControlResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))

	require.NotNil(t, resp.FailingResources)
	require.Len(t, *resp.FailingResources, 1)
	assert.Equal(t, []string{"spec.matchingResourcePath"}, (*resp.FailingResources)[0].FailedPaths, "paths belonging to other resources must not be attributed to this entry")
	assert.False(t, resp.AutoFixAvailable, "fix path belonging to other resource must not trigger auto_fix_available for this resource")
}

func TestNormalizeFailedPath(t *testing.T) {
	assert.Equal(t, "spec.securityContext.runAsNonRoot", normalizeFailedPath("spec.securityContext.runAsNonRoot=true"))
	assert.Equal(t, `spec.options."a=b"`, normalizeFailedPath(`spec.options."a=b"`))
	assert.Equal(t, `spec.options."a=b"`, normalizeFailedPath(`spec.options."a=b"=true`))
	assert.Equal(t, `spec.options."a=b"`, normalizeFailedPath(`spec.options."a=b"=false`))
	assert.Equal(t, `metadata.annotations."app.kubernetes.io/name"`, normalizeFailedPath(`metadata.annotations."app.kubernetes.io/name"`))
	assert.Equal(t, `metadata.annotations."foo=bar"`, normalizeFailedPath(`metadata.annotations."foo=bar"=val`))
	assert.Equal(t, "spec.containers[0].name", normalizeFailedPath("spec.containers[0].name"))
}

func TestExplainControl_PreservesDistinctPaddedCatalogControlIDs(t *testing.T) {
	dir := t.TempDir()
	catalogPath := filepath.Join(dir, "dual-catalog.json")
	catalog := reporthandling.Framework{
		PortalBase: armotypes.PortalBase{Name: "custom-catalog"},
		Controls: []reporthandling.Control{
			{
				PortalBase:  armotypes.PortalBase{Name: "Control 013"},
				ControlID:   "C-013",
				Description: "Custom 3-digit padded control",
			},
			{
				PortalBase:  armotypes.PortalBase{Name: "Control 0013"},
				ControlID:   "C-0013",
				Description: "Standard 4-digit padded control",
			},
		},
	}
	rawCatalog, err := json.Marshal(catalog)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(catalogPath, rawCatalog, 0o600))

	ks := &KubescapeMcpserver{
		workspaceDir: dir,
		policyGetter: getter.NewLoadPolicy([]string{catalogPath}),
	}

	res013 := remediationClusterResource("Deployment", "fail-013", "default")
	res0013 := remediationClusterResource("Deployment", "fail-0013", "default")

	failedCtrl := func(id, failedPath string) resourcesresults.ResourceAssociatedControl {
		return resourcesresults.ResourceAssociatedControl{
			ControlID: id,
			Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{
					Name:   "rule-" + id,
					Status: apis.StatusFailed,
					Paths:  []armotypes.PosturePaths{{FailedPath: failedPath}},
				},
			},
		}
	}

	t.Run("C-013 outside report scope does not inherit C-0013 failures or not-evaluated status", func(t *testing.T) {
		report := remediationClusterReport(
			[]resourcesresults.Result{remediationClusterResult(res0013, failedCtrl("C-0013", "spec.from0013"))},
			res0013,
		)
		report.SummaryDetails.Controls = map[string]reportsummary.ControlSummary{
			"C-0013": {ControlID: "C-0013"},
		}
		cov := &cautils.ScanCoverage{
			NotEvaluatedControls: []cautils.NotEvaluatedControl{
				{ControlID: "C-0013", Reason: "c0013_not_evaluated"},
			},
		}
		reportPath := writeRemediationReport(t, dir, report, cov)

		callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-013",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		require.False(t, callRes.IsError, toolResultText(t, callRes))

		var resp explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
		assert.Equal(t, "C-013", resp.ControlID)
		assert.True(t, resp.NotEvaluated)
		assert.Equal(t, "control 'C-013' is outside report scope", resp.NotEvaluatedReason)
		require.NotNil(t, resp.FailingResources)
		assert.Empty(t, *resp.FailingResources)
	})

	t.Run("C-013 and C-0013 failing in same report return only their own failing resources", func(t *testing.T) {
		report := &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Cluster},
			},
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: map[string]reportsummary.ControlSummary{
					"C-013":  {ControlID: "C-013"},
					"C-0013": {ControlID: "C-0013"},
				},
			},
			Results: []resourcesresults.Result{
				remediationClusterResult(res013, failedCtrl("C-013", "spec.from013")),
				remediationClusterResult(res0013, failedCtrl("C-0013", "spec.from0013")),
			},
			Resources: []reporthandling.Resource{*res013, *res0013},
		}
		reportPath := writeRemediationReport(t, dir, report, nil)

		call013, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-013",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		require.False(t, call013.IsError, toolResultText(t, call013))
		var resp013 explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, call013)), &resp013))
		assert.Equal(t, "C-013", resp013.ControlID)
		require.NotNil(t, resp013.FailingResources)
		require.Len(t, *resp013.FailingResources, 1)
		assert.Equal(t, "fail-013", (*resp013.FailingResources)[0].Name)
		assert.Equal(t, []string{"spec.from013"}, (*resp013.FailingResources)[0].FailedPaths)

		call0013, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
			"control_id":  "C-0013",
			"report_path": reportPath,
		})
		require.NoError(t, err)
		require.False(t, call0013.IsError, toolResultText(t, call0013))
		var resp0013 explainControlResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, call0013)), &resp0013))
		assert.Equal(t, "C-0013", resp0013.ControlID)
		require.NotNil(t, resp0013.FailingResources)
		require.Len(t, *resp0013.FailingResources, 1)
		assert.Equal(t, "fail-0013", (*resp0013.FailingResources)[0].Name)
		assert.Equal(t, []string{"spec.from0013"}, (*resp0013.FailingResources)[0].FailedPaths)
	})

	t.Run("framework-scoped exception on C-013 in NSA is preserved when C-0013 is in MITRE", func(t *testing.T) {
		exceptedRule013 := resourcesresults.ResourceAssociatedRule{
			Name:   "rule-excepted-013",
			Status: apis.StatusFailed,
			Paths: []armotypes.PosturePaths{
				{FailedPath: "spec.excepted013"},
			},
			Exception: []armotypes.PostureExceptionPolicy{
				{
					PortalBase:      armotypes.PortalBase{Name: "nsa-013-exception"},
					Actions:         []armotypes.PostureExceptionPolicyActions{armotypes.Disable},
					PosturePolicies: []armotypes.PosturePolicy{{FrameworkName: "NSA", ControlID: "C-013"}},
				},
			},
		}
		failingRule013 := resourcesresults.ResourceAssociatedRule{
			Name:   "rule-failing-013",
			Status: apis.StatusFailed,
			Paths: []armotypes.PosturePaths{
				{FailedPath: "spec.stillFailing013"},
			},
		}
		ctrlExceptedOnly := remediationFailedControl("C-013", "Control 013", exceptedRule013)
		ctrlMixed := remediationFailedControl("C-013", "Control 013", exceptedRule013, failingRule013)
		ctrl0013 := failedCtrl("C-0013", "spec.from0013")

		summary := cautilsSummaryWith(map[string][]string{
			"NSA":   {"C-013"},
			"MITRE": {"C-0013"},
		})

		reportExcepted := &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Cluster},
			},
			SummaryDetails: summary,
			Results: []resourcesresults.Result{
				remediationClusterResult(res013, ctrlExceptedOnly),
				remediationClusterResult(res0013, ctrl0013),
			},
			Resources: []reporthandling.Resource{*res013, *res0013},
		}
		exceptedDir := filepath.Join(dir, "excepted")
		mixedDir := filepath.Join(dir, "mixed")
		require.NoError(t, os.MkdirAll(exceptedDir, 0o755))
		require.NoError(t, os.MkdirAll(mixedDir, 0o755))
		exceptedPath := writeRemediationReport(t, exceptedDir, reportExcepted, nil)

		reportMixed := &reporthandlingv2.PostureReport{
			Metadata: reporthandlingv2.Metadata{
				ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Cluster},
			},
			SummaryDetails: summary,
			Results: []resourcesresults.Result{
				remediationClusterResult(res013, ctrlMixed),
				remediationClusterResult(res0013, ctrl0013),
			},
			Resources: []reporthandling.Resource{*res013, *res0013},
		}
		mixedPath := writeRemediationReport(t, mixedDir, reportMixed, nil)

		// Repeat across iterations so Go's randomized map order cannot hide a
		// fallback lookup that rewrites C-013 to C-0013.
		for range 10 {
			callExcepted, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
				"control_id":  "C-013",
				"report_path": exceptedPath,
			})
			require.NoError(t, err)
			require.False(t, callExcepted.IsError, toolResultText(t, callExcepted))
			var respExcepted explainControlResponse
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callExcepted)), &respExcepted))
			require.NotNil(t, respExcepted.FailingResources)
			assert.Empty(t, *respExcepted.FailingResources, "NSA-scoped exception on C-013 must exclude fully excepted resource")

			callMixed, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
				"control_id":  "C-013",
				"report_path": mixedPath,
			})
			require.NoError(t, err)
			require.False(t, callMixed.IsError, toolResultText(t, callMixed))
			var respMixed explainControlResponse
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callMixed)), &respMixed))
			require.NotNil(t, respMixed.FailingResources)
			require.Len(t, *respMixed.FailingResources, 1)
			assert.Equal(t, "fail-013", (*respMixed.FailingResources)[0].Name)
			assert.Equal(t, []string{"spec.stillFailing013"}, (*respMixed.FailingResources)[0].FailedPaths, "NSA-excepted path must be filtered out while non-excepted path remains")
		}
	})
}

func TestGetFilePathAndIndex(t *testing.T) {
	path, idx, err := getFilePathAndIndex("deploy.yaml:0")
	require.NoError(t, err)
	assert.Equal(t, "deploy.yaml", path)
	assert.Equal(t, 0, idx)

	for _, invalid := range []string{"deploy.yaml:-1", "deploy.yaml:+0", "deploy.yaml:", "deploy.yaml"} {
		_, _, err := getFilePathAndIndex(invalid)
		require.Error(t, err, "expected error for %q", invalid)
	}
}

func TestExtractFailingResources_SourcePathDocumentIndex(t *testing.T) {
	cases := []struct {
		name       string
		sourcePath string
		wantFile   string
	}{
		{name: "unsigned index stripped", sourcePath: "deploy.yaml:0", wantFile: "deploy.yaml"},
		{name: "plus sign index preserved", sourcePath: "deploy.yaml:+0", wantFile: "deploy.yaml:+0"},
		{name: "negative index preserved", sourcePath: "deploy.yaml:-1", wantFile: "deploy.yaml:-1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := &reporthandlingv2.PostureReport{
				Results: []resourcesresults.Result{
					{
						ResourceID: "res-1",
						RawResource: &reporthandling.Resource{
							ResourceID: "res-1",
							Object: map[string]interface{}{
								"kind":       "Deployment",
								"metadata":   map[string]interface{}{"name": "app", "namespace": "default"},
								"sourcePath": tc.sourcePath,
							},
						},
						AssociatedControls: []resourcesresults.ResourceAssociatedControl{
							{
								ControlID: "C-0001",
								ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
									{Name: "rule-1", Status: apis.StatusFailed},
								},
							},
						},
					},
				},
			}

			got, _, _ := extractFailingResources(report, "C-0001", "")
			require.Len(t, got, 1)
			assert.Equal(t, tc.wantFile, got[0].FilePath)
		})
	}
}

// A report written on another OS records that OS's path separators. Use the
// slash form only when the path as written does not exist under the recorded
// root and the slash form does, so POSIX file names containing literal
// backslashes keep resolving.
func TestExtractFailingResources_CrossOSPathSeparators(t *testing.T) {
	reportWith := func(source *reporthandling.Source, sourcePath string) *reporthandlingv2.PostureReport {
		return &reporthandlingv2.PostureReport{
			Results: []resourcesresults.Result{
				{
					ResourceID: "res-1",
					RawResource: &reporthandling.Resource{
						ResourceID: "res-1",
						Object: map[string]interface{}{
							"kind":       "Deployment",
							"metadata":   map[string]interface{}{"name": "app", "namespace": "default"},
							"sourcePath": sourcePath,
						},
						Source: source,
					},
					AssociatedControls: []resourcesresults.ResourceAssociatedControl{
						{
							ControlID: "C-0001",
							ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
								{Name: "rule-1", Status: apis.StatusFailed},
							},
						},
					},
				},
			},
		}
	}

	t.Run("RelativePath", func(t *testing.T) {
		report := reportWith(&reporthandling.Source{FileType: reporthandling.SourceTypeYaml, RelativePath: `apps\web\deploy.yaml`}, "")
		got, _, _ := extractFailingResources(report, "C-0001", "")
		require.Len(t, got, 1)
		assert.Equal(t, "apps/web/deploy.yaml", got[0].FilePath)
	})

	t.Run("sourcePath", func(t *testing.T) {
		report := reportWith(nil, `apps\web\deploy.yaml:0`)
		got, _, _ := extractFailingResources(report, "C-0001", "")
		require.Len(t, got, 1)
		assert.Equal(t, "apps/web/deploy.yaml", got[0].FilePath)
	})

	t.Run("source root", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "apps", "web"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "apps", "web", "deploy.yaml"), []byte("kind: Deployment\n"), 0o600))
		report := reportWith(&reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         dir,
			RelativePath: `apps\web\deploy.yaml`,
		}, "")
		for _, tc := range []struct {
			name     string
			basePath string
		}{
			{name: "without base_path"},
			{name: "with base_path", basePath: dir},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, _, _ := extractFailingResources(report, "C-0001", tc.basePath)
				require.Len(t, got, 1)
				assert.Equal(t, "apps/web/deploy.yaml", got[0].FilePath)
			})
		}
	})

	t.Run("keeps POSIX file name with literal backslash", func(t *testing.T) {
		if filepath.Separator == '\\' {
			t.Skip("backslash is a path separator on Windows")
		}
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, `a\b.yaml`), []byte("kind: Deployment\n"), 0o600))
		report := reportWith(&reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         dir,
			RelativePath: `a\b.yaml`,
		}, "")
		for _, tc := range []struct {
			name     string
			basePath string
		}{
			{name: "without base_path"},
			{name: "with base_path", basePath: dir},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, _, _ := extractFailingResources(report, "C-0001", tc.basePath)
				require.Len(t, got, 1)
				assert.Equal(t, `a\b.yaml`, got[0].FilePath)
			})
		}
	})
}

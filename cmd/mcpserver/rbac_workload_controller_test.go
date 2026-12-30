package mcpserver

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
)

func TestAnalyzeRBACEscalationPaths_DescriptionCoversWorkloadControllers(t *testing.T) {
	ksServer := newRBACEscalationTestServer(t)

	resp := ksServer.s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	raw, err := json.Marshal(resp)
	require.NoError(t, err)
	var parsed struct {
		Result struct {
			Tools []mcp.Tool `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &parsed))

	var description string
	for _, tool := range parsed.Result.Tools {
		if tool.Name == "analyze_rbac_escalation_paths" {
			description = tool.Description
		}
	}
	require.NotEmpty(t, description, "analyze_rbac_escalation_paths must be registered")
	require.Contains(t, description, "Deployment")
	require.Contains(t, description, "CronJob")
}

func TestAnalyzeRBACEscalationPaths_DeploymentPatchReportsNamedObjectsOnly(t *testing.T) {
	attacker := unstructuredServiceAccount("prod", "attacker")
	target := unstructuredServiceAccount("prod", "target")
	patcher := unstructuredClusterRole("patcher", unstructuredPolicyRule([]string{"apps"}, []string{"deployments"}, []string{"patch"}, []string{"web"}))
	crb := unstructuredClusterRoleBinding("crb", "patcher", "prod", "attacker")
	ksServer := newRBACEscalationTestServer(t, attacker, target, patcher, crb)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
		"subject_kind": "ServiceAccount",
		"namespace":    "prod",
		"name":         "attacker",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	reached := parsed["reached"].([]any)
	require.Len(t, reached, 1)
	entry := reached[0].(map[string]any)
	require.Equal(t, "ServiceAccount prod/target", entry["subject"])
	hop := entry["path"].([]any)[0].(map[string]any)
	require.Equal(t, "assign-serviceaccount", hop["primitive"])
	require.Contains(t, hop["detail"], "patch apps/deployments (named objects only)")
}

// A ClusterRole that grants create and patch on one named Pod or Job can still
// create it through server-side apply, so the tool reports the subject reaching
// a ServiceAccount in that namespace, and says how.
func TestAnalyzeRBACEscalationPaths_ApplyCreatedWorkloadReachesServiceAccount(t *testing.T) {
	for _, tt := range []struct {
		name     string
		apiGroup string
		resource string
		objName  string
		want     string
	}{
		{name: "pod", apiGroup: "", resource: "pods", objName: "debug-shell", want: "create pods through server-side apply (named objects only)"},
		{name: "job", apiGroup: "batch", resource: "jobs", objName: "migrate", want: "create batch/jobs through server-side apply (named objects only)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			attacker := unstructuredServiceAccount("prod", "attacker")
			target := unstructuredServiceAccount("prod", "target")
			applier := unstructuredClusterRole("applier", unstructuredPolicyRule(
				[]string{tt.apiGroup}, []string{tt.resource}, []string{"create", "patch"}, []string{tt.objName},
			))
			crb := unstructuredClusterRoleBinding("crb", "applier", "prod", "attacker")
			ksServer := newRBACEscalationTestServer(t, attacker, target, applier, crb)

			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
				"subject_kind": "ServiceAccount",
				"namespace":    "prod",
				"name":         "attacker",
			}))
			require.False(t, result.IsError)

			var parsed map[string]any
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
			reached, ok := parsed["reached"].([]any)
			require.True(t, ok, "no reached list in %v", parsed)
			require.Len(t, reached, 1)
			entry := reached[0].(map[string]any)
			require.Equal(t, "ServiceAccount prod/target", entry["subject"])
			hop := entry["path"].([]any)[0].(map[string]any)
			require.Equal(t, "assign-serviceaccount", hop["primitive"])
			require.Contains(t, hop["detail"], tt.want)
		})
	}
}

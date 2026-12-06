package mcpserver

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// A ClusterRoleBinding that does not exist yet can be created with
// server-side apply, which is authorized as create and patch on the binding's
// name. bind on a */*/* ClusterRole plus that named pair is cluster-admin.
func TestAnalyzeRBACEscalationPaths_BindThroughAppliedClusterRoleBinding(t *testing.T) {
	for _, tt := range []struct {
		name      string
		createFor []string
		patchFor  []string
		wantAdmin bool
	}{
		{name: "create and patch name the same binding", createFor: []string{"ops-admin"}, patchFor: []string{"ops-admin"}, wantAdmin: true},
		{name: "patch on every binding", createFor: []string{"ops-admin"}, patchFor: nil, wantAdmin: true},
		{name: "create and patch name different bindings", createFor: []string{"ops-admin"}, patchFor: []string{"other"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			adminRole := unstructuredClusterRole("cluster-admin-ish", unstructuredPolicyRule([]string{"*"}, []string{"*"}, []string{"*"}, nil))
			binder := unstructuredClusterRole("binder",
				unstructuredPolicyRule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, []string{"cluster-admin-ish"}),
				unstructuredPolicyRule([]string{"rbac.authorization.k8s.io"}, []string{"clusterrolebindings"}, []string{"create"}, tt.createFor),
				unstructuredPolicyRule([]string{"rbac.authorization.k8s.io"}, []string{"clusterrolebindings"}, []string{"patch"}, tt.patchFor),
			)
			ksServer := newRBACEscalationTestServer(t,
				unstructuredServiceAccount("prod", "attacker"), adminRole, binder,
				unstructuredClusterRoleBinding("crb", "binder", "prod", "attacker"),
			)

			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
				"subject_kind": "ServiceAccount",
				"namespace":    "prod",
				"name":         "attacker",
			}))
			require.False(t, result.IsError)

			var parsed map[string]any
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
			require.Equal(t, tt.wantAdmin, parsed["cluster_admin_equivalent"], "result: %v", parsed)
		})
	}
}

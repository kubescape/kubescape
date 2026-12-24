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
		{name: "the name belongs to a binding to another role", createFor: []string{"crb"}, patchFor: []string{"crb"}},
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

// Binding bridge uses the only name, so binding cluster-admin-ish after it is
// neither confirmed nor ruled out. The answer has to say that.
func TestAnalyzeRBACEscalationPaths_ReportsAnUndecidedVerdict(t *testing.T) {
	rbacRule := func(resource string, verbs, names []string) map[string]any {
		return unstructuredPolicyRule([]string{"rbac.authorization.k8s.io"}, []string{resource}, verbs, names)
	}
	for _, names := range [][]string{{"ops"}, {"ops", "more"}} {
		ksServer := newRBACEscalationTestServer(t,
			unstructuredServiceAccount("prod", "attacker"),
			unstructuredClusterRole("cluster-admin-ish", unstructuredPolicyRule([]string{"*"}, []string{"*"}, []string{"*"}, nil)),
			unstructuredClusterRole("bridge", rbacRule("clusterroles", []string{"bind"}, []string{"cluster-admin-ish"})),
			unstructuredClusterRole("binder",
				rbacRule("clusterroles", []string{"bind"}, []string{"bridge"}),
				rbacRule("clusterrolebindings", []string{"create", "patch"}, names)),
			unstructuredClusterRoleBinding("crb", "binder", "prod", "attacker"),
		)
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
			"subject_kind": "ServiceAccount", "namespace": "prod", "name": "attacker",
		}))
		require.False(t, result.IsError)
		var parsed map[string]any
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
		decided := len(names) == 2
		require.Equal(t, decided, parsed["cluster_admin_equivalent"], "result: %v", parsed)
		if decided {
			require.NotContains(t, parsed, "undecided")
		} else {
			require.Contains(t, parsed["undecided"], "not a confirmed negative")
		}
	}
}

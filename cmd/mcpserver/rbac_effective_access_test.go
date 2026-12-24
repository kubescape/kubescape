package mcpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func unstructuredRoleBindingWithSubjects(namespace, name, roleKind, roleName string, subjects ...map[string]any) *unstructured.Unstructured {
	subjList := make([]any, len(subjects))
	for i, s := range subjects {
		subjList[i] = s
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"namespace": namespace, "name": name},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     roleKind,
			"name":     roleName,
		},
		"subjects": subjList,
	}}
}

func TestAnalyzeRBACEscalationPaths_IncludesEvidenceBackedEffectiveAccess(t *testing.T) {
	ksServer := newRBACEscalationTestServer(t,
		unstructuredServiceAccount("prod", "api"),
		unstructuredRole("prod", "pod-reader", unstructuredPolicyRule([]string{""}, []string{"pods"}, []string{"get", "list"}, nil)),
		unstructuredClusterRole("ns-edit", unstructuredPolicyRule([]string{"*"}, []string{"*"}, []string{"*"}, nil)),
		unstructuredClusterRole("auth-reader", unstructuredPolicyRule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
		unstructuredRoleBindingWithSubjects("prod", "rb-pods", "Role", "pod-reader", map[string]any{"kind": "ServiceAccount", "namespace": "prod", "name": "api"}),
		unstructuredRoleBindingWithSubjects("prod", "rb-edit", "ClusterRole", "ns-edit", map[string]any{"kind": "ServiceAccount", "namespace": "prod", "name": "api"}),
		unstructuredRoleBindingWithSubjects("prod", "rb-missing", "Role", "deleted-role", map[string]any{"kind": "ServiceAccount", "namespace": "prod", "name": "api"}),
		func() *unstructured.Unstructured {
			crb := unstructuredClusterRoleBinding("crb-auth", "auth-reader", "", "")
			crb.Object["subjects"] = []any{map[string]any{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": "system:authenticated"}}
			return crb
		}(),
	)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
		"subject_kind": "ServiceAccount",
		"namespace":    "prod",
		"name":         "api",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))

	ea, ok := parsed["effective_access"].(map[string]any)
	require.True(t, ok, "response must include effective_access")
	require.Equal(t, "ServiceAccount prod/api", ea["subject"])
	require.Equal(t, float64(4), ea["total_grants"])
	require.Equal(t, float64(4), ea["returned_grants"])
	require.Equal(t, false, ea["grants_truncated"])
	require.Equal(t, float64(1), ea["unresolved_count"])
	require.Equal(t, float64(3), ea["total_permissions"])

	grants := ea["grants"].([]any)
	byBinding := map[string]map[string]any{}
	for _, raw := range grants {
		g := raw.(map[string]any)
		b := g["binding"].(map[string]any)
		byBinding[b["name"].(string)] = g
	}

	// RoleBinding -> ClusterRole stays namespace-scoped.
	editGrant := byBinding["rb-edit"]
	require.Equal(t, "namespace", editGrant["scope_kind"])
	require.Equal(t, "prod", editGrant["scope"])
	require.Equal(t, "direct", editGrant["grant_source"])
	require.Equal(t, true, editGrant["resolved"])

	// Unresolved role ref is surfaced without fabricated permissions.
	missingGrant := byBinding["rb-missing"]
	require.Equal(t, false, missingGrant["resolved"])
	require.Equal(t, "unresolved", missingGrant["resolution_status"])
	require.Empty(t, missingGrant["rules"])

	// Implicit group grant is distinguished from direct grants.
	authGrant := byBinding["crb-auth"]
	require.Equal(t, "cluster", authGrant["scope_kind"])
	require.Equal(t, "cluster-wide", authGrant["scope"])
	require.Equal(t, "group", authGrant["grant_source"])
	matched := authGrant["matched_subjects"].([]any)[0].(map[string]any)
	require.Equal(t, true, matched["implicit_group"])
}

func TestBuildEffectiveAccessSummary_TruncatesLargeResults(t *testing.T) {
	var res rbacgraph.EffectiveAccessResult
	res.Subject = rbacgraph.Subject{Kind: rbacgraph.KindUser, Name: "alice"}
	for i := 0; i < maxEffectiveAccessGrants+5; i++ {
		res.Grants = append(res.Grants, rbacgraph.EffectiveAccessGrant{
			Binding:          rbacgraph.ObjectRef{Kind: "ClusterRoleBinding", Name: fmt.Sprintf("crb-%03d", i)},
			RoleRef:          rbacgraph.RoleTarget{Kind: "ClusterRole", Name: "r"},
			ScopeKind:        rbacgraph.ScopeCluster,
			GrantSource:      rbacgraph.GrantSourceDirect,
			Resolved:         true,
			ResolutionStatus: rbacgraph.ResolutionResolved,
		})
	}
	var ev []rbacgraph.PermissionEvidence
	for i := 0; i < maxEffectiveAccessEvidence+3; i++ {
		ev = append(ev, rbacgraph.PermissionEvidence{
			Binding:     rbacgraph.ObjectRef{Kind: "ClusterRoleBinding", Name: fmt.Sprintf("crb-%03d", i)},
			RoleRef:     rbacgraph.RoleTarget{Kind: "ClusterRole", Name: "r"},
			GrantSource: rbacgraph.GrantSourceDirect,
		})
	}
	for i := 0; i < maxEffectiveAccessPermissions+4; i++ {
		res.Permissions = append(res.Permissions, rbacgraph.EffectivePermission{
			ScopeKind:   rbacgraph.ScopeCluster,
			GrantSource: rbacgraph.GrantSourceDirect,
			Evidence:    ev,
		})
	}

	summary := buildEffectiveAccessSummary(res)
	require.Equal(t, maxEffectiveAccessGrants+5, summary["total_grants"])
	require.Equal(t, maxEffectiveAccessGrants, summary["returned_grants"])
	require.Equal(t, true, summary["grants_truncated"])
	require.Equal(t, maxEffectiveAccessPermissions+4, summary["total_permissions"])
	require.Equal(t, maxEffectiveAccessPermissions, summary["returned_permissions"])
	require.Equal(t, true, summary["permissions_truncated"])

	firstPerm := summary["permissions"].([]map[string]any)[0]
	require.Equal(t, true, firstPerm["evidence_truncated"])
	require.Equal(t, maxEffectiveAccessEvidence+3, firstPerm["total_evidence"])
	require.Len(t, firstPerm["evidence"].([]map[string]any), maxEffectiveAccessEvidence)
}

func TestAnalyzeRBACEscalationPaths_InvalidAndForbiddenRequestsDoNotLeakData(t *testing.T) {
	ksServer := newRBACEscalationTestServer(t)
	dyn := ksServer.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient)
	var listCalls atomic.Int32
	dyn.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		listCalls.Add(1)
		return true, nil, apierrors.NewForbidden(roleGVR.GroupResource(), "", errors.New("denied"))
	})

	// Invalid request must fail before touching Kubernetes API.
	invalid := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
		"subject_kind": "ServiceAccount",
		"name":         "api",
	}))
	require.True(t, invalid.IsError)
	require.Equal(t, int32(0), listCalls.Load(), "invalid request must not trigger cluster queries")

	// Forbidden cluster read must return RBAC_DENIED without effective_access payload.
	denied := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
		"subject_kind": "ServiceAccount",
		"namespace":    "prod",
		"name":         "api",
	}))
	require.True(t, denied.IsError)
	require.Equal(t, ErrCodeRBACDenied, toolErrorOf(t, denied).Code)
	require.NotContains(t, toolResultText(t, denied), "effective_access")
}

func TestAnalyzeRBACEscalationPaths_ConcurrentDifferentSubjectsDoNotLeak(t *testing.T) {
	ksServer := newRBACEscalationTestServer(t,
		unstructuredRole("ns-a", "role-a", unstructuredPolicyRule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
		unstructuredRole("ns-b", "role-b", unstructuredPolicyRule([]string{""}, []string{"configmaps"}, []string{"list"}, nil)),
		unstructuredRoleBindingWithSubjects("ns-a", "rb-a", "Role", "role-a", map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}),
		unstructuredRoleBindingWithSubjects("ns-b", "rb-b", "Role", "role-b", map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "bob"}),
	)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			user, wantBinding := "alice", "rb-a"
			if n%2 == 1 {
				user, wantBinding = "bob", "rb-b"
			}
			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
				"subject_kind": "User",
				"name":         user,
			}))
			require.False(t, result.IsError)
			var parsed map[string]any
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
			ea := parsed["effective_access"].(map[string]any)
			require.Equal(t, "User "+user, ea["subject"])
			grants := ea["grants"].([]any)
			require.Len(t, grants, 1)
			require.Equal(t, wantBinding, grants[0].(map[string]any)["binding"].(map[string]any)["name"])
		}(i)
	}
	wg.Wait()
}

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
	rbacv1 "k8s.io/api/rbac/v1"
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
		unstructuredClusterRole("ns-mixed",
			unstructuredPolicyRule([]string{"apps"}, []string{"deployments"}, []string{"get"}, nil),
			unstructuredPolicyRule([]string{""}, []string{"nodes"}, []string{"list"}, nil),
			map[string]any{"verbs": []any{"get"}, "nonResourceURLs": []any{"/metrics"}},
			unstructuredPolicyRule([]string{"example.com"}, []string{"widgets"}, []string{"get"}, nil),
		),
		unstructuredClusterRole("auth-reader", unstructuredPolicyRule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
		unstructuredRoleBindingWithSubjects("prod", "rb-pods", "Role", "pod-reader", map[string]any{"kind": "ServiceAccount", "namespace": "prod", "name": "api"}),
		unstructuredRoleBindingWithSubjects("prod", "rb-mixed", "ClusterRole", "ns-mixed", map[string]any{"kind": "ServiceAccount", "namespace": "prod", "name": "api"}),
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
	require.Equal(t, false, ea["evaluation_truncated"])
	require.Equal(t, false, ea["output_truncated"])

	// Effective permissions: only pods (prod), apps/deployments (prod), configmaps (cluster-wide).
	require.Equal(t, float64(3), ea["total_permissions"])
	require.Equal(t, float64(3), ea["returned_permissions"])
	// Cluster-scoped nodes & nonResourceURL /metrics under RoleBinding are separated as inapplicable.
	require.Equal(t, float64(2), ea["returned_inapplicable_permissions"])
	// CRD example.com/widgets under RoleBinding is separated as unknown.
	require.Equal(t, float64(1), ea["returned_unknown_permissions"])

	grants := ea["grants"].([]any)
	byBinding := map[string]map[string]any{}
	for _, raw := range grants {
		g := raw.(map[string]any)
		b := g["binding"].(map[string]any)
		byBinding[b["name"].(string)] = g
	}

	mixedGrant := byBinding["rb-mixed"]
	require.Equal(t, "namespace", mixedGrant["scope_kind"])
	require.Equal(t, "prod", mixedGrant["scope"])
	require.Equal(t, "mixed", mixedGrant["applicability"])
	require.Equal(t, true, mixedGrant["resolved"])

	missingGrant := byBinding["rb-missing"]
	require.Equal(t, false, missingGrant["resolved"])
	require.Equal(t, "unresolved", missingGrant["resolution_status"])
	require.Empty(t, missingGrant["rules"])

	authGrant := byBinding["crb-auth"]
	require.Equal(t, "cluster", authGrant["scope_kind"])
	require.Equal(t, "cluster-wide", authGrant["scope"])
	require.Equal(t, "group", authGrant["grant_source"])
	matched := authGrant["matched_subjects"].([]any)[0].(map[string]any)
	require.Equal(t, true, matched["implicit_group"])
}

func TestBuildEffectiveAccessSummary_TruncationCompleteness(t *testing.T) {
	for _, tt := range []struct {
		reason      rbacgraph.TruncationReason
		grants      bool
		permissions bool
	}{
		{reason: rbacgraph.TruncationReasonBindingsExamined, grants: true, permissions: true},
		{reason: rbacgraph.TruncationReasonSubjectsExamined, grants: true, permissions: true},
		{reason: rbacgraph.TruncationReasonGrants, grants: true, permissions: true},
		{reason: rbacgraph.TruncationReasonContextCanceled, grants: true, permissions: true},
		{reason: rbacgraph.TruncationReasonRulesExamined, permissions: true},
		{reason: rbacgraph.TruncationReasonTotalValues, permissions: true},
		{reason: rbacgraph.TruncationReasonPermissions, permissions: true},
		{reason: rbacgraph.TruncationReasonEvidence},
	} {
		t.Run(string(tt.reason), func(t *testing.T) {
			summary := buildEffectiveAccessSummary(rbacgraph.EffectiveAccessResult{
				Truncation: rbacgraph.TruncationInfo{
					Truncated: true,
					Reasons:   []rbacgraph.TruncationReason{tt.reason},
				},
			})
			require.Equal(t, true, summary["evaluation_truncated"])
			require.Equal(t, tt.grants, summary["grants_truncated"])
			require.Equal(t, tt.permissions, summary["permissions_truncated"])
			require.NotContains(t, summary, "total_grants")
			require.NotContains(t, summary, "total_permissions")
			require.Equal(t, map[string]any{
				"truncated": true,
				"reasons":   []string{string(tt.reason)},
			}, summary["truncation"])
		})
	}
}

func TestAnalyzeRBACEscalationPaths_BoundsWideRoleAndRepeatedBindings(t *testing.T) {
	names := make([]string, 10000)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	objs := []runtime.Object{
		unstructuredClusterRole("wide", unstructuredPolicyRule([]string{""}, []string{"secrets"}, []string{"get"}, names)),
	}
	for i := 0; i < 100; i++ {
		crb := unstructuredClusterRoleBinding(fmt.Sprintf("crb-%03d", i), "wide", "", "")
		crb.Object["subjects"] = []any{map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}}
		objs = append(objs, crb)
	}
	ksServer := newRBACEscalationTestServer(t, objs...)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
		"subject_kind": "User",
		"name":         "alice",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	ea := parsed["effective_access"].(map[string]any)
	require.Equal(t, true, ea["evaluation_truncated"])
	require.NotContains(t, ea, "total_grants", "exact totals must be omitted when evaluation truncated")
	require.NotContains(t, ea, "total_permissions", "exact totals must be omitted when evaluation truncated")
	trunc := ea["truncation"].(map[string]any)
	require.Equal(t, true, trunc["truncated"])
	require.Contains(t, trunc["reasons"], "max_values_per_field")
	require.Contains(t, trunc["reasons"], "max_total_values")

	// Verify total nested rule strings across the entire serialized payload are strictly bounded.
	totalVals := countSummaryRuleValues(ea)
	require.LessOrEqual(t, totalVals, maxEffectiveAccessTotalValues)
}

func countSummaryRuleValues(ea map[string]any) int {
	countRule := func(r map[string]any) int {
		n := 0
		for _, k := range []string{"api_groups", "resources", "resource_names", "verbs", "non_resource_urls"} {
			if vals, ok := r[k].([]any); ok {
				n += len(vals)
			}
		}
		return n
	}
	total := 0
	for _, g := range ea["grants"].([]any) {
		for _, r := range g.(map[string]any)["rules"].([]any) {
			total += countRule(r.(map[string]any))
		}
	}
	for _, bucket := range []string{"permissions", "inapplicable_permissions", "unknown_permissions"} {
		for _, p := range ea[bucket].([]any) {
			total += countRule(p.(map[string]any)["rule"].(map[string]any))
		}
	}
	return total
}

func TestBuildEffectiveAccessSummary_TruncatesOutputAndNestedValues(t *testing.T) {
	wideNames := make([]string, maxEffectiveAccessValuesPerField+100)
	for i := range wideNames {
		wideNames[i] = fmt.Sprintf("n-%04d", i)
	}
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
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: wideNames,
			}},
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
			ScopeKind:     rbacgraph.ScopeCluster,
			Applicability: rbacgraph.ApplicabilityApplicable,
			GrantSource:   rbacgraph.GrantSourceDirect,
			Evidence:      ev,
		})
	}

	summary := buildEffectiveAccessSummary(res)
	require.Equal(t, true, summary["output_truncated"])
	require.Equal(t, maxEffectiveAccessGrants, summary["returned_grants"])
	require.Equal(t, true, summary["grants_truncated"])
	require.Equal(t, maxEffectiveAccessPermissions, summary["returned_permissions"])
	require.Equal(t, true, summary["permissions_truncated"])

	firstGrant := summary["grants"].([]map[string]any)[0]
	firstRule := firstGrant["rules"].([]map[string]any)[0]
	require.Equal(t, true, firstRule["values_truncated"])
	require.Len(t, firstRule["resource_names"].([]string), maxEffectiveAccessValuesPerField)
	require.Equal(t, map[string]int{"resource_names": maxEffectiveAccessValuesPerField + 100}, firstRule["field_totals"])

	firstPerm := summary["permissions"].([]map[string]any)[0]
	require.Equal(t, true, firstPerm["evidence_truncated"])
	require.Len(t, firstPerm["evidence"].([]map[string]any), maxEffectiveAccessEvidence)
}

func TestBuildEffectiveAccessSummary_PerRuleTruncationIsolationAndTotals(t *testing.T) {
	names := make([]string, 100)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%03d", i)
	}

	var res rbacgraph.EffectiveAccessResult
	res.Subject = rbacgraph.Subject{Kind: rbacgraph.KindUser, Name: "alice"}
	res.Grants = []rbacgraph.EffectiveAccessGrant{{
		Binding:          rbacgraph.ObjectRef{Kind: "RoleBinding", Namespace: "prod", Name: "rb"},
		RoleRef:          rbacgraph.RoleTarget{Kind: "Role", Namespace: "prod", Name: "mixed"},
		ScopeKind:        rbacgraph.ScopeNamespace,
		Scope:            "prod",
		GrantSource:      rbacgraph.GrantSourceDirect,
		Resolved:         true,
		ResolutionStatus: rbacgraph.ResolutionResolved,
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get"}, ResourceNames: []string{"public"}},
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: names[:maxEffectiveAccessValuesPerField]},
		},
		RuleFieldTotals: []map[string]int{
			nil,
			{"resource_names": 10000},
		},
	}}

	summary := buildEffectiveAccessSummary(res)
	rules := summary["grants"].([]map[string]any)[0]["rules"].([]map[string]any)
	require.Len(t, rules, 2)
	require.NotContains(t, rules[0], "values_truncated", "complete sibling rule must not be marked truncated")
	require.NotContains(t, rules[0], "field_totals")
	require.Equal(t, true, rules[1]["values_truncated"])
	require.Equal(t, map[string]int{"resource_names": 10000}, rules[1]["field_totals"])
}

func TestAnalyzeRBACEscalationPaths_InvalidAndForbiddenRequestsDoNotLeakData(t *testing.T) {
	ksServer := newRBACEscalationTestServer(t)
	dyn := ksServer.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient)
	var listCalls atomic.Int32
	dyn.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		listCalls.Add(1)
		return true, nil, apierrors.NewForbidden(roleGVR.GroupResource(), "", errors.New("denied"))
	})

	invalid := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_rbac_escalation_paths", map[string]any{
		"subject_kind": "ServiceAccount",
		"name":         "api",
	}))
	require.True(t, invalid.IsError)
	require.Equal(t, int32(0), listCalls.Load(), "invalid request must not trigger cluster queries")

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

package attackscenario

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
)

func TestCachedTargetRuleQueryResultReusesFixedQueryOutcome(t *testing.T) {
	subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: "dev", Name: "reader"}
	query := rbacPermissionQuery{verb: "get", resource: "secrets", namespace: "dev"}
	rules := []rbacgraph.ScopedRule{{
		Namespace: "dev",
		Rule: rbacv1.PolicyRule{
			APIGroups: []string{""},
			Resources: []string{"configmaps"},
			Verbs:     []string{"get"},
		},
	}}
	cache := make(map[rbacgraph.Subject]targetRuleQueryResult)

	first := cachedTargetRuleQueryResult(cache, subject, rules, query)
	require.False(t, first.allows)

	// If the second call scanned the slice again, this mutation would change
	// the answer. The fixed fact query must instead reuse the first result for
	// every later edge to the same target subject.
	rules[0].Rule.Resources[0] = "secrets"
	second := cachedTargetRuleQueryResult(cache, subject, rules, query)
	require.False(t, second.allows)

	other := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: "dev", Name: "other"}
	require.True(t, cachedTargetRuleQueryResult(cache, other, rules, query).allows)
}

func TestCachedTargetRuleQueryResultPreservesNameLimitedEvidence(t *testing.T) {
	subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: "dev", Name: "reader"}
	query := rbacPermissionQuery{verb: "get", resource: "secrets", namespace: "dev"}
	rules := []rbacgraph.ScopedRule{{
		Namespace: "dev",
		Rule: rbacv1.PolicyRule{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			Verbs:         []string{"get"},
			ResourceNames: []string{"db-password"},
		},
	}}

	result := cachedTargetRuleQueryResult(make(map[rbacgraph.Subject]targetRuleQueryResult), subject, rules, query)
	require.False(t, result.allows)
	require.Len(t, result.nameConstraints, 1)
	require.Equal(t, []any{"db-password"}, result.nameConstraints[0].resourceNames)
	require.False(t, result.nameConstraints[0].resourceNamesTruncated)
}

func TestDirectEscalationCachesTargetQueryAcrossRepeatedEdges(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(serviceAccountObject("dev", "reader")),
		testResource(clusterRoleObject("minter", []any{
			policyRule([]any{""}, []any{"serviceaccounts/token"}, []any{"create"}, []any{"reader"}),
			policyRule([]any{"", "*"}, []any{"serviceaccounts/token"}, []any{"create"}, []any{"reader"}),
		})),
		testResource(clusterRoleBindingObject("minter", "minter", "dev", "actor")),
		testResource(clusterRoleObject("reader", []any{
			policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{"db-password"}),
		})),
		testResource(clusterRoleBindingObject("reader", "reader", "dev", "reader")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	actor := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: "dev", Name: "actor"}
	rules, truncated := runtime.rbac.DirectRulesBounded(actor, maxAttackScenarioRBACEscalationNodes)
	require.False(t, truncated)
	rules = uniqueScopedRules(rules)
	edges, truncated := runtime.rbac.DirectEscalationEdgesForPrimitiveInScopeBounded(
		actor, rules, rbacgraph.PrimitiveMintServiceAccountToken, []string{"dev"}, "dev", false, maxAttackScenarioRBACEscalationNodes,
	)
	require.False(t, truncated)
	require.Len(t, edges, 2, "fixture must exercise repeated edges to one target")

	result := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "mint-serviceaccount-token",
		"verb":      "get",
		"resource":  "secrets",
		"namespace": "dev",
	})
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_resource_name_required")
	require.Len(t, result.Evidence, 1, "target name constraint should be recorded once across repeated edges")
}

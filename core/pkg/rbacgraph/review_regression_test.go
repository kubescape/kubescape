package rbacgraph

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func TestIsSuperuserSubjectCanonicalizesGroupNamespace(t *testing.T) {
	if !IsSuperuserSubject(Subject{Kind: KindGroup, Namespace: "ignored", Name: "system:masters"}) {
		t.Fatal("expected namespaced Group input to use cluster-scoped group identity")
	}
}

func TestEscalationScopeClusterOnlyOverridesNamespace(t *testing.T) {
	actor := sa("dev", "actor")
	rules := []ScopedRule{{Rule: rule(
		[]string{rbacv1.GroupName}, []string{"roles"}, []string{"escalate", "update"}, nil,
	)}}
	idx := NewIndex(
		[]rbacv1.Role{role("dev", "reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))},
		nil,
		[]rbacv1.RoleBinding{roleBinding("dev", "reader", "Role", "reader", saSubject("dev", "actor"))},
		nil,
		nil,
	)

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveInScopeBounded(
		actor, rules, PrimitiveEscalateVerb, nil, "dev", true, 32,
	)
	if truncated {
		t.Fatal("cluster-only scoped query unexpectedly truncated")
	}
	if len(edges) != 0 {
		t.Fatalf("cluster-only query admitted namespaced rewrite edges: %#v", edges)
	}
}

func TestEscalationScopeFiltersRoleCandidatesBeforeExpansion(t *testing.T) {
	roles := make([]rbacv1.Role, 0, 65)
	roles = append(roles, role("dev", "reader"))
	for i := 0; i < 64; i++ {
		roles = append(roles, role("other-"+string(rune('a'+i%26))+string(rune('A'+i/26)), "reader"))
	}
	rules := []ScopedRule{{Rule: rule(
		[]string{rbacv1.GroupName}, []string{"roles"}, []string{"escalate", "update"}, []string{"reader"},
	)}}
	idx := NewIndex(roles, nil, nil, nil, nil)

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveInScopeBounded(
		sa("dev", "actor"), rules, PrimitiveEscalateVerb, []string{"dev"}, "dev", false, 16,
	)
	if truncated {
		t.Fatal("out-of-scope Roles consumed the scoped edge budget")
	}
	for _, edge := range edges {
		if edge.Scope != "dev" {
			t.Fatalf("out-of-scope edge leaked into result: %#v", edge)
		}
	}
}

func TestNewIndexBuildsRolesByNameFromCanonicalRoles(t *testing.T) {
	idx := NewIndex([]rbacv1.Role{
		role("dev", "reader", rule([]string{""}, []string{"pods"}, []string{"get"}, nil)),
		role("dev", "reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
	}, nil, nil, nil, nil)

	got := idx.rolesByName["reader"]
	if len(got) != 1 || len(got[0].Rules) != 1 || got[0].Rules[0].Resources[0] != "secrets" {
		t.Fatalf("secondary Role index retained a superseded definition: %#v", got)
	}
}

func TestDirectRulesBoundedWithWorkChargesEmptyBindingVisit(t *testing.T) {
	actor := sa("dev", "actor")
	idx := NewIndex(nil, nil, nil, []rbacv1.ClusterRoleBinding{
		clusterRoleBinding("dangling", "missing", saSubject("dev", "actor")),
	}, nil)

	rules, truncated, work := idx.DirectRulesBoundedWithWork(actor, 8)
	if truncated || len(rules) != 0 || work != 1 {
		t.Fatalf("rules=%#v truncated=%v work=%d, want complete empty lookup with one visit", rules, truncated, work)
	}
}

func TestDirectRulesBatchCompletesEmptySubjectAtBudgetBoundary(t *testing.T) {
	first := sa("dev", "a")
	empty := sa("dev", "b")
	idx := NewIndex(nil, nil, nil, []rbacv1.ClusterRoleBinding{
		clusterRoleBinding("dangling", "missing", saSubject("dev", "a")),
	}, nil)

	results := idx.DirectRulesBatchBounded([]Subject{first, empty}, 1)
	if results[first].Truncated {
		t.Fatal("single affordable dangling binding should be complete")
	}
	if results[empty].Truncated {
		t.Fatal("subject with no remaining work was marked truncated at budget boundary")
	}
}

func TestSubjectLessUsesKindNamespaceAndName(t *testing.T) {
	a := Subject{Kind: KindUser, Namespace: "a", Name: "same"}
	b := Subject{Kind: KindUser, Namespace: "b", Name: "same"}
	if !subjectLess(a, b) || subjectLess(b, a) {
		t.Fatal("subject ordering is not total across namespace-distinct keys")
	}
}

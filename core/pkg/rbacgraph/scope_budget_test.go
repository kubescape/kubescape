package rbacgraph

import (
	"fmt"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func TestDirectRulesForScopeBoundedSkipsUnrelatedRulePayloads(t *testing.T) {
	const targetNamespace = "tenant-256"
	rules := make([]rbacv1.PolicyRule, 64)
	for i := range rules {
		rules[i] = rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)
	}
	bindings := make([]rbacv1.RoleBinding, 0, 257)
	for i := 0; i < 256; i++ {
		bindings = append(bindings, roleBinding(
			fmt.Sprintf("tenant-%03d", i), "reader", "ClusterRole", "reader",
			rbacv1.Subject{Kind: "ServiceAccount", Namespace: "team", Name: "reader"},
		))
	}
	bindings = append(bindings, roleBinding(
		targetNamespace, "reader", "ClusterRole", "reader",
		rbacv1.Subject{Kind: "ServiceAccount", Namespace: "team", Name: "reader"},
	))
	idx := NewIndex(nil, []rbacv1.ClusterRole{clusterRole("reader", rules...)}, bindings, nil, nil)
	subject := sa("team", "reader")

	if got, truncated := idx.DirectRulesBounded(subject, 16_384); !truncated || len(got) != 0 {
		t.Fatalf("unscoped rules = (%d, truncated=%t), want legacy full-scope truncation", len(got), truncated)
	}
	got, truncated := idx.DirectRulesForScopeBounded(subject, targetNamespace, false, 16_384)
	if truncated || len(got) != len(rules) {
		t.Fatalf("scoped rules = (%d, truncated=%t), want %d relevant rules", len(got), truncated, len(rules))
	}
	if got, truncated = idx.DirectRulesForScopeBounded(subject, "", true, 16_384); truncated || len(got) != 0 {
		t.Fatalf("cluster-only rules = (%d, truncated=%t), want complete empty result", len(got), truncated)
	}
}

func TestDirectEscalationScopeBudgetIgnoresUnrequestedNamespaces(t *testing.T) {
	const targetNamespace = "tenant-255"
	roles := make([]rbacv1.Role, 256)
	for i := range roles {
		roles[i] = role(fmt.Sprintf("tenant-%03d", i), "marker")
	}
	granted := make([]rbacv1.PolicyRule, 64)
	for i := range granted {
		granted[i] = rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)
	}
	idx := NewIndex(roles, []rbacv1.ClusterRole{clusterRole("wide", granted...)}, nil, nil, nil)
	direct := []ScopedRule{
		{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, []string{"wide"})},
		{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil)},
	}

	if edges, truncated := idx.DirectEscalationEdgesForPrimitiveInNamespacesBounded(
		sa("team", "actor"), direct, PrimitiveBindVerb, nil, 16_384,
	); !truncated || len(edges) != 0 {
		t.Fatalf("broad expansion = (%d edges, truncated=%t), want legacy budget rejection", len(edges), truncated)
	}
	edges, truncated := idx.DirectEscalationEdgesForPrimitiveInScopeBounded(
		sa("team", "actor"), direct, PrimitiveBindVerb, nil, targetNamespace, false, 16_384,
	)
	if truncated || len(edges) != 1 || edges[0].Scope != targetNamespace {
		t.Fatalf("scoped expansion = (%#v, truncated=%t), want one %q edge", edges, truncated, targetNamespace)
	}
}

func TestScopedRoleBindKeepsTheBindGrantNamespace(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("team-a", "power"), role("team-b", "power")},
		nil, nil, nil, nil,
	)
	direct := []ScopedRule{
		{Namespace: "team-a", Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"roles"}, []string{"bind"}, []string{"power"})},
		{Namespace: "team-b", Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil)},
	}
	edges, truncated := idx.DirectEscalationEdgesForPrimitiveInScopeBounded(
		sa("team-a", "actor"), direct, PrimitiveBindVerb, nil, "team-b", false, 128,
	)
	if truncated || len(edges) != 0 {
		t.Fatalf("cross-namespace scoped bind = (%#v, truncated=%t), want no edge", edges, truncated)
	}

	direct[0].Namespace = ""
	edges, truncated = idx.DirectEscalationEdgesForPrimitiveInScopeBounded(
		sa("team-a", "actor"), direct, PrimitiveBindVerb, nil, "team-b", false, 128,
	)
	if truncated || len(edges) != 1 || edges[0].Scope != "team-b" {
		t.Fatalf("cluster-wide scoped bind = (%#v, truncated=%t), want team-b edge", edges, truncated)
	}
}

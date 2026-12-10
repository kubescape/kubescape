package rbacgraph

import (
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

func TestDirectEscalationEdgesForPrimitiveBoundedRejectsBeforeExpansion(t *testing.T) {
	names := make([]string, 128)
	for i := range names {
		names[i] = fmt.Sprintf("user-%03d", i)
	}
	rules := []ScopedRule{{Rule: rule([]string{""}, []string{"users"}, []string{"impersonate"}, names)}}
	idx := NewIndex(nil, nil, nil, nil, nil)

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveImpersonate, 16,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("bounded impersonation = (%d edges, truncated=%t), want early rejection", len(edges), truncated)
	}
}

func TestDirectEscalationEdgesForPrimitiveBoundedSkipsUnrequestedExpansion(t *testing.T) {
	names := make([]string, 128)
	for i := range names {
		names[i] = fmt.Sprintf("user-%03d", i)
	}
	rules := []ScopedRule{{Rule: rule([]string{""}, []string{"users"}, []string{"impersonate"}, names)}}
	idx := NewIndex(nil, nil, nil, nil, nil)

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveBindVerb, 1,
	)
	if truncated || len(edges) != 0 {
		t.Fatalf("bind-only expansion = (%d edges, truncated=%t), want no unrelated impersonation work", len(edges), truncated)
	}
}

func TestDirectEscalationEdgesForPrimitiveBoundedDoesNotChargeUnrelatedRules(t *testing.T) {
	roles := make([]rbacv1.Role, 0, 128)
	for i := 0; i < 128; i++ {
		roles = append(roles, role("tenant", fmt.Sprintf("role-%03d", i)))
	}
	idx := NewIndex(roles, nil, nil, nil, nil)
	rules := []ScopedRule{{Rule: rule([]string{""}, []string{"pods"}, []string{"get"}, nil)}}

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveEscalateVerb, 1,
	)
	if truncated || len(edges) != 0 {
		t.Fatalf("unrelated rules = (%d edges, truncated=%t), want complete empty result", len(edges), truncated)
	}
}

func TestDirectEscalationEdgesForPrimitiveBoundedRejectsServiceAccountNameProduct(t *testing.T) {
	bindings := make([]rbacv1.RoleBinding, 100)
	for i := range bindings {
		bindings[i] = roleBinding(
			fmt.Sprintf("tenant-%03d", i), fmt.Sprintf("group-%03d", i), "ClusterRole", "reader",
			rbacv1.Subject{Kind: "Group", Name: fmt.Sprintf("system:serviceaccounts:tenant-%03d", i)},
		)
	}
	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("service-account-%03d", i)
	}
	idx := NewIndex(nil, nil, bindings, nil, nil)
	rules := []ScopedRule{{Rule: rule([]string{""}, []string{"serviceaccounts"}, []string{"impersonate"}, names)}}

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveImpersonate, 1000,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("bounded service-account impersonation = (%d edges, truncated=%t), want product rejected before expansion", len(edges), truncated)
	}
}

func TestDirectEscalationEdgesForPrimitiveBoundedRejectsBindRulePayload(t *testing.T) {
	granted := make([]rbacv1.PolicyRule, 64)
	for i := range granted {
		granted[i] = rule([]string{""}, []string{"secrets"}, []string{"get"}, []string{fmt.Sprintf("secret-%03d", i)})
	}
	idx := NewIndex(nil, []rbacv1.ClusterRole{clusterRole("wide", granted...)}, nil, nil, nil)
	direct := []ScopedRule{
		{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, []string{"wide"})},
		{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil)},
	}
	namespaces := make([]string, 64)
	for i := range namespaces {
		namespaces[i] = fmt.Sprintf("tenant-%03d", i)
	}

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveInNamespacesBounded(
		sa("dev", "actor"), direct, PrimitiveBindVerb, namespaces, 256,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("bounded bind payload = (%d edges, truncated=%t), want rejection before ScopedRule expansion", len(edges), truncated)
	}
}

func TestDirectEscalationEdgesForPrimitiveBoundedRejectsAssignmentSearchWork(t *testing.T) {
	serviceAccounts := make([]corev1.ServiceAccount, 32)
	for i := range serviceAccounts {
		serviceAccounts[i] = saObj(fmt.Sprintf("tenant-%03d", i), "target")
	}
	names := make([]string, 64)
	for i := range names {
		names[i] = fmt.Sprintf("pod-%03d", i)
	}
	idx := NewIndex(nil, nil, nil, nil, serviceAccounts)
	direct := []ScopedRule{
		{Rule: rule([]string{""}, []string{"pods"}, []string{"create"}, names)},
		{Rule: rule([]string{""}, []string{"pods"}, []string{"patch"}, nil)},
	}

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), direct, PrimitiveAssignServiceAccount, 256,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("bounded assignment search = (%d edges, truncated=%t), want rejection before nested rule search", len(edges), truncated)
	}
}

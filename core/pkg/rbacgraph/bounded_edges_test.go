package rbacgraph

import (
	"fmt"
	"testing"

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

package rbacgraph

import (
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func TestEscalateVerbEdges_ReportsEachMissingTarget(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{
			role("prod", "existing", rule([]string{""}, []string{"pods"}, []string{"get"}, nil)),
		},
		[]rbacv1.ClusterRole{
			clusterRole("existing", rule([]string{""}, []string{"pods"}, []string{"get"}, nil)),
		},
		nil,
		nil,
		nil,
	)

	tests := []struct {
		name     string
		resource string
		scope    string
		wantKind string
	}{
		{
			name:     "clusterroles with one collected and one missing name",
			resource: "clusterroles",
			scope:    "",
			wantKind: "ClusterRole",
		},
		{
			name:     "namespaced roles with one collected and one missing name",
			resource: "roles",
			scope:    "prod",
			wantKind: "Role",
		},
		{
			name:     "cluster-scoped roles with one collected and one missing name",
			resource: "roles",
			scope:    "",
			wantKind: "Role",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rules := []ScopedRule{
				{
					Namespace: tc.scope,
					Rule:      rule([]string{"rbac.authorization.k8s.io"}, []string{tc.resource}, []string{"escalate", "update"}, []string{"existing", "missing"}),
				},
			}
			edges := idx.escalateVerbEdges(rules)

			var sawExisting, sawMissing bool
			for _, e := range edges {
				if e.Primitive != PrimitiveEscalateVerb || e.Target == nil || e.Target.Kind != tc.wantKind {
					continue
				}
				switch e.Target.Name {
				case "existing":
					sawExisting = true
				case "missing":
					if e.Unbounded && strings.Contains(e.Detail, "not found in the collected snapshot") {
						sawMissing = true
					}
				}
			}
			if !sawExisting || !sawMissing {
				t.Fatalf("expected both existing and missing escalate edges, got sawExisting=%v sawMissing=%v edges=%+v", sawExisting, sawMissing, edges)
			}
		})
	}
}

func TestBindVerbEdges_IncludesSubjectAndRuleNamespaces(t *testing.T) {
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{
			clusterRole("reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
			clusterRole("binder",
				rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, []string{"reader"}),
				rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil),
			),
		},
		nil,
		[]rbacv1.ClusterRoleBinding{
			clusterRoleBinding("binder-binding", "binder", saSubject("ghost", "attacker")),
		},
		nil,
	)

	t.Run("serviceaccount namespace absent from collected objects", func(t *testing.T) {
		edges := idx.DirectEscalationEdges(sa("ghost", "attacker"), idx.DirectRules(sa("ghost", "attacker")))
		var found bool
		for _, e := range edges {
			if e.Primitive == PrimitiveBindVerb && e.Target != nil && e.Target.Kind == "ClusterRole" && e.Target.Name == "reader" && e.Scope == "ghost" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected BindVerb edge in subject namespace %q, got %+v", "ghost", edges)
		}
	})

	t.Run("rule-scoped namespace absent from collected objects", func(t *testing.T) {
		user := Subject{Kind: KindUser, Name: "alice"}
		rules := []ScopedRule{
			{Namespace: "", Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, []string{"reader"})},
			{Namespace: "tenant-a", Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil)},
		}
		edges := idx.DirectEscalationEdges(user, rules)
		var found bool
		for _, e := range edges {
			if e.Primitive == PrimitiveBindVerb && e.Target != nil && e.Target.Kind == "ClusterRole" && e.Target.Name == "reader" && e.Scope == "tenant-a" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected BindVerb edge in rule namespace %q, got %+v", "tenant-a", edges)
		}
	})
}

package rbacgraph

import (
	"fmt"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func TestDirectRulesBoundedDeduplicatesGrantBeforeRuleExpansion(t *testing.T) {
	rules := make([]rbacv1.PolicyRule, 64)
	for i := range rules {
		rules[i] = rule([]string{""}, []string{fmt.Sprintf("resource-%02d", i)}, []string{"get"}, nil)
	}
	bindings := make([]rbacv1.ClusterRoleBinding, 1000)
	for i := range bindings {
		bindings[i] = clusterRoleBinding(fmt.Sprintf("reader-%04d", i), "reader", saSubject("dev", "actor"))
	}
	idx := NewIndex(nil, []rbacv1.ClusterRole{clusterRole("reader", rules...)}, nil, bindings, nil)

	got, truncated := idx.DirectRulesBounded(sa("dev", "actor"), len(bindings))
	if truncated || len(got) != len(rules) {
		t.Fatalf("bounded direct rules = (%d rules, truncated=%t), want %d unique rules", len(got), truncated, len(rules))
	}
	got, truncated = idx.DirectRulesBounded(sa("dev", "actor"), len(rules)-1)
	if !truncated || len(got) != 0 {
		t.Fatalf("over-budget direct rules = (%d rules, truncated=%t), want early rejection", len(got), truncated)
	}
}

func TestDirectRulesBoundedRejectsDuplicateBindingFanout(t *testing.T) {
	reader := clusterRole("reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))
	bindings := []rbacv1.ClusterRoleBinding{
		clusterRoleBinding("reader-a", "reader", saSubject("dev", "actor")),
		clusterRoleBinding("reader-b", "reader", saSubject("dev", "actor")),
		clusterRoleBinding("reader-c", "reader", saSubject("dev", "actor")),
	}

	idx := NewIndex(nil, []rbacv1.ClusterRole{reader}, nil, bindings[:2], nil)
	got, truncated := idx.DirectRulesBounded(sa("dev", "actor"), 2)
	if truncated || len(got) != 1 {
		t.Fatalf("at-budget duplicate bindings = (%d rules, truncated=%t), want one deduplicated rule", len(got), truncated)
	}

	idx = NewIndex(nil, []rbacv1.ClusterRole{reader}, nil, bindings, nil)
	got, truncated = idx.DirectRulesBounded(sa("dev", "actor"), 2)
	if !truncated || len(got) != 0 {
		t.Fatalf("over-budget duplicate bindings = (%d rules, truncated=%t), want early rejection", len(got), truncated)
	}
}

func TestDirectRulesBoundedRejectsMissingRoleRefFanout(t *testing.T) {
	bindings := []rbacv1.RoleBinding{
		roleBinding("dev", "missing-a", "Role", "missing", saSubject("dev", "actor")),
		roleBinding("dev", "missing-b", "Role", "missing", saSubject("dev", "actor")),
		roleBinding("dev", "missing-c", "Role", "missing", saSubject("dev", "actor")),
	}

	idx := NewIndex(nil, nil, bindings[:2], nil, nil)
	got, truncated := idx.DirectRulesBounded(sa("dev", "actor"), 2)
	if truncated || len(got) != 0 {
		t.Fatalf("at-budget dangling bindings = (%d rules, truncated=%t), want complete empty result", len(got), truncated)
	}

	idx = NewIndex(nil, nil, bindings, nil, nil)
	got, truncated = idx.DirectRulesBounded(sa("dev", "actor"), 2)
	if !truncated || len(got) != 0 {
		t.Fatalf("over-budget dangling bindings = (%d rules, truncated=%t), want early rejection", len(got), truncated)
	}
}

func TestDirectRulesBoundedSharesBindingVisitBudgetAcrossBindingKinds(t *testing.T) {
	clusterBinding := clusterRoleBinding("missing-cluster", "missing", saSubject("dev", "actor"))
	namespacedBinding := roleBinding("dev", "missing-role", "Role", "missing", saSubject("dev", "actor"))

	idx := NewIndex(nil, nil, nil, []rbacv1.ClusterRoleBinding{clusterBinding}, nil)
	got, truncated := idx.DirectRulesBounded(sa("dev", "actor"), 1)
	if truncated || len(got) != 0 {
		t.Fatalf("one dangling cluster binding = (%d rules, truncated=%t), want complete empty result", len(got), truncated)
	}

	idx = NewIndex(nil, nil, []rbacv1.RoleBinding{namespacedBinding}, []rbacv1.ClusterRoleBinding{clusterBinding}, nil)
	got, truncated = idx.DirectRulesBounded(sa("dev", "actor"), 1)
	if !truncated || len(got) != 0 {
		t.Fatalf("cross-kind binding fanout = (%d rules, truncated=%t), want shared-budget rejection", len(got), truncated)
	}
}

func TestDirectRulesBoundedPreservesEffectiveBindingNamespace(t *testing.T) {
	reader := clusterRole("reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))
	bindings := []rbacv1.RoleBinding{
		roleBinding("tenant-a", "reader-a", "ClusterRole", "reader", saSubject("dev", "actor")),
		roleBinding("tenant-b", "reader-b", "ClusterRole", "reader", saSubject("dev", "actor")),
	}
	idx := NewIndex(nil, []rbacv1.ClusterRole{reader}, bindings, nil, nil)

	got, truncated := idx.DirectRulesBounded(sa("dev", "actor"), 2)
	if truncated || len(got) != 2 || got[0].Namespace != "tenant-a" || got[1].Namespace != "tenant-b" {
		t.Fatalf("bounded direct rules = (%+v, truncated=%t), want both effective namespaces", got, truncated)
	}
}

func TestDirectRulesBoundedRejectsDistinctEmptyGrantFanout(t *testing.T) {
	roles := []rbacv1.ClusterRole{
		clusterRole("empty-a"),
		clusterRole("empty-b"),
		clusterRole("empty-c"),
	}
	bindings := []rbacv1.ClusterRoleBinding{
		clusterRoleBinding("empty-a", "empty-a", saSubject("dev", "actor")),
		clusterRoleBinding("empty-b", "empty-b", saSubject("dev", "actor")),
		clusterRoleBinding("empty-c", "empty-c", saSubject("dev", "actor")),
	}
	idx := NewIndex(nil, roles, nil, bindings, nil)

	got, truncated := idx.DirectRulesBounded(sa("dev", "actor"), 2)
	if !truncated || len(got) != 0 {
		t.Fatalf("distinct empty grants = (%d rules, truncated=%t), want bounded rejection", len(got), truncated)
	}

	idx = NewIndex(nil, roles[:2], nil, bindings[:2], nil)
	got, truncated = idx.DirectRulesBounded(sa("dev", "actor"), 2)
	if truncated || len(got) != 0 {
		t.Fatalf("at-budget empty grants = (%d rules, truncated=%t), want complete empty result", len(got), truncated)
	}
}

func TestDirectRulesExpandsOneBindingOnceAcrossSubjectKeys(t *testing.T) {
	reader := clusterRole("reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))
	bothKeys := clusterRoleBinding(
		"both-keys",
		"reader",
		saSubject("dev", "actor"),
		rbacv1.Subject{Kind: "Group", Name: "system:serviceaccounts"},
	)
	separate := clusterRoleBinding("separate", "reader", saSubject("dev", "actor"))
	idx := NewIndex(nil, []rbacv1.ClusterRole{reader}, nil, []rbacv1.ClusterRoleBinding{bothKeys, separate}, nil)

	got := idx.DirectRules(sa("dev", "actor"))
	if len(got) != 2 {
		t.Fatalf("DirectRules returned %d rules, want one expansion per distinct binding", len(got))
	}
}

func TestDirectRulesNormalizesUserAndGroupLookupNamespaces(t *testing.T) {
	reader := clusterRole("reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))
	tests := []struct {
		name    string
		subject Subject
		binding rbacv1.Subject
	}{
		{name: "User", subject: Subject{Kind: KindUser, Namespace: "team", Name: "alice"}, binding: rbacv1.Subject{Kind: "User", Name: "alice"}},
		{name: "Group", subject: Subject{Kind: KindGroup, Namespace: "team", Name: "developers"}, binding: rbacv1.Subject{Kind: "Group", Name: "developers"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			idx := NewIndex(nil, []rbacv1.ClusterRole{reader}, nil, []rbacv1.ClusterRoleBinding{
				clusterRoleBinding("reader", "reader", tc.binding),
			}, nil)
			if got := idx.DirectRules(tc.subject); len(got) != 1 {
				t.Fatalf("DirectRules(%+v) returned %d rules, want the cluster-scoped binding", tc.subject, len(got))
			}
		})
	}
}

func TestDirectRulesBatchBoundedChargesBindingVisits(t *testing.T) {
	bindings := []rbacv1.ClusterRoleBinding{
		clusterRoleBinding("missing-a", "missing", saSubject("dev", "actor")),
		clusterRoleBinding("missing-b", "missing", saSubject("dev", "actor")),
	}
	idx := NewIndex(nil, nil, nil, bindings, nil)
	subject := sa("dev", "actor")

	got := idx.DirectRulesBatchBounded([]Subject{subject}, 1)[subject]
	if !got.Truncated || len(got.Rules) != 0 {
		t.Fatalf("one-unit batch = (%d rules, truncated=%t), want binding-visit truncation", len(got.Rules), got.Truncated)
	}
	got = idx.DirectRulesBatchBounded([]Subject{subject}, 2)[subject]
	if got.Truncated || len(got.Rules) != 0 {
		t.Fatalf("two-unit batch = (%d rules, truncated=%t), want complete empty result", len(got.Rules), got.Truncated)
	}
}

func TestDirectRulesBatchBoundedPreservesSmallLaterGrant(t *testing.T) {
	wideRules := make([]rbacv1.PolicyRule, 5)
	for i := range wideRules {
		wideRules[i] = rule([]string{""}, []string{fmt.Sprintf("resource-%d", i)}, []string{"get"}, nil)
	}
	readerRule := rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)
	wide := sa("dev", "a-wide")
	reader := sa("dev", "z-reader")
	idx := NewIndex(nil, []rbacv1.ClusterRole{
		clusterRole("wide", wideRules...),
		clusterRole("reader", readerRule),
	}, nil, []rbacv1.ClusterRoleBinding{
		clusterRoleBinding("wide", "wide", saSubject("dev", "a-wide")),
		clusterRoleBinding("reader", "reader", saSubject("dev", "z-reader")),
	}, nil)

	got := idx.DirectRulesBatchBounded([]Subject{wide, reader}, 8)
	if !got[wide].Truncated {
		t.Fatal("wide subject was complete, want bounded truncation")
	}
	if got[reader].Truncated || len(got[reader].Rules) != 1 || got[reader].Rules[0].Rule.Resources[0] != "secrets" {
		t.Fatalf("later reader = %+v, want one complete Secret rule", got[reader])
	}
}

func TestDirectRulesBatchBoundedDoesNotReturnUnbudgetedWideRule(t *testing.T) {
	names := make([]string, 128)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%03d", i)
	}
	subject := sa("dev", "actor")
	idx := NewIndex(nil, []rbacv1.ClusterRole{
		clusterRole("wide", rule([]string{""}, []string{"secrets"}, []string{"get"}, names)),
	}, nil, []rbacv1.ClusterRoleBinding{
		clusterRoleBinding("wide", "wide", saSubject("dev", "actor")),
	}, nil)

	got := idx.DirectRulesBatchBounded([]Subject{subject}, 2)[subject]
	if !got.Truncated || len(got.Rules) != 0 {
		t.Fatalf("wide batch = (%d rules, truncated=%t), want early rejection without returning the unbudgeted rule", len(got.Rules), got.Truncated)
	}
}

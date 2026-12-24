package rbacgraph

import (
	"fmt"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func buildBenchmarkIndex(rolesCount, bindingsCount, rulesPerRole int) *Index {
	roles := make([]rbacv1.Role, rolesCount)
	clusterRoles := make([]rbacv1.ClusterRole, rolesCount/2+1)
	roleBindings := make([]rbacv1.RoleBinding, bindingsCount)
	clusterRoleBindings := make([]rbacv1.ClusterRoleBinding, bindingsCount/4+1)

	for i := range roles {
		rules := make([]rbacv1.PolicyRule, rulesPerRole)
		for j := range rules {
			rules[j] = rule([]string{""}, []string{fmt.Sprintf("res-%d", j)}, []string{"list", "get"}, nil)
		}
		roles[i] = role(fmt.Sprintf("ns-%d", i%10), fmt.Sprintf("role-%d", i), rules...)
	}
	for i := range clusterRoles {
		rules := make([]rbacv1.PolicyRule, rulesPerRole)
		for j := range rules {
			rules[j] = rule([]string{"apps"}, []string{fmt.Sprintf("cres-%d", j)}, []string{"get"}, nil)
		}
		clusterRoles[i] = clusterRole(fmt.Sprintf("crole-%d", i), rules...)
	}
	for i := range roleBindings {
		rIdx := i % rolesCount
		ns := fmt.Sprintf("ns-%d", rIdx%10)
		roleBindings[i] = roleBinding(ns, fmt.Sprintf("rb-%d", i), "Role", fmt.Sprintf("role-%d", rIdx),
			saSubject(ns, fmt.Sprintf("sa-%d", i%20)),
			groupSubject("system:serviceaccounts:"+ns),
		)
	}
	for i := range clusterRoleBindings {
		crIdx := i % len(clusterRoles)
		clusterRoleBindings[i] = clusterRoleBinding(fmt.Sprintf("crb-%d", i), fmt.Sprintf("crole-%d", crIdx),
			userSubject(fmt.Sprintf("user-%d", i%20)),
			groupSubject("system:authenticated"),
		)
	}
	return NewIndex(roles, clusterRoles, roleBindings, clusterRoleBindings, nil)
}

func BenchmarkEffectiveAccessNarrow(b *testing.B) {
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "reader", rule([]string{""}, []string{"pods", "configmaps"}, []string{"get", "list"}, nil))},
		nil,
		[]rbacv1.RoleBinding{roleBinding("prod", "rb-reader", "Role", "reader", saSubject("prod", "api"))},
		nil,
		nil,
	)
	target := sa("prod", "api")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := idx.EffectiveAccess(target)
		if len(res.Permissions) != 1 {
			b.Fatal("expected 1 permission")
		}
	}
}

func BenchmarkEffectiveAccessWideRole(b *testing.B) {
	names := make([]string, 10000)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{clusterRole("wide", rule([]string{""}, []string{"secrets"}, []string{"get"}, names))},
		nil,
		[]rbacv1.ClusterRoleBinding{clusterRoleBinding("crb-wide", "wide", userSubject("alice"))},
		nil,
	)
	target := Subject{Kind: KindUser, Name: "alice"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := idx.EffectiveAccess(target)
		if !res.Truncation.Truncated {
			b.Fatal("expected truncation")
		}
	}
}

func BenchmarkEffectiveAccessRepeatedBindings(b *testing.B) {
	names := make([]string, 10000)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	bindings := make([]rbacv1.ClusterRoleBinding, 100)
	for i := range bindings {
		bindings[i] = clusterRoleBinding(fmt.Sprintf("crb-%03d", i), "wide", userSubject("alice"))
	}
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{clusterRole("wide", rule([]string{""}, []string{"secrets"}, []string{"get"}, names))},
		nil,
		bindings,
		nil,
	)
	target := Subject{Kind: KindUser, Name: "alice"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := idx.EffectiveAccess(target)
		if !res.Truncation.Truncated {
			b.Fatal("expected truncation")
		}
	}
}

func BenchmarkEffectiveAccessManyRoles(b *testing.B) {
	idx := buildBenchmarkIndex(200, 1000, 5)
	target := sa("ns-0", "sa-0")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := idx.EffectiveAccess(target)
		if len(res.Grants) == 0 {
			b.Fatal("expected grants")
		}
	}
}

func BenchmarkEffectiveAccessBudgetExhaustion(b *testing.B) {
	idx := buildBenchmarkIndex(500, 5000, 5)
	target := sa("ns-0", "sa-0")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := idx.EffectiveAccess(target)
		if !res.Truncation.Truncated {
			b.Fatal("expected truncation")
		}
	}
}

func BenchmarkDirectRules_Baseline(b *testing.B) {
	idx := buildBenchmarkIndex(200, 1000, 5)
	target := sa("ns-0", "sa-0")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rules := idx.DirectRules(target)
		if len(rules) == 0 {
			b.Fatal("expected rules")
		}
	}
}

func BenchmarkEffectiveAccess_Parallel(b *testing.B) {
	idx := buildBenchmarkIndex(200, 1000, 5)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			target := sa(fmt.Sprintf("ns-%d", i%10), fmt.Sprintf("sa-%d", i%20))
			res := idx.EffectiveAccess(target)
			if len(res.Grants) == 0 {
				b.Fatal("expected grants")
			}
			i++
		}
	})
}

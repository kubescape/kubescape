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

func BenchmarkEffectiveAccess(b *testing.B) {
	for _, tc := range []struct {
		name         string
		roles        int
		bindings     int
		rulesPerRole int
	}{
		{name: "small_50r_100b_2rules", roles: 50, bindings: 100, rulesPerRole: 2},
		{name: "medium_200r_1000b_5rules", roles: 200, bindings: 1000, rulesPerRole: 5},
		{name: "large_500r_5000b_5rules", roles: 500, bindings: 5000, rulesPerRole: 5},
	} {
		idx := buildBenchmarkIndex(tc.roles, tc.bindings, tc.rulesPerRole)
		target := sa("ns-0", "sa-0")
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				res := idx.EffectiveAccess(target)
				if len(res.Grants) == 0 {
					b.Fatal("expected grants")
				}
			}
		})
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

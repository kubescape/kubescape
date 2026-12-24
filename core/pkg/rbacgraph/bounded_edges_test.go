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
		sa("dev", "actor"), direct, PrimitiveBindVerb, namespaces, 2048,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("bounded bind payload = (%d edges, truncated=%t), want rejection before ScopedRule expansion", len(edges), truncated)
	}

	narrow := NewIndex(nil, []rbacv1.ClusterRole{
		clusterRole("narrow", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
	}, nil, nil, nil)
	direct[0] = ScopedRule{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, []string{"narrow"})}
	edges, truncated = narrow.DirectEscalationEdgesForPrimitiveInNamespacesBounded(
		sa("dev", "actor"), direct, PrimitiveBindVerb, namespaces, 2048,
	)
	if truncated || len(edges) != len(namespaces)+1 {
		t.Fatalf("narrow bind payload = (%d edges, truncated=%t), want %d complete edges", len(edges), truncated, len(namespaces)+1)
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
		sa("dev", "actor"), direct, PrimitiveAssignServiceAccount, 1800,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("bounded assignment search = (%d edges, truncated=%t), want rejection before nested rule search", len(edges), truncated)
	}
}

func TestRestrictedRoleLookupTreatsStarAsLiteralName(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("dev", "*"), role("dev", "reader")},
		[]rbacv1.ClusterRole{clusterRole("*"), clusterRole("reader")},
		nil, nil, nil,
	)
	clusterRoles := idx.matchingClusterRoles([]string{"*"}, true)
	if len(clusterRoles) != 1 || clusterRoles[0].Name != "*" {
		t.Fatalf("restricted ClusterRoles = %#v, want only literal star name", clusterRoles)
	}
	roles := idx.matchingRolesAnyNamespace([]string{"*"}, true)
	if len(roles) != 1 || roles[0].Name != "*" {
		t.Fatalf("restricted Roles = %#v, want only literal star name", roles)
	}
}

func TestBoundedImpersonationDoesNotChargeServiceAccountsForNamedUser(t *testing.T) {
	serviceAccounts := make([]corev1.ServiceAccount, 10_000)
	for i := range serviceAccounts {
		serviceAccounts[i] = saObj("dev", fmt.Sprintf("account-%05d", i))
	}
	idx := NewIndex(nil, nil, nil, nil, serviceAccounts)
	rules := []ScopedRule{{Rule: rule([]string{""}, []string{"users"}, []string{"impersonate"}, []string{"alice"})}}
	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(sa("dev", "actor"), rules, PrimitiveImpersonate, 4)
	if truncated || len(edges) != 1 || edges[0].ToSubject == nil || edges[0].ToSubject.Name != "alice" {
		t.Fatalf("named User impersonation = (%#v, truncated=%t), want one bounded edge", edges, truncated)
	}
}

func TestBoundedAssignmentSkipsInventoryWithoutAssignmentVerb(t *testing.T) {
	serviceAccounts := make([]corev1.ServiceAccount, 10_000)
	for i := range serviceAccounts {
		serviceAccounts[i] = saObj("dev", fmt.Sprintf("account-%05d", i))
	}
	idx := NewIndex(nil, nil, nil, nil, serviceAccounts)
	rules := []ScopedRule{{Rule: rule([]string{""}, []string{"pods"}, []string{"get"}, nil)}}
	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(sa("dev", "actor"), rules, PrimitiveAssignServiceAccount, 1)
	if truncated || len(edges) != 0 {
		t.Fatalf("assignment without write verb = (%#v, truncated=%t), want complete empty result", edges, truncated)
	}
}

func TestAssignmentDispatchSkipsReadOnlyRuleExpansion(t *testing.T) {
	rules := make([]ScopedRule, 128)
	for i := range rules {
		rules[i] = ScopedRule{
			Namespace: fmt.Sprintf("tenant-%03d", i),
			Rule:      rule([]string{""}, []string{"pods"}, []string{"get"}, nil),
		}
	}
	idx := NewIndex(nil, nil, nil, nil, nil)
	if canAssignServiceAccount(rules) {
		t.Fatal("read-only rules unexpectedly passed the assignment capability gate")
	}
	edges := idx.DirectEscalationEdgesForPrimitive(sa("dev", "actor"), rules, PrimitiveAssignServiceAccount)
	if len(edges) != 0 {
		t.Fatalf("read-only assignment expansion returned edges: %+v", edges)
	}
}

func TestBoundedTokenExpansionChargesNamesAndAccountVisits(t *testing.T) {
	names := make([]string, 100)
	for i := range names {
		names[i] = fmt.Sprintf("target-%03d", i)
	}
	accounts := []corev1.ServiceAccount{
		saObj("a", "target-099"),
		saObj("b", "target-099"),
		saObj("c", "target-099"),
	}
	idx := NewIndex(nil, nil, nil, nil, accounts)
	rules := []ScopedRule{{Rule: rule([]string{""}, []string{"serviceaccounts/token"}, []string{"create"}, names)}}

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveMintServiceAccountToken, len(names)+len(accounts),
	)
	if truncated || len(edges) != len(accounts) {
		t.Fatalf("at-budget token expansion = (%d edges, truncated=%t), want %d complete edges", len(edges), truncated, len(accounts))
	}
	edges, truncated = idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveMintServiceAccountToken, len(names)+len(accounts)-1,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("over-budget token expansion = (%d edges, truncated=%t), want early rejection", len(edges), truncated)
	}
}

func TestBoundedRewriteChargesExistingBindingSearch(t *testing.T) {
	target := clusterRole("target")
	bindings := make([]rbacv1.ClusterRoleBinding, 128)
	for i := range bindings {
		bindings[i] = clusterRoleBinding(
			fmt.Sprintf("target-%03d", i), "target", rbacv1.Subject{Kind: "User", Name: "someone-else"},
		)
	}
	idx := NewIndex(nil, []rbacv1.ClusterRole{target}, nil, bindings, nil)
	rules := []ScopedRule{{Rule: rule(
		[]string{"rbac.authorization.k8s.io"},
		[]string{"clusterroles"},
		[]string{"escalate", "update"},
		[]string{"target"},
	)}}

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveEscalateVerb, 64,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("wide rewrite binding search = (%d edges, truncated=%t), want early rejection", len(edges), truncated)
	}
}

func TestBoundedRewriteDoesNotChargeBindingsForUnreachableTargets(t *testing.T) {
	roles := []rbacv1.ClusterRole{
		clusterRole("target"),
		clusterRole("unreachable"),
	}
	bindings := make([]rbacv1.ClusterRoleBinding, 0, 129)
	bindings = append(bindings, clusterRoleBinding("target", "target", saSubject("dev", "actor")))
	for i := 0; i < 128; i++ {
		bindings = append(bindings, clusterRoleBinding(
			fmt.Sprintf("unreachable-%03d", i), "unreachable", saSubject("dev", "someone-else"),
		))
	}
	idx := NewIndex(nil, roles, nil, bindings, nil)
	rules := []ScopedRule{{Rule: rule(
		[]string{"rbac.authorization.k8s.io"},
		[]string{"clusterroles"},
		[]string{"escalate", "update"},
		[]string{"target"},
	)}}

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveEscalateVerb, 8,
	)
	if truncated || len(edges) != 1 || edges[0].Target == nil || edges[0].Target.Name != "target" {
		t.Fatalf("narrow rewrite with unrelated bindings = (%#v, truncated=%t), want one complete target edge", edges, truncated)
	}
}

func TestBoundedUnrestrictedRewriteStillChargesEveryTarget(t *testing.T) {
	roles := make([]rbacv1.ClusterRole, 128)
	for i := range roles {
		roles[i] = clusterRole(fmt.Sprintf("target-%03d", i))
	}
	idx := NewIndex(nil, roles, nil, nil, nil)
	rules := []ScopedRule{{Rule: rule(
		[]string{"rbac.authorization.k8s.io"},
		[]string{"clusterroles"},
		[]string{"escalate", "update"},
		nil,
	)}}

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		sa("dev", "actor"), rules, PrimitiveEscalateVerb, 64,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("wide unrestricted rewrite = (%d edges, truncated=%t), want early rejection", len(edges), truncated)
	}
}

func TestRewriteBindingCreateAccessPreservesScopeSemantics(t *testing.T) {
	rules := []ScopedRule{
		{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterrolebindings"}, []string{"create"}, nil)},
		{Namespace: "tenant-a", Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil)},
		{Namespace: "tenant-b", Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"get"}, nil)},
	}

	access := (&Index{}).newRewriteBindingCreateAccess(rules)
	if !access.clusterRoleBindings {
		t.Fatal("cluster-wide ClusterRoleBinding create was not cached")
	}
	if !access.canCreateRoleBinding("tenant-a") {
		t.Fatal("namespace-scoped RoleBinding create was not cached")
	}
	if access.canCreateRoleBinding("tenant-b") {
		t.Fatal("read-only namespace was cached as RoleBinding create")
	}

	access = (&Index{}).newRewriteBindingCreateAccess([]ScopedRule{{Rule: rule(
		[]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil,
	)}})
	if !access.canCreateRoleBinding("tenant-a") || !access.canCreateRoleBinding("tenant-b") {
		t.Fatal("cluster-wide RoleBinding create did not cover every namespace")
	}
}

func TestBoundedBindDoesNotChargeExistingBindingsAfterCreateFastPath(t *testing.T) {
	target := clusterRole("reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))
	bindings := make([]rbacv1.ClusterRoleBinding, 2_000)
	for i := range bindings {
		bindings[i] = clusterRoleBinding(fmt.Sprintf("reader-%05d", i), "reader", saSubject("dev", "other"))
	}
	idx := NewIndex(nil, []rbacv1.ClusterRole{target}, nil, bindings, nil)
	rules := []ScopedRule{
		{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, nil)},
		{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterrolebindings"}, []string{"create"}, nil)},
	}
	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(sa("dev", "actor"), rules, PrimitiveBindVerb, 64)
	if truncated || len(edges) != 1 || edges[0].Target == nil || edges[0].Target.Name != "reader" {
		t.Fatalf("bind create fast path = (%#v, truncated=%t), want one complete edge", edges, truncated)
	}
}

func TestBoundedUnrestrictedBindRejectsWideInventoryBeforeSorting(t *testing.T) {
	roles := make([]rbacv1.ClusterRole, 10_000)
	for i := range roles {
		roles[i] = clusterRole(fmt.Sprintf("role-%05d", i))
	}
	idx := NewIndex(nil, roles, nil, nil, nil)
	rules := []ScopedRule{{Rule: rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, nil)}}
	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(sa("dev", "actor"), rules, PrimitiveBindVerb, 8)
	if !truncated || len(edges) != 0 {
		t.Fatalf("wide unrestricted bind = (%d edges, truncated=%t), want pre-sort rejection", len(edges), truncated)
	}
}

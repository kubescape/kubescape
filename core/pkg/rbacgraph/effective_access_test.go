package rbacgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestEffectiveAccess_RoleBindingToRole(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "pod-reader", rule([]string{""}, []string{"pods"}, []string{"get", "list"}, nil))},
		nil,
		[]rbacv1.RoleBinding{roleBinding("prod", "read-pods", "Role", "pod-reader", saSubject("prod", "api"))},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(sa("prod", "api"))
	if res.UnresolvedCount != 0 || res.Truncation.Truncated {
		t.Fatalf("UnresolvedCount=%d Truncated=%+v, want 0/false", res.UnresolvedCount, res.Truncation)
	}
	if len(res.Grants) != 1 {
		t.Fatalf("len(Grants) = %d, want 1", len(res.Grants))
	}
	g := res.Grants[0]
	if g.Binding != (ObjectRef{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: "RoleBinding", Namespace: "prod", Name: "read-pods"}) {
		t.Errorf("Binding = %+v", g.Binding)
	}
	if g.RoleRef != (RoleTarget{Kind: "Role", Namespace: "prod", Name: "pod-reader"}) {
		t.Errorf("RoleRef = %+v", g.RoleRef)
	}
	if g.ScopeKind != ScopeNamespace || g.Scope != "prod" {
		t.Errorf("Scope = %s/%q, want namespace/prod", g.ScopeKind, g.Scope)
	}
	if g.GrantSource != GrantSourceDirect || g.Applicability != ApplicabilityApplicable {
		t.Errorf("GrantSource=%q Applicability=%q, want direct/applicable", g.GrantSource, g.Applicability)
	}
	if !g.Resolved || g.ResolutionStatus != ResolutionResolved {
		t.Errorf("Resolved/Status = %v/%q, want true/resolved", g.Resolved, g.ResolutionStatus)
	}
	if len(g.Rules) != 1 || !slices.Equal(g.Rules[0].Verbs, []string{"get", "list"}) {
		t.Errorf("Rules = %+v, want [get list] on pods", g.Rules)
	}
	if len(res.Permissions) != 1 || res.Permissions[0].Applicability != ApplicabilityApplicable || len(res.Permissions[0].Evidence) != 1 {
		t.Fatalf("Permissions = %+v, want 1 applicable permission with 1 evidence entry", res.Permissions)
	}
	if len(res.InapplicablePermissions) != 0 || len(res.UnknownPermissions) != 0 {
		t.Fatalf("unexpected inapplicable=%+v unknown=%+v", res.InapplicablePermissions, res.UnknownPermissions)
	}
}

func TestEffectiveAccess_RoleBindingToClusterRolePreservesNamespaceScope(t *testing.T) {
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{clusterRole("edit",
			rule([]string{"apps"}, []string{"deployments"}, []string{"*"}, nil),
			rule([]string{"*"}, []string{"*"}, []string{"*"}, nil),
		)},
		[]rbacv1.RoleBinding{roleBinding("staging", "edit-staging", "ClusterRole", "edit", saSubject("staging", "deployer"))},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(sa("staging", "deployer"))
	if len(res.Grants) != 1 {
		t.Fatalf("len(Grants) = %d, want 1", len(res.Grants))
	}
	g := res.Grants[0]
	if g.ScopeKind != ScopeNamespace || g.Scope != "staging" {
		t.Fatalf("RoleBinding->ClusterRole must stay namespace-scoped, got %s/%q", g.ScopeKind, g.Scope)
	}
	if g.RoleRef != (RoleTarget{Kind: "ClusterRole", Namespace: "", Name: "edit"}) {
		t.Errorf("RoleRef = %+v, want ClusterRole edit with empty namespace", g.RoleRef)
	}
	if g.Applicability != ApplicabilityMixed {
		t.Errorf("grant Applicability = %q, want mixed", g.Applicability)
	}
	// apps/deployments is demonstrably namespaced -> Permissions.
	if len(res.Permissions) != 1 {
		t.Fatalf("len(Permissions) = %d, want 1 (apps/deployments)", len(res.Permissions))
	}
	p := res.Permissions[0]
	if p.ScopeKind != ScopeNamespace || p.Scope != "staging" || !p.WildcardVerbs {
		t.Errorf("Permission = %+v, want namespace/staging wildcard verbs", p)
	}
	// */*/* under a RoleBinding has unknown scope -> UnknownPermissions (not falsely effective).
	if len(res.UnknownPermissions) != 1 {
		t.Fatalf("len(UnknownPermissions) = %d, want 1 (*/*/*)", len(res.UnknownPermissions))
	}
	u := res.UnknownPermissions[0]
	if u.Applicability != ApplicabilityUnknown || !u.WildcardAPIGroups || !u.WildcardResources || !u.WildcardVerbs {
		t.Errorf("UnknownPermission = %+v, want unknown with all wildcard flags", u)
	}
}

func TestEffectiveAccess_ApplicabilityMatrix(t *testing.T) {
	tests := []struct {
		name            string
		roles           []rbacv1.Role
		clusterRoles    []rbacv1.ClusterRole
		roleBindings    []rbacv1.RoleBinding
		clusterBindings []rbacv1.ClusterRoleBinding
		wantGrantApp    Applicability
		wantApp         []rbacv1.PolicyRule
		wantInapp       []rbacv1.PolicyRule
		wantUnknown     []rbacv1.PolicyRule
		wantScopeKind   ScopeKind
		wantScope       string
	}{
		{
			name:          "RoleBinding to Role namespaced resource",
			roles:         []rbacv1.Role{role("prod", "r", rule([]string{""}, []string{"pods"}, []string{"get"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "Role", "r", userSubject("alice"))},
			wantGrantApp:  ApplicabilityApplicable,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding to ClusterRole namespaced resource",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{"apps"}, []string{"deployments"}, []string{"get"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityApplicable,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding to ClusterRole cluster-scoped resource is inapplicable",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"nodes"}, []string{"get", "list"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityInapplicable,
			wantInapp:     []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"get", "list"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name: "RoleBinding to ClusterRole non-resource URL is inapplicable",
			clusterRoles: []rbacv1.ClusterRole{clusterRole("cr", rbacv1.PolicyRule{
				Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics"},
			})},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityInapplicable,
			wantInapp:     []rbacv1.PolicyRule{{Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:            "ClusterRoleBinding namespaced resource is cluster-wide",
			clusterRoles:    []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))},
			clusterBindings: []rbacv1.ClusterRoleBinding{clusterRoleBinding("crb", "cr", userSubject("alice"))},
			wantGrantApp:    ApplicabilityApplicable,
			wantApp:         []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}},
			wantScopeKind:   ScopeCluster,
		},
		{
			name:            "ClusterRoleBinding cluster-scoped resource is cluster-wide",
			clusterRoles:    []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"nodes"}, []string{"list"}, nil))},
			clusterBindings: []rbacv1.ClusterRoleBinding{clusterRoleBinding("crb", "cr", userSubject("alice"))},
			wantGrantApp:    ApplicabilityApplicable,
			wantApp:         []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"list"}}},
			wantScopeKind:   ScopeCluster,
		},
		{
			name: "ClusterRoleBinding non-resource URL is cluster-wide",
			clusterRoles: []rbacv1.ClusterRole{clusterRole("cr", rbacv1.PolicyRule{
				Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz"},
			})},
			clusterBindings: []rbacv1.ClusterRoleBinding{clusterRoleBinding("crb", "cr", userSubject("alice"))},
			wantGrantApp:    ApplicabilityApplicable,
			wantApp:         []rbacv1.PolicyRule{{Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz"}}},
			wantScopeKind:   ScopeCluster,
		},
		{
			name:          "RoleBinding mixed namespaced cluster-scoped and unknown CRD splits cleanly",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"pods", "nodes", "widgets"}, []string{"get"}, []string{"special"}))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityMixed,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, ResourceNames: []string{"special"}, Verbs: []string{"get"}}},
			wantInapp:     []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"nodes"}, ResourceNames: []string{"special"}, Verbs: []string{"get"}}},
			wantUnknown:   []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"widgets"}, ResourceNames: []string{"special"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name: "RoleBinding mixed resource and non-resource URL splits cleanly",
			clusterRoles: []rbacv1.ClusterRole{clusterRole("cr", rbacv1.PolicyRule{
				APIGroups: []string{""}, Resources: []string{"pods"}, NonResourceURLs: []string{"/metrics"}, Verbs: []string{"get"},
			})},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityMixed,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}},
			wantInapp:     []rbacv1.PolicyRule{{Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding subresources inherit parent scope and wildcard subresource is unknown",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"pods/log", "nodes/proxy", "*/status"}, []string{"get"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityMixed,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods/log"}, Verbs: []string{"get"}}},
			wantInapp:     []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"nodes/proxy"}, Verbs: []string{"get"}}},
			wantUnknown:   []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"*/status"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding wildcard apiGroup is unknown",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{"*"}, []string{"pods"}, []string{"get"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityUnknown,
			wantUnknown:   []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"pods"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding unknown CRD is unknown",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{"example.com"}, []string{"widgets"}, []string{"get"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityUnknown,
			wantUnknown:   []rbacv1.PolicyRule{{APIGroups: []string{"example.com"}, Resources: []string{"widgets"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding get on own namespace object is applicable",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"namespaces"}, []string{"get"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityApplicable,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding get on own namespace via resourceNames is applicable",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"namespaces"}, []string{"get"}, []string{"prod"}))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityApplicable,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"prod"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding get on different namespace via resourceNames is inapplicable",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"namespaces"}, []string{"get"}, []string{"other"}))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityInapplicable,
			wantInapp:     []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"other"}, Verbs: []string{"get"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding namespace collection verbs are inapplicable and object verbs applicable",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"namespaces"}, []string{"get", "list"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityMixed,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{"get"}}},
			wantInapp:     []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{"list"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding named namespace watch excludes a collection list",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"namespaces"}, []string{"watch", "list"}, []string{"prod"}))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityMixed,
			wantApp:       []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"prod"}, Verbs: []string{"watch"}}},
			wantInapp:     []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"prod"}, Verbs: []string{"list"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding namespace status has no named watch",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"namespaces/status"}, []string{"watch"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityInapplicable,
			wantInapp:     []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces/status"}, Verbs: []string{"watch"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
		{
			name:          "RoleBinding wildcard verb on namespaces is unknown",
			clusterRoles:  []rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"namespaces"}, []string{"*"}, nil))},
			roleBindings:  []rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "cr", userSubject("alice"))},
			wantGrantApp:  ApplicabilityUnknown,
			wantUnknown:   []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{"*"}}},
			wantScopeKind: ScopeNamespace, wantScope: "prod",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			idx := NewIndex(tc.roles, tc.clusterRoles, tc.roleBindings, tc.clusterBindings, nil)
			res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
			if len(res.Grants) != 1 {
				t.Fatalf("len(Grants) = %d, want 1", len(res.Grants))
			}
			g := res.Grants[0]
			if g.Applicability != tc.wantGrantApp {
				t.Errorf("grant.Applicability = %q, want %q", g.Applicability, tc.wantGrantApp)
			}
			if g.ScopeKind != tc.wantScopeKind || g.Scope != tc.wantScope {
				t.Errorf("grant scope = %s/%q, want %s/%q", g.ScopeKind, g.Scope, tc.wantScopeKind, tc.wantScope)
			}
			assertPermRules(t, "Permissions", res.Permissions, ApplicabilityApplicable, tc.wantScopeKind, tc.wantScope, tc.wantApp)
			assertPermRules(t, "InapplicablePermissions", res.InapplicablePermissions, ApplicabilityInapplicable, tc.wantScopeKind, tc.wantScope, tc.wantInapp)
			assertPermRules(t, "UnknownPermissions", res.UnknownPermissions, ApplicabilityUnknown, tc.wantScopeKind, tc.wantScope, tc.wantUnknown)
		})
	}
}

func assertPermRules(t *testing.T, label string, got []EffectivePermission, wantApp Applicability, wantScopeKind ScopeKind, wantScope string, wantRules []rbacv1.PolicyRule) {
	t.Helper()
	if len(got) != len(wantRules) {
		t.Fatalf("%s len = %d (%+v), want %d (%+v)", label, len(got), got, len(wantRules), wantRules)
	}
	for i := range got {
		if got[i].Applicability != wantApp || got[i].ScopeKind != wantScopeKind || got[i].Scope != wantScope {
			t.Errorf("%s[%d] metadata = (%q, %s, %q), want (%q, %s, %q)", label, i, got[i].Applicability, got[i].ScopeKind, got[i].Scope, wantApp, wantScopeKind, wantScope)
		}
		if !slices.Equal(got[i].Rule.APIGroups, wantRules[i].APIGroups) ||
			!slices.Equal(got[i].Rule.Resources, wantRules[i].Resources) ||
			!slices.Equal(got[i].Rule.ResourceNames, wantRules[i].ResourceNames) ||
			!slices.Equal(got[i].Rule.Verbs, wantRules[i].Verbs) ||
			!slices.Equal(got[i].Rule.NonResourceURLs, wantRules[i].NonResourceURLs) {
			t.Errorf("%s[%d].Rule = %+v, want %+v", label, i, got[i].Rule, wantRules[i])
		}
	}
}

func TestEffectiveAccess_ClusterRoleBindingToClusterRole(t *testing.T) {
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{clusterRole("node-reader", rule([]string{""}, []string{"nodes"}, []string{"get"}, nil))},
		nil,
		[]rbacv1.ClusterRoleBinding{clusterRoleBinding("read-nodes", "node-reader", userSubject("alice"))},
		nil,
	)

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Grants) != 1 {
		t.Fatalf("len(Grants) = %d, want 1", len(res.Grants))
	}
	g := res.Grants[0]
	if g.ScopeKind != ScopeCluster || g.Scope != "" {
		t.Errorf("Scope = %s/%q, want cluster/\"\"", g.ScopeKind, g.Scope)
	}
	if g.Binding.Kind != "ClusterRoleBinding" || g.Binding.Namespace != "" || g.Binding.Name != "read-nodes" {
		t.Errorf("Binding = %+v", g.Binding)
	}
	if g.GrantSource != GrantSourceDirect {
		t.Errorf("GrantSource = %q, want direct", g.GrantSource)
	}
}

func TestEffectiveAccess_MultipleBindingsAndDeduplicationPreservesEvidence(t *testing.T) {
	duplicateRule := rule([]string{""}, []string{"pods"}, []string{"list", "get", "get"}, nil)
	idx := NewIndex(
		[]rbacv1.Role{
			role("prod", "r1", duplicateRule, rule([]string{""}, []string{"pods"}, []string{"get", "list"}, nil)),
			role("prod", "r2", rule([]string{""}, []string{"pods"}, []string{"get", "list"}, nil)),
		},
		nil,
		[]rbacv1.RoleBinding{
			roleBinding("prod", "rb-direct", "Role", "r1", saSubject("prod", "api"), saSubject("prod", "api")),
			roleBinding("prod", "rb-group", "Role", "r2", groupSubject("system:serviceaccounts:prod")),
		},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(sa("prod", "api"))
	if len(res.Grants) != 2 {
		t.Fatalf("len(Grants) = %d, want 2", len(res.Grants))
	}
	if res.Grants[0].Binding.Name != "rb-direct" || res.Grants[0].GrantSource != GrantSourceDirect {
		t.Errorf("Grants[0] = %s (%s), want rb-direct (direct)", res.Grants[0].Binding.Name, res.Grants[0].GrantSource)
	}
	if len(res.Grants[0].MatchedSubjects) != 1 {
		t.Errorf("MatchedSubjects = %+v, want deduplicated to 1", res.Grants[0].MatchedSubjects)
	}
	if len(res.Grants[0].Rules) != 1 || !slices.Equal(res.Grants[0].Rules[0].Verbs, []string{"get", "list"}) {
		t.Errorf("Grants[0].Rules = %+v, want 1 deduplicated canonical rule", res.Grants[0].Rules)
	}
	if res.Grants[1].Binding.Name != "rb-group" || res.Grants[1].GrantSource != GrantSourceGroup {
		t.Errorf("Grants[1] = %s (%s), want rb-group (group)", res.Grants[1].Binding.Name, res.Grants[1].GrantSource)
	}
	if !res.Grants[1].MatchedSubjects[0].ImplicitGroup {
		t.Errorf("expected ImplicitGroup=true for system:serviceaccounts:prod")
	}
	if len(res.Permissions) != 1 {
		t.Fatalf("len(Permissions) = %d, want 1 deduplicated permission", len(res.Permissions))
	}
	p := res.Permissions[0]
	if p.GrantSource != GrantSourceDirect {
		t.Errorf("merged GrantSource = %q, want direct", p.GrantSource)
	}
	if len(p.Evidence) != 2 {
		t.Fatalf("len(Evidence) = %d, want 2", len(p.Evidence))
	}
	if p.Evidence[0].Binding.Name != "rb-direct" || p.Evidence[1].Binding.Name != "rb-group" {
		t.Errorf("Evidence bindings = [%s, %s], want [rb-direct, rb-group]", p.Evidence[0].Binding.Name, p.Evidence[1].Binding.Name)
	}
}

func TestEffectiveAccess_SubjectsAndImplicitGroups(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{
			role("dev", "dev-role", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
		},
		[]rbacv1.ClusterRole{
			clusterRole("auth-role", rule([]string{""}, []string{"namespaces"}, []string{"list"}, nil)),
			clusterRole("anon-role", rule([]string{""}, []string{"healthz"}, []string{"get"}, nil)),
			clusterRole("group-role", rule([]string{""}, []string{"deployments"}, []string{"get"}, nil)),
		},
		[]rbacv1.RoleBinding{
			roleBinding("dev", "rb-unqualified-sa", "Role", "dev-role", rbacv1.Subject{Kind: "ServiceAccount", Name: "worker"}),
			roleBinding("dev", "rb-sa-username", "Role", "dev-role", userSubject("system:serviceaccount:dev:worker")),
		},
		[]rbacv1.ClusterRoleBinding{
			clusterRoleBinding("crb-unqualified-sa", "auth-role", rbacv1.Subject{Kind: "ServiceAccount", Name: "worker"}),
			clusterRoleBinding("crb-auth", "auth-role", groupSubject("system:authenticated")),
			clusterRoleBinding("crb-anon", "anon-role", groupSubject("system:unauthenticated")),
			clusterRoleBinding("crb-devs", "group-role", groupSubject("developers")),
		},
		nil,
	)

	saRes := idx.EffectiveAccess(sa("dev", "worker"))
	if len(saRes.Grants) != 3 {
		t.Fatalf("SA grants = %d, want 3 (unqualified CRB must not match): %+v", len(saRes.Grants), saRes.Grants)
	}
	for _, g := range saRes.Grants {
		switch g.Binding.Name {
		case "crb-auth":
			if g.GrantSource != GrantSourceGroup || !g.MatchedSubjects[0].ImplicitGroup {
				t.Errorf("crb-auth should be implicit group grant: %+v", g)
			}
		case "rb-unqualified-sa":
			if g.GrantSource != GrantSourceDirect || g.MatchedSubjects[0].EffectiveNamespace != "dev" {
				t.Errorf("rb-unqualified-sa should default EffectiveNamespace to dev: %+v", g)
			}
		case "rb-sa-username":
			if g.GrantSource != GrantSourceDirect || g.MatchedSubjects[0].Kind != "User" {
				t.Errorf("rb-sa-username should record matched User subject directly: %+v", g)
			}
		default:
			t.Errorf("unexpected binding %s", g.Binding.Name)
		}
	}

	anonRes := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "system:anonymous"})
	if len(anonRes.Grants) != 1 || anonRes.Grants[0].Binding.Name != "crb-anon" || anonRes.Grants[0].GrantSource != GrantSourceGroup {
		t.Fatalf("anonymous grants = %+v, want only crb-anon (group)", anonRes.Grants)
	}

	grpRes := idx.EffectiveAccess(Subject{Kind: KindGroup, Name: "developers"})
	if len(grpRes.Grants) != 1 || grpRes.Grants[0].Binding.Name != "crb-devs" || grpRes.Grants[0].GrantSource != GrantSourceDirect {
		t.Fatalf("group grants = %+v, want only crb-devs (direct)", grpRes.Grants)
	}
}

func TestEffectiveAccess_WildcardsAndLiteralResourceNames(t *testing.T) {
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{
			clusterRole("wild-verb", rule([]string{""}, []string{"pods"}, []string{"*"}, nil)),
			clusterRole("wild-res", rule([]string{""}, []string{"*"}, []string{"get"}, nil)),
			clusterRole("wild-subres", rule([]string{""}, []string{"*/status"}, []string{"get"}, nil)),
			clusterRole("wild-group", rule([]string{"*"}, []string{"deployments"}, []string{"get"}, nil)),
			clusterRole("literal-name", rule([]string{""}, []string{"secrets"}, []string{"get"}, []string{"*"})),
		},
		nil,
		[]rbacv1.ClusterRoleBinding{
			clusterRoleBinding("b1", "wild-verb", userSubject("alice")),
			clusterRoleBinding("b2", "wild-res", userSubject("alice")),
			clusterRoleBinding("b3", "wild-subres", userSubject("alice")),
			clusterRoleBinding("b4", "wild-group", userSubject("alice")),
			clusterRoleBinding("b5", "literal-name", userSubject("alice")),
		},
		nil,
	)

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Permissions) != 5 {
		t.Fatalf("len(Permissions) = %d, want 5", len(res.Permissions))
	}
	byBinding := map[string]EffectivePermission{}
	for _, p := range res.Permissions {
		byBinding[p.Evidence[0].Binding.Name] = p
	}
	if !byBinding["b1"].WildcardVerbs || byBinding["b1"].WildcardResources || byBinding["b1"].WildcardAPIGroups {
		t.Errorf("b1 wildcards mismatch: %+v", byBinding["b1"])
	}
	if !byBinding["b2"].WildcardResources || byBinding["b2"].WildcardVerbs || byBinding["b2"].WildcardAPIGroups {
		t.Errorf("b2 wildcards mismatch: %+v", byBinding["b2"])
	}
	if !byBinding["b3"].WildcardResources {
		t.Errorf("b3 (*/status) should flag WildcardResources: %+v", byBinding["b3"])
	}
	if !byBinding["b4"].WildcardAPIGroups || byBinding["b4"].WildcardResources || byBinding["b4"].WildcardVerbs {
		t.Errorf("b4 wildcards mismatch: %+v", byBinding["b4"])
	}
	if byBinding["b5"].WildcardAPIGroups || byBinding["b5"].WildcardResources || byBinding["b5"].WildcardVerbs {
		t.Errorf("b5 resourceNames=['*'] must not be treated as wildcard: %+v", byBinding["b5"])
	}
}

func TestEffectiveAccess_UnresolvedEmptyAndInvalidData(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("ns-a", "empty-role")},
		[]rbacv1.ClusterRole{clusterRole("secret-role", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))},
		[]rbacv1.RoleBinding{
			roleBinding("ns-a", "rb-empty", "Role", "empty-role", userSubject("alice")),
			roleBinding("ns-a", "rb-missing-role", "Role", "does-not-exist", userSubject("alice")),
			roleBinding("ns-a", "rb-missing-cr", "ClusterRole", "missing-cr", userSubject("alice")),
			roleBinding("ns-a", "rb-wrong-ns", "Role", "secret-role", userSubject("alice")),
			roleBinding("ns-a", "rb-bad-apigroup", "Role", "empty-role", userSubject("alice")),
			{
				ObjectMeta: metav1.ObjectMeta{Name: "rb-no-ns"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "secret-role", APIGroup: rbacv1.GroupName},
				Subjects:   []rbacv1.Subject{userSubject("alice")},
			},
			roleBinding("ns-b", "rb-other-ns", "Role", "empty-role", userSubject("alice")),
		},
		[]rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "crb-bad-kind"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "secret-role", APIGroup: rbacv1.GroupName},
				Subjects:   []rbacv1.Subject{userSubject("alice")},
			},
			clusterRoleBinding("crb-missing", "missing-cr", userSubject("alice")),
			clusterRoleBinding("crb-empty-ref", "", userSubject("alice")),
		},
		nil,
	)
	for i := range idx.roleBindings {
		if idx.roleBindings[i].Name == "rb-bad-apigroup" {
			idx.roleBindings[i].RoleRef.APIGroup = "example.com"
		}
	}

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Permissions) != 0 {
		t.Fatalf("Permissions = %+v, want none", res.Permissions)
	}
	wantStatus := map[string]ResolutionStatus{
		"crb-bad-kind":    ResolutionInvalidRoleRef,
		"crb-empty-ref":   ResolutionInvalidRoleRef,
		"crb-missing":     ResolutionUnresolved,
		"rb-bad-apigroup": ResolutionInvalidRoleRef,
		"rb-empty":        ResolutionResolved,
		"rb-missing-cr":   ResolutionUnresolved,
		"rb-missing-role": ResolutionUnresolved,
		"rb-no-ns":        ResolutionMissingNamespace,
		"rb-other-ns":     ResolutionUnresolved,
		"rb-wrong-ns":     ResolutionUnresolved,
	}
	if len(res.Grants) != len(wantStatus) {
		t.Fatalf("len(Grants) = %d, want %d", len(res.Grants), len(wantStatus))
	}
	if res.UnresolvedCount != len(wantStatus)-1 {
		t.Errorf("UnresolvedCount = %d, want %d", res.UnresolvedCount, len(wantStatus)-1)
	}
	for _, g := range res.Grants {
		if g.ResolutionStatus != wantStatus[g.Binding.Name] {
			t.Errorf("%s status = %q, want %q", g.Binding.Name, g.ResolutionStatus, wantStatus[g.Binding.Name])
		}
		if g.Binding.Name == "rb-no-ns" && g.ScopeKind != ScopeUnknown {
			t.Errorf("namespace-less RoleBinding must have ScopeUnknown, got %q", g.ScopeKind)
		}
	}

	var nilIdx *Index
	if got := nilIdx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"}); len(got.Grants) != 0 || len(got.Permissions) != 0 {
		t.Errorf("nil index returned %+v", got)
	}
	for _, bad := range []Subject{
		{Kind: KindUser, Name: ""},
		{Kind: KindServiceAccount, Namespace: "", Name: "api"},
		{Kind: "Unknown", Name: "x"},
	} {
		if got := idx.EffectiveAccess(bad); len(got.Grants) != 0 || len(got.Permissions) != 0 {
			t.Errorf("invalid subject %+v returned %+v", bad, got)
		}
	}
}

func TestEffectiveAccess_NamespaceSeparation(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{
			role("ns-a", "reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
			role("ns-b", "reader", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
		},
		nil,
		[]rbacv1.RoleBinding{
			roleBinding("ns-a", "rb-a", "Role", "reader", userSubject("alice")),
		},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Permissions) != 1 {
		t.Fatalf("len(Permissions) = %d, want 1", len(res.Permissions))
	}
	p := res.Permissions[0]
	if p.ScopeKind != ScopeNamespace || p.Scope != "ns-a" || !slices.Equal(p.Rule.Resources, []string{"secrets"}) {
		t.Errorf("got %+v, want secrets scoped strictly to ns-a", p)
	}
}

func TestEffectiveAccess_WideRoleAndRepeatedBindingsAreBounded(t *testing.T) {
	names := make([]string, 10000)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	cr := clusterRole("wide", rule([]string{""}, []string{"secrets"}, []string{"get"}, names))
	bindings := make([]rbacv1.ClusterRoleBinding, 100)
	for i := range bindings {
		bindings[i] = clusterRoleBinding(fmt.Sprintf("crb-%03d", i), "wide", userSubject("alice"))
	}
	idx := NewIndex(nil, []rbacv1.ClusterRole{cr}, nil, bindings, nil)

	budget := DefaultEvaluationBudget()
	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if !res.Truncation.Truncated {
		t.Fatal("expected truncation for 10,000 resource names x 100 bindings")
	}
	if !slices.Contains(res.Truncation.Reasons, TruncationReasonValuesPerField) {
		t.Errorf("reasons = %v, want %q", res.Truncation.Reasons, TruncationReasonValuesPerField)
	}
	if !slices.Contains(res.Truncation.Reasons, TruncationReasonTotalValues) {
		t.Errorf("reasons = %v, want %q", res.Truncation.Reasons, TruncationReasonTotalValues)
	}
	if !slices.Contains(res.Truncation.Reasons, TruncationReasonEvidence) {
		t.Errorf("reasons = %v, want %q", res.Truncation.Reasons, TruncationReasonEvidence)
	}
	if res.TotalValues > budget.MaxTotalValues {
		t.Errorf("TotalValues = %d exceeds MaxTotalValues = %d", res.TotalValues, budget.MaxTotalValues)
	}
	if len(res.Permissions) != 1 {
		t.Fatalf("len(Permissions) = %d, want 1 deduplicated permission", len(res.Permissions))
	}
	p := res.Permissions[0]
	if len(p.Rule.ResourceNames) > budget.MaxValuesPerField {
		t.Errorf("permission resourceNames = %d exceeds %d", len(p.Rule.ResourceNames), budget.MaxValuesPerField)
	}
	if !slices.Contains(p.TruncatedFields, "resource_names") {
		t.Errorf("TruncatedFields = %v, want resource_names", p.TruncatedFields)
	}
	if p.TruncatedFieldTotals["resource_names"] != 10000 {
		t.Errorf("TruncatedFieldTotals = %v, want resource_names=10000", p.TruncatedFieldTotals)
	}
	if len(res.Grants[0].RuleFieldTotals) != 1 || res.Grants[0].RuleFieldTotals[0]["resource_names"] != 10000 {
		t.Errorf("Grants[0].RuleFieldTotals = %v, want [{resource_names:10000}]", res.Grants[0].RuleFieldTotals)
	}
	if len(p.Evidence) != budget.MaxEvidence || !p.EvidenceTruncated {
		t.Errorf("Evidence len=%d truncated=%v, want %d/true", len(p.Evidence), p.EvidenceTruncated, budget.MaxEvidence)
	}
}

func TestEffectiveAccess_PerRuleTruncationDoesNotLeakToSiblingRules(t *testing.T) {
	names := make([]string, 100)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%03d", i)
	}
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "mixed",
			rule([]string{""}, []string{"configmaps"}, []string{"get"}, []string{"public"}),
			rule([]string{""}, []string{"secrets"}, []string{"get"}, names),
		)},
		nil,
		[]rbacv1.RoleBinding{roleBinding("prod", "rb", "Role", "mixed", userSubject("alice"))},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Grants) != 1 || len(res.Grants[0].Rules) != 2 {
		t.Fatalf("unexpected grants: %+v", res.Grants)
	}
	if len(res.Grants[0].RuleFieldTotals) != 2 {
		t.Fatalf("RuleFieldTotals len = %d, want 2", len(res.Grants[0].RuleFieldTotals))
	}
	for i, r := range res.Grants[0].Rules {
		if slices.Equal(r.Resources, []string{"configmaps"}) && res.Grants[0].RuleFieldTotals[i] != nil {
			t.Errorf("complete configmaps rule must not carry truncation metadata: %v", res.Grants[0].RuleFieldTotals[i])
		}
		if slices.Equal(r.Resources, []string{"secrets"}) && res.Grants[0].RuleFieldTotals[i]["resource_names"] != 100 {
			t.Errorf("secrets rule totals = %v, want resource_names=100", res.Grants[0].RuleFieldTotals[i])
		}
	}
}

func TestDefaultResourceScopeResolver_NonBuiltinGroupIsAlwaysUnknown(t *testing.T) {
	if got := DefaultResourceScopeResolver("example.com", "widgets"); got != ResourceScopeUnknown {
		t.Errorf("got %v, want ResourceScopeUnknown", got)
	}
	if got := DefaultResourceScopeResolver("", "pods"); got != ResourceScopeNamespaced {
		t.Errorf("got %v, want ResourceScopeNamespaced", got)
	}
	if got := DefaultResourceScopeResolver("", "nodes"); got != ResourceScopeCluster {
		t.Errorf("got %v, want ResourceScopeCluster", got)
	}
}

func TestEffectiveAccessWithOptions_BudgetBoundaries(t *testing.T) {
	makeCluster := func(n int) *Index {
		roles := make([]rbacv1.ClusterRole, n)
		bindings := make([]rbacv1.ClusterRoleBinding, n)
		for i := 0; i < n; i++ {
			roles[i] = clusterRole(fmt.Sprintf("cr-%02d", i), rule([]string{""}, []string{fmt.Sprintf("res-%02d", i)}, []string{"get"}, nil))
			bindings[i] = clusterRoleBinding(fmt.Sprintf("crb-%02d", i), fmt.Sprintf("cr-%02d", i), userSubject("alice"))
		}
		return NewIndex(nil, roles, nil, bindings, nil)
	}

	const limit = 3
	for _, tc := range []struct {
		n         int
		wantTrunc bool
	}{
		{n: limit - 1, wantTrunc: false},
		{n: limit, wantTrunc: false},
		{n: limit + 1, wantTrunc: true},
	} {
		t.Run(fmt.Sprintf("grants_and_permissions_%d", tc.n), func(t *testing.T) {
			idx := makeCluster(tc.n)
			res := idx.EffectiveAccessWithOptions(context.Background(), Subject{Kind: KindUser, Name: "alice"}, EffectiveAccessOptions{
				Budget: EvaluationBudget{MaxGrants: limit, MaxPermissions: limit},
			})
			if res.Truncation.Truncated != tc.wantTrunc {
				t.Errorf("Truncated = %v (%v), want %v", res.Truncation.Truncated, res.Truncation.Reasons, tc.wantTrunc)
			}
			if len(res.Grants) > limit || len(res.Permissions) > limit {
				t.Errorf("exceeded limit %d: grants=%d perms=%d", limit, len(res.Grants), len(res.Permissions))
			}
		})
	}

	// Truncated resources list under RoleBinding must be classified unknown, not applicable.
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{clusterRole("many-res", rule([]string{""}, []string{"pods", "configmaps", "nodes"}, []string{"get"}, nil))},
		[]rbacv1.RoleBinding{roleBinding("prod", "rb", "ClusterRole", "many-res", userSubject("alice"))},
		nil,
		nil,
	)
	res := idx.EffectiveAccessWithOptions(context.Background(), Subject{Kind: KindUser, Name: "alice"}, EffectiveAccessOptions{
		Budget: EvaluationBudget{MaxValuesPerField: 2},
	})
	if len(res.Permissions) != 0 || len(res.UnknownPermissions) != 1 {
		t.Fatalf("truncated resources must stay unknown: app=%+v unk=%+v", res.Permissions, res.UnknownPermissions)
	}
	if !res.Truncation.Truncated || !slices.Contains(res.Truncation.Reasons, TruncationReasonValuesPerField) {
		t.Errorf("expected max_values_per_field truncation, got %+v", res.Truncation)
	}

	// Context cancellation stops evaluation early and records context_canceled.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceled := makeCluster(5).EffectiveAccessWithOptions(ctx, Subject{Kind: KindUser, Name: "alice"}, EffectiveAccessOptions{})
	if !canceled.Truncation.Truncated || !slices.Contains(canceled.Truncation.Reasons, TruncationReasonContextCanceled) {
		t.Errorf("expected context_canceled truncation, got %+v", canceled.Truncation)
	}
}

func TestEffectiveAccess_BoundsSubjectProvenanceAcrossBindings(t *testing.T) {
	subjects := make([]rbacv1.Subject, 5000)
	for i := range subjects {
		subjects[i] = userSubject("someone-else")
	}
	subjects[0] = userSubject("alice")

	cr := clusterRole("reader", rule([]string{""}, []string{"pods"}, []string{"get"}, nil))
	crb := clusterRoleBinding("crb", "reader", subjects...)
	rb := roleBinding("prod", "rb", "ClusterRole", "reader", subjects...)
	idx := NewIndex(nil, []rbacv1.ClusterRole{cr}, []rbacv1.RoleBinding{rb}, []rbacv1.ClusterRoleBinding{crb}, nil)
	subject := Subject{Kind: KindUser, Name: "alice"}

	exact := idx.EffectiveAccess(subject)
	if len(exact.Grants) != 2 || exact.Truncation.Truncated {
		t.Fatalf("exact limit: got %d grants and truncation %+v, want two complete grants", len(exact.Grants), exact.Truncation)
	}

	rb.Subjects = append(rb.Subjects, userSubject("another-user"))
	idx = NewIndex(nil, []rbacv1.ClusterRole{cr}, []rbacv1.RoleBinding{rb}, []rbacv1.ClusterRoleBinding{crb}, nil)
	limited := idx.EffectiveAccess(subject)
	if len(limited.Grants) != 1 || limited.Grants[0].Binding.Name != "crb" {
		t.Fatalf("over limit: got %+v, want only the complete cluster binding grant", limited.Grants)
	}
	if !slices.Contains(limited.Truncation.Reasons, TruncationReasonSubjectsExamined) {
		t.Errorf("over limit: unexpected truncation %+v", limited.Truncation)
	}
}

func TestMatchSubjects_CancellationDiscardsPartialProvenance(t *testing.T) {
	subjects := []rbacv1.Subject{
		groupSubject("system:authenticated"),
		userSubject("alice"),
	}
	checks := 0
	matched, source := matchSubjects(subjects, "", Subject{Kind: KindUser, Name: "alice"}, func() bool {
		checks++
		return checks == 2
	})
	if checks != 2 || len(matched) != 0 || source != "" {
		t.Fatalf("canceled match did not discard partial provenance: checks=%d subjects=%+v source=%q", checks, matched, source)
	}
}

func TestEffectiveAccess_DeterministicAndDoesNotMutateInput(t *testing.T) {
	verbs := []string{"watch", "get", "list"}
	r1 := role("prod", "r1", rule([]string{""}, []string{"pods"}, verbs, nil))
	r2 := role("prod", "r2", rule([]string{""}, []string{"services"}, []string{"get"}, nil))
	rb1 := roleBinding("prod", "rb1", "Role", "r1", userSubject("alice"))
	rb2 := roleBinding("prod", "rb2", "Role", "r2", userSubject("alice"))

	idxA := NewIndex([]rbacv1.Role{r1, r2}, nil, []rbacv1.RoleBinding{rb1, rb2}, nil, nil)
	idxB := NewIndex([]rbacv1.Role{r2, r1}, nil, []rbacv1.RoleBinding{rb2, rb1}, nil, nil)

	outA, err := json.Marshal(idxA.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"}))
	if err != nil {
		t.Fatalf("marshal A: %v", err)
	}
	outB, err := json.Marshal(idxB.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"}))
	if err != nil {
		t.Fatalf("marshal B: %v", err)
	}
	if string(outA) != string(outB) {
		t.Fatalf("non-deterministic output:\nA=%s\nB=%s", outA, outB)
	}
	if !slices.Equal(verbs, []string{"watch", "get", "list"}) {
		t.Fatalf("input slice mutated: %v", verbs)
	}
}

func TestEffectiveAccess_ConcurrentReadsAreRaceFree(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "r", rule([]string{""}, []string{"pods"}, []string{"list", "get"}, nil))},
		[]rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"nodes"}, []string{"get"}, nil))},
		[]rbacv1.RoleBinding{roleBinding("prod", "rb", "Role", "r", saSubject("prod", "a"))},
		[]rbacv1.ClusterRoleBinding{clusterRoleBinding("crb", "cr", userSubject("bob"))},
		nil,
	)

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if n%2 == 0 {
				res := idx.EffectiveAccess(sa("prod", "a"))
				if len(res.Permissions) != 1 || res.Permissions[0].Scope != "prod" {
					t.Errorf("unexpected SA result: %+v", res)
				}
			} else {
				res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "bob"})
				if len(res.Permissions) != 1 || res.Permissions[0].ScopeKind != ScopeCluster {
					t.Errorf("unexpected User result: %+v", res)
				}
			}
		}(i)
	}
	wg.Wait()
}

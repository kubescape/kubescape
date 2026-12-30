package rbacgraph

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestBindingSubjectEntryCountBounded(t *testing.T) {
	subject := rbacv1.Subject{Kind: "User", Name: "duplicate"}

	tests := []struct {
		name                string
		roleBindings        []rbacv1.RoleBinding
		clusterRoleBindings []rbacv1.ClusterRoleBinding
		limit               int
		wantCount           int
		wantComplete        bool
	}{
		{name: "empty zero boundary", limit: 0, wantCount: 0, wantComplete: true},
		{
			name: "exact boundary across binding kinds",
			roleBindings: []rbacv1.RoleBinding{{Subjects: []rbacv1.Subject{
				subject, subject,
			}}},
			clusterRoleBindings: []rbacv1.ClusterRoleBinding{{Subjects: []rbacv1.Subject{
				subject,
			}}},
			limit: 3, wantCount: 3, wantComplete: true,
		},
		{
			name: "single binding duplicates exceed boundary",
			roleBindings: []rbacv1.RoleBinding{{Subjects: []rbacv1.Subject{
				subject, subject, subject, subject,
			}}},
			limit: 3, wantComplete: false,
		},
		{
			name: "many bindings exceed aggregate boundary",
			roleBindings: []rbacv1.RoleBinding{
				{Subjects: []rbacv1.Subject{subject, subject}},
				{Subjects: []rbacv1.Subject{subject}},
			},
			clusterRoleBindings: []rbacv1.ClusterRoleBinding{
				{Subjects: []rbacv1.Subject{subject}},
			},
			limit: 3, wantComplete: false,
		},
		{name: "negative limit", limit: -1, wantComplete: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			count, complete := BindingSubjectEntryCountBounded(test.roleBindings, test.clusterRoleBindings, test.limit)
			if count != test.wantCount || complete != test.wantComplete {
				t.Fatalf("count, complete = %d, %t; want %d, %t", count, complete, test.wantCount, test.wantComplete)
			}
		})
	}
}

func TestNewIndexKeepsEmptyBindingsOnlyForRoleLookup(t *testing.T) {
	index := NewIndex(nil, nil,
		[]rbacv1.RoleBinding{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "empty-only", Name: "empty"}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "power"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "bound"}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "reader"}, Subjects: []rbacv1.Subject{{Kind: "User", Name: "alice"}}},
		},
		[]rbacv1.ClusterRoleBinding{
			{ObjectMeta: metav1.ObjectMeta{Name: "empty"}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "power"}},
			{ObjectMeta: metav1.ObjectMeta{Name: "bound"}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "reader"}, Subjects: []rbacv1.Subject{{Kind: "Group", Name: "developers"}}},
		},
		nil,
	)
	if len(index.roleBindings) != 1 || len(index.clusterRoleBindings) != 1 {
		t.Fatalf("subject-enumerated bindings = %d role, %d cluster; want only non-empty bindings", len(index.roleBindings), len(index.clusterRoleBindings))
	}
	if got := len(index.roleBindingsByRole[RoleTarget{Kind: "Role", Namespace: "empty-only", Name: "power"}]); got != 1 {
		t.Fatalf("empty RoleBindings indexed by role = %d, want 1", got)
	}
	if got := len(index.clusterRoleBindingsByRole["power"]); got != 1 {
		t.Fatalf("empty ClusterRoleBindings indexed by role = %d, want 1", got)
	}
	if len(index.roleBindingsBySubject) != 1 || len(index.clusterRoleBindingsBySubject) != 1 {
		t.Fatalf("subject index sizes = %d role, %d cluster; empty bindings must not add subjects", len(index.roleBindingsBySubject), len(index.clusterRoleBindingsBySubject))
	}
	if len(index.knownNamespaceNames) != 2 || index.knownNamespaceNames[0] != "empty-only" || index.knownNamespaceNames[1] != "prod" {
		t.Fatalf("known namespaces = %v, want [empty-only prod] from the input RoleBindings", index.knownNamespaceNames)
	}
}

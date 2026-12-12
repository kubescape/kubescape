package rbacgraph

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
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

func TestNewIndexDropsEmptyBindings(t *testing.T) {
	index := NewIndex(nil, nil,
		[]rbacv1.RoleBinding{{}, {Subjects: []rbacv1.Subject{{Kind: "User", Name: "alice"}}}},
		[]rbacv1.ClusterRoleBinding{{}, {Subjects: []rbacv1.Subject{{Kind: "Group", Name: "developers"}}}},
		nil,
	)
	if len(index.roleBindings) != 1 || len(index.clusterRoleBindings) != 1 {
		t.Fatalf("retained bindings = %d role, %d cluster; want only non-empty bindings", len(index.roleBindings), len(index.clusterRoleBindings))
	}
}

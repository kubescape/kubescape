package rbacgraph

import (
	"testing"

	"github.com/stretchr/testify/assert"
	rbacv1 "k8s.io/api/rbac/v1"
)

func TestCanEditBinding(t *testing.T) {
	tests := []struct {
		name      string
		rules     []ScopedRule
		resource  string
		namespace string
		binding   string
		want      bool
	}{
		{
			name:      "empty rules deny edit",
			rules:     nil,
			resource:  "rolebindings",
			namespace: "default",
			binding:   "devs",
			want:      false,
		},
		{
			name: "matching namespace and update verb grants edit",
			rules: []ScopedRule{{
				Namespace: "default",
				Rule: rbacv1.PolicyRule{
					APIGroups: []string{rbacv1.GroupName},
					Resources: []string{"rolebindings"},
					Verbs:     []string{"update"},
				},
			}},
			resource:  "rolebindings",
			namespace: "default",
			binding:   "devs",
			want:      true,
		},
		{
			name: "matching namespace and patch verb grants edit",
			rules: []ScopedRule{{
				Namespace: "default",
				Rule: rbacv1.PolicyRule{
					APIGroups: []string{rbacv1.GroupName},
					Resources: []string{"rolebindings"},
					Verbs:     []string{"patch"},
				},
			}},
			resource:  "rolebindings",
			namespace: "default",
			binding:   "devs",
			want:      true,
		},
		{
			name: "different namespace denies edit",
			rules: []ScopedRule{{
				Namespace: "other-ns",
				Rule: rbacv1.PolicyRule{
					APIGroups: []string{rbacv1.GroupName},
					Resources: []string{"rolebindings"},
					Verbs:     []string{"update"},
				},
			}},
			resource:  "rolebindings",
			namespace: "default",
			binding:   "devs",
			want:      false,
		},
		{
			name: "cluster-scoped rule covers any namespace and ClusterRoleBinding",
			rules: []ScopedRule{{
				Namespace: "",
				Rule: rbacv1.PolicyRule{
					APIGroups: []string{rbacv1.GroupName},
					Resources: []string{"clusterrolebindings"},
					Verbs:     []string{"patch"},
				},
			}},
			resource:  "clusterrolebindings",
			namespace: "",
			binding:   "cluster-admins",
			want:      true,
		},
		{
			name: "resourceNames restricts edit to named binding",
			rules: []ScopedRule{{
				Namespace: "default",
				Rule: rbacv1.PolicyRule{
					APIGroups:     []string{rbacv1.GroupName},
					Resources:     []string{"rolebindings"},
					ResourceNames: []string{"allowed-binding"},
					Verbs:         []string{"update"},
				},
			}},
			resource:  "rolebindings",
			namespace: "default",
			binding:   "allowed-binding",
			want:      true,
		},
		{
			name: "resourceNames mismatch denies edit",
			rules: []ScopedRule{{
				Namespace: "default",
				Rule: rbacv1.PolicyRule{
					APIGroups:     []string{rbacv1.GroupName},
					Resources:     []string{"rolebindings"},
					ResourceNames: []string{"allowed-binding"},
					Verbs:         []string{"update"},
				},
			}},
			resource:  "rolebindings",
			namespace: "default",
			binding:   "other-binding",
			want:      false,
		},
		{
			name: "read-only verbs deny edit",
			rules: []ScopedRule{{
				Namespace: "default",
				Rule: rbacv1.PolicyRule{
					APIGroups: []string{rbacv1.GroupName},
					Resources: []string{"rolebindings"},
					Verbs:     []string{"get", "list", "watch"},
				},
			}},
			resource:  "rolebindings",
			namespace: "default",
			binding:   "devs",
			want:      false,
		},
		{
			name: "wrong API group denies edit",
			rules: []ScopedRule{{
				Namespace: "default",
				Rule: rbacv1.PolicyRule{
					APIGroups: []string{"apps"},
					Resources: []string{"rolebindings"},
					Verbs:     []string{"update"},
				},
			}},
			resource:  "rolebindings",
			namespace: "default",
			binding:   "devs",
			want:      false,
		},
		{
			name: "wildcard API group, resource, and verb grants edit",
			rules: []ScopedRule{{
				Namespace: "",
				Rule: rbacv1.PolicyRule{
					APIGroups: []string{"*"},
					Resources: []string{"*"},
					Verbs:     []string{"*"},
				},
			}},
			resource:  "rolebindings",
			namespace: "prod",
			binding:   "ops",
			want:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, canEditBinding(tt.rules, tt.resource, tt.namespace, tt.binding))
		})
	}
}
